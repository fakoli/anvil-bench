package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fakoli/anvil-bench/internal/api"
	"github.com/fakoli/anvil-bench/internal/config"
	"github.com/fakoli/anvil-bench/internal/crypto"
	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/egress"
	"github.com/fakoli/anvil-bench/internal/health"
	"github.com/fakoli/anvil-bench/internal/provisioner"
	"github.com/fakoli/anvil-bench/internal/proxy"
	"github.com/fakoli/anvil-bench/internal/sandbox"
	"github.com/fakoli/anvil-bench/internal/service"
	"github.com/fakoli/anvil-bench/internal/storage"
	"github.com/fakoli/anvil-bench/internal/swarmbridge"
)

const (
	defaultProxyRoutesPath  = "/run/anvil-bench/provisioner/routes.json"
	defaultProxyStateDir    = "/var/lib/anvil-bench/proxy"
	defaultProxyKeyDir      = "/etc/anvil-bench/proxy"
	defaultAPIIdentityFile  = "/etc/anvil-bench/api/bench-api-identity.env"
	defaultProxyPubKeyPath  = "/etc/anvil-bench/proxy/roam-proxy.pub"
	defaultOwnersMirrorPath = "/etc/anvil-bench/provisioner/owners.json"
	defaultDataRootPath     = "/var/lib/anvil-bench"
	defaultACAIKID          = "k1"

	daemonShutdownTimeout = 10 * time.Second
	maxDaemonKeyFileBytes = 16 * 1024
)

func newDaemonLogger(w io.Writer) *slog.Logger {
	if w == nil {
		w = io.Discard
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

func runProxy(ctx context.Context, opts *cmdOptions, _ io.Reader, _, stderr io.Writer) int {
	manifest, err := config.LoadManifest(opts.configPath)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "proxy", &cliError{
			Code:    "config_error",
			Message: err.Error(),
		})
		return exitFailure
	}

	listenAddr, err := api.ValidateLoopbackListenAddr(opts.listenAddr)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "proxy", &cliError{
			Code:    "invalid_listen",
			Message: err.Error(),
		})
		return exitFailure
	}

	publicHost, err := originHost(manifest.PublicOrigin)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "proxy", &cliError{
			Code:    "config_error",
			Message: err.Error(),
		})
		return exitFailure
	}

	keyDir := strings.TrimSpace(opts.keyDir)
	if keyDir == "" {
		keyDir = defaultProxyKeyDir
	}

	acaiSecret, err := loadDaemonHMACKeyFile(filepath.Join(keyDir, "connect-identity.key"))
	if err != nil {
		writeError(stderr, opts.jsonOutput, "proxy", &cliError{
			Code:    "key_load_failed",
			Message: fmt.Sprintf("load connect-identity.key: %v", err),
		})
		return exitFailure
	}
	defer zeroSecretBytes(acaiSecret)

	edPEM, err := readRegularNoSymlinkBounded(filepath.Join(keyDir, "ed25519.key"), maxDaemonKeyFileBytes, true)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "proxy", &cliError{
			Code:    "key_load_failed",
			Message: fmt.Sprintf("load ed25519.key: %v", err),
		})
		return exitFailure
	}
	defer zeroSecretBytes(edPEM)

	edPriv, err := crypto.ParseEd25519PrivateKeyPEM(edPEM)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "proxy", &cliError{
			Code:    "key_load_failed",
			Message: fmt.Sprintf("parse ed25519.key: %v", err),
		})
		return exitFailure
	}

	cookieSecret, err := loadDaemonHMACKeyFile(filepath.Join(keyDir, "cookie.key"))
	if err != nil {
		writeError(stderr, opts.jsonOutput, "proxy", &cliError{
			Code:    "key_load_failed",
			Message: fmt.Sprintf("load cookie.key: %v", err),
		})
		return exitFailure
	}
	defer zeroSecretBytes(cookieSecret)

	acaiKID := resolveACAIKID(opts.acaiKID)

	acaiVerifier, err := crypto.NewACAI1Verifier(crypto.ACAI1VerifierConfig{
		Secret:   acaiSecret,
		KID:      acaiKID,
		Resource: proxy.DefaultResourceID,
		Host:     publicHost,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "proxy", &cliError{
			Code:    "crypto_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	ariSigner, err := crypto.NewARI1Signer(crypto.ARI1SignerConfig{
		PrivateKey: edPriv,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "proxy", &cliError{
			Code:    "crypto_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	hrtCodec, err := crypto.NewHRT1Codec(crypto.HRT1Config{
		Secret: cookieSecret,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "proxy", &cliError{
			Code:    "crypto_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	stateDir := strings.TrimSpace(opts.stateDir)
	if stateDir == "" {
		stateDir = defaultProxyStateDir
	}
	// Owner Decision A2: bench-proxy owns its standalone FK-free revocations.db
	// and never opens control.db.
	revStore, err := db.OpenRevocationStore(filepath.Join(stateDir, "revocations.db"))
	if err != nil {
		writeError(stderr, opts.jsonOutput, "proxy", &cliError{
			Code:    "revocation_store_failed",
			Message: err.Error(),
		})
		return exitFailure
	}
	defer func() { _ = revStore.Close() }()

	logger := newDaemonLogger(stderr)

	p, err := proxy.New(proxy.Config{
		PublicOrigin:        manifest.PublicOrigin,
		ResourceID:          proxy.DefaultResourceID,
		ACAIVerifier:        acaiVerifier,
		ARISigner:           ariSigner,
		HRTCodec:            hrtCodec,
		RoutesPath:          strings.TrimSpace(opts.routesPath),
		OperatorSocket:      opts.operatorSocket,
		GuestSocketRoot:     opts.guestSocketRoot,
		OperatorPrincipal:   manifest.Identity.AdminHostPrincipal,
		ProvisionSocketPath: strings.TrimSpace(opts.provisionSocket),
		RevocationStore:     revStore,
		Logger:              logger,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "proxy", &cliError{
			Code:    "proxy_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	controlSrv, err := proxy.StartControlServer(proxy.ControlConfig{
		SocketPath:      strings.TrimSpace(opts.controlSocket),
		Proxy:           p,
		RevocationStore: revStore,
		Logger:          logger,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "proxy", &cliError{
			Code:    "control_socket_failed",
			Message: err.Error(),
		})
		return exitFailure
	}
	defer func() { _ = controlSrv.Close() }()

	stopSIGHUP := controlSrv.InstallSIGHUPHandler(ctx, func(res proxy.ReloadResult, reloadErr error) {
		if reloadErr != nil {
			logger.Warn("proxy SIGHUP reload failed", "error", reloadErr)
			return
		}
		logger.Info("proxy SIGHUP reload completed",
			"routes_count", res.RoutesCount,
			"active_revocations", res.ActiveRevocations,
			"closed_connections", res.ClosedConnections,
		)
	})
	defer stopSIGHUP()

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "proxy", &cliError{
			Code:    "listen_failed",
			Message: fmt.Sprintf("listen %s: %v", listenAddr, err),
		})
		return exitFailure
	}

	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	logger.Info("bench-proxy started",
		"listen", ln.Addr().String(),
		"control_socket", controlSrv.SocketPath(),
		"routes_path", p.RoutesPath(),
	)

	serveErrCh := make(chan error, 1)
	go func() {
		err := httpSrv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
			return
		}
		serveErrCh <- nil
	}()

	select {
	case serveErr := <-serveErrCh:
		if serveErr != nil {
			writeError(stderr, opts.jsonOutput, "proxy", &cliError{
				Code:    "serve_failed",
				Message: serveErr.Error(),
			})
			return exitFailure
		}
		return exitOK
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), daemonShutdownTimeout)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		p.CloseActiveWebSockets()
		<-serveErrCh
		logger.Info("bench-proxy stopped cleanly")
		return exitOK
	}
}

func runEgress(ctx context.Context, opts *cmdOptions, _ io.Reader, _, stderr io.Writer) int {
	manifest, err := config.LoadManifest(opts.configPath)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "egress", &cliError{
			Code:    "config_error",
			Message: err.Error(),
		})
		return exitFailure
	}

	allowedPeers := parseCSVEnv("ALLOWED_PEER_IPS")
	egressCfg := egress.ConfigFromManifest(manifest.Egress, allowedPeers)

	if listenOverride := strings.TrimSpace(opts.listenAddr); listenOverride != "" {
		egressCfg.BindAddr = listenOverride
		if strings.HasPrefix(listenOverride, "/") || strings.HasPrefix(listenOverride, "unix://") {
			egressCfg.Transport = egress.TransportUnixSocket
		} else if _, _, splitErr := net.SplitHostPort(listenOverride); splitErr == nil {
			egressCfg.Transport = egress.TransportHostBridge
		}
	}

	socketGroup := strings.TrimSpace(opts.socketGroup)
	if socketGroup == "" {
		socketGroup = strings.TrimSpace(os.Getenv("ANVIL_EGRESS_SOCKET_GROUP"))
	}
	egressCfg.SocketGroup = socketGroup
	egressCfg.LogOutput = stderr

	ep, err := egress.New(egressCfg)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "egress", &cliError{
			Code:    "egress_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	ln, err := ep.Listen()
	if err != nil {
		writeError(stderr, opts.jsonOutput, "egress", &cliError{
			Code:    "listen_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	logger := newDaemonLogger(stderr)
	logger.Info("bench-egress started",
		"transport", egressCfg.Transport,
		"bind_addr", ln.Addr().String(),
	)

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- ep.Serve(ln)
	}()

	select {
	case serveErr := <-serveErrCh:
		if serveErr != nil {
			writeError(stderr, opts.jsonOutput, "egress", &cliError{
				Code:    "serve_failed",
				Message: serveErr.Error(),
			})
			return exitFailure
		}
		return exitOK
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), daemonShutdownTimeout)
		defer cancel()
		_ = ep.Shutdown(shutdownCtx)
		<-serveErrCh
		logger.Info("bench-egress stopped cleanly")
		return exitOK
	}
}

func runAPI(ctx context.Context, opts *cmdOptions, _ io.Reader, _, stderr io.Writer) int {
	manifest, err := config.LoadManifest(opts.configPath)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "api", &cliError{
			Code:    "config_error",
			Message: err.Error(),
		})
		return exitFailure
	}

	publicHost, err := originHost(manifest.PublicOrigin)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "api", &cliError{
			Code:    "config_error",
			Message: err.Error(),
		})
		return exitFailure
	}

	hmacKey, err := loadAPIIdentityHMACKey(opts.identityKeyFile)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "api", &cliError{
			Code:    "key_load_failed",
			Message: err.Error(),
		})
		return exitFailure
	}
	defer zeroSecretBytes(hmacKey)

	acaiKID := resolveACAIKID(opts.acaiKID)

	acaiVerifier, err := crypto.NewACAI1Verifier(crypto.ACAI1VerifierConfig{
		Secret:   hmacKey,
		KID:      acaiKID,
		Resource: api.DefaultResourceID,
		Host:     publicHost,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "api", &cliError{
			Code:    "crypto_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	adminSocketPath := strings.TrimSpace(opts.adminSocket)
	if adminSocketPath == "" {
		adminSocketPath = provisioner.DefaultAdminSocketPath
	}
	// Owner Decision A2: bench-api communicates strictly with bench-provisioner
	// over scoped admin.sock and NEVER opens control.db directly.
	adminClient := provisioner.NewUnixAdminClient(adminSocketPath, provisioner.DefaultAdminClientTimeout)

	runtimeOrigin := strings.TrimSpace(opts.runtimeOrigin)
	if runtimeOrigin == "" {
		runtimeOrigin = manifest.PublicOrigin
	}

	var defaultModels []string
	if m := strings.TrimSpace(manifest.AIEngines.DefaultModel); m != "" {
		defaultModels = []string{m}
	}

	benchSvc, err := service.NewBenchService(service.BenchServiceConfig{
		Client:                adminClient,
		PublicOrigin:          manifest.PublicOrigin,
		EmbedURL:              strings.TrimRight(runtimeOrigin, "/") + "/_runtime/",
		RuntimeAdapter:        manifest.Runtime.Adapter,
		AccountURL:            manifest.Identity.AuthOrigin,
		DefaultModels:         defaultModels,
		InternetEgressEnabled: !opts.guestUnits,
		GuestUnits:            opts.guestUnits,
		AutoProvisionOnGet:    true,
		VolumeSizeBytes:       manifest.Storage.VolumeSizeBytes,
		VolumeInodeLimit:      manifest.Storage.VolumeInodeLimit,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "api", &cliError{
			Code:    "service_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	socketRoot := strings.TrimSpace(opts.socketRoot)
	if socketRoot == "" {
		socketRoot = service.DefaultSocketRoot
	}
	routeResolver, err := service.NewRouteResolver(service.RouteResolverConfig{
		Client:     adminClient,
		SocketRoot: socketRoot,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "api", &cliError{
			Code:    "service_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}
	cleanSocketRoot := filepath.Clean(socketRoot)

	logger := newDaemonLogger(stderr)
	bridge, err := swarmbridge.New(swarmbridge.Config{
		Resolver: routeResolver,
		AllowedSocketRoots: []string{
			filepath.Join(cleanSocketRoot, "sandboxes"),
			filepath.Join(cleanSocketRoot, "operator"),
		},
		Logger: logger,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "api", &cliError{
			Code:    "swarmbridge_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}
	defer func() { _ = bridge.Close() }()

	proxyHealthAddr := strings.TrimSpace(opts.proxyHealthAddr)
	if proxyHealthAddr == "" {
		proxyHealthAddr = proxy.DefaultListenAddr
	}
	validatedProxyHealthAddr, err := api.ValidateLoopbackListenAddr(proxyHealthAddr)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "api", &cliError{
			Code:    "invalid_flag",
			Message: fmt.Sprintf("invalid --proxy-health-addr: %v", err),
		})
		return exitFailure
	}

	healthSvc := &api.ProbeHealthService{
		Runner: health.NewRunner(),
		Probes: []health.Probe{
			health.NewProxyDaemonProbe("http://"+validatedProxyHealthAddr+proxy.RouteHealthz, health.DefaultProbeTimeout),
			health.NewProvisionerDaemonProbe(adminSocketPath, health.DefaultProbeTimeout),
		},
	}

	if opts.healthDir != "" {
		if !filepath.IsAbs(opts.healthDir) || filepath.Clean(opts.healthDir) == "/" {
			writeError(stderr, opts.jsonOutput, "api", &cliError{Code: "invalid_flag", Message: "--health-dir requires an absolute non-root directory"})
			return exitFailure
		}
		healthSvc.HostDirectory = opts.healthDir
		healthSvc.BackupLookup = healthSvc.LookupDrill
	}

	adminSvc, err := service.NewAdminService(service.AdminServiceConfig{
		EdgeStatus:                 healthSvc.FleetEdge,
		MemberEnrollmentSocket:     opts.memberEnrollmentSocket,
		Client:                     adminClient,
		ProtectedOperatorPrincipal: manifest.Identity.AdminHostPrincipal,
		AuthOrigin:                 manifest.Identity.AuthOrigin,
		PublicOrigin:               manifest.PublicOrigin,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "api", &cliError{
			Code:    "service_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	var chatState *api.ChatStateStore
	if opts.chatStateDir != "" {
		chatState, err = api.NewChatStateStore(opts.chatStateDir)
		if err != nil {
			writeError(stderr, opts.jsonOutput, "api", &cliError{Code: "service_init_failed", Message: err.Error()})
			return exitFailure
		}
	}
	apiSrv, err := api.NewServer(api.Config{
		ChatState:                  chatState,
		PublicOrigin:               manifest.PublicOrigin,
		RuntimeOrigin:              runtimeOrigin,
		ResourceID:                 api.DefaultResourceID,
		ACAIVerifier:               acaiVerifier,
		ProtectedOperatorPrincipal: manifest.Identity.AdminHostPrincipal,
		BenchService:               benchSvc,
		AdminService:               adminSvc,
		HealthService:              healthSvc,
		SwarmBridge:                bridge,
		AuditRecorder:              benchSvc,
		RevocationChecker:          benchSvc.CheckRevocation,
		UsernameLookup:             benchSvc.LookupUsername,
		Logger:                     logger,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "api", &cliError{
			Code:    "api_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}
	defer func() { _ = apiSrv.Close() }()

	httpSrv, err := api.NewHTTPServer(opts.listenAddr, apiSrv)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "api", &cliError{
			Code:    "invalid_listen",
			Message: err.Error(),
		})
		return exitFailure
	}

	ln, err := net.Listen("tcp", httpSrv.Addr)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "api", &cliError{
			Code:    "listen_failed",
			Message: fmt.Sprintf("listen %s: %v", httpSrv.Addr, err),
		})
		return exitFailure
	}

	logger.Info("bench-api started",
		"listen", ln.Addr().String(),
		"admin_socket", adminSocketPath,
	)

	serveErrCh := make(chan error, 1)
	go func() {
		err := httpSrv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
			return
		}
		serveErrCh <- nil
	}()

	select {
	case serveErr := <-serveErrCh:
		if serveErr != nil {
			writeError(stderr, opts.jsonOutput, "api", &cliError{
				Code:    "serve_failed",
				Message: serveErr.Error(),
			})
			return exitFailure
		}
		return exitOK
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), daemonShutdownTimeout)
		defer cancel()
		_ = apiSrv.Close()
		_ = httpSrv.Shutdown(shutdownCtx)
		<-serveErrCh
		logger.Info("bench-api stopped cleanly")
		return exitOK
	}
}

func runProvisioner(ctx context.Context, opts *cmdOptions, _ io.Reader, _, stderr io.Writer) int {
	manifest, err := config.LoadManifest(opts.configPath)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "provisioner", &cliError{
			Code:    "config_error",
			Message: err.Error(),
		})
		return exitFailure
	}

	logger := newDaemonLogger(stderr)

	dbPath := resolveControlDBPath(manifest, opts.dbPath)
	ownersPath := resolveOwnersMirrorPath(manifest, opts.ownersPath)

	store, err := db.Open(dbPath)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "provisioner", &cliError{
			Code:    "db_open_failed",
			Message: err.Error(),
		})
		return exitFailure
	}
	defer func() { _ = store.Close() }()

	volMgr := newStorageManager()
	mountsDir := filepath.Join(manifest.Storage.DataRoot, "mounts")
	if recovered, recErr := volMgr.RecoverStaleFreezes(ctx, mountsDir); recErr != nil {
		logger.Warn("stale freeze recovery completed with warnings", "mounts_dir", mountsDir, "error", recErr)
	} else if len(recovered) > 0 {
		logger.Info("recovered stale volume freezes on startup", "sandboxes", recovered)
	}

	dropper := provisioner.OSPrivilegeDropper{}
	runtimeCred := provisioner.RuntimeCredential{
		UID: provisioner.DefaultRuntimeUID,
		GID: provisioner.DefaultRuntimeGID,
	}

	droppedRunner, err := provisioner.NewDroppedSandboxRunner(dropper, runtimeCred)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "provisioner", &cliError{
			Code:    "provisioner_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	sandboxDriver, err := sandbox.NewOpenShellDriver(sandbox.OpenShellConfig{
		Runner: droppedRunner,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "provisioner", &cliError{
			Code:    "sandbox_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	roster, err := service.NewDBGrantRoster(service.DBGrantRosterConfig{
		Store: store,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "provisioner", &cliError{
			Code:    "roster_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	// Unit guests run in PID 1's mount namespace, outside the provisioner's.
	var mountUnits string
	if opts.guestUnits {
		mountUnits = "/etc/systemd/system"
	}
	volEnsurer, err := service.NewStorageVolumeEnsurer(service.StorageVolumeEnsurerConfig{
		UnitsDir:         mountUnits,
		Manager:          volMgr,
		DataRoot:         manifest.Storage.DataRoot,
		OwnersPath:       ownersPath,
		MinHostFreeBytes: manifest.Storage.MinHostFreeBytes,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "provisioner", &cliError{
			Code:    "storage_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	keyDir := strings.TrimSpace(opts.keyDir)
	if keyDir == "" {
		keyDir = filepath.Join(manifest.Storage.DataRoot, "provisioner", "keys")
	}

	routerKeys, err := provisioner.NewDroppedRouterKeyClient(dropper, manifest.AIEngines.RouterURL, keyDir, runtimeCred)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "provisioner", &cliError{
			Code:    "router_keys_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	forwardUnits, err := provisioner.NewDroppedForwardUnitManager(dropper, runtimeCred)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "provisioner", &cliError{
			Code:    "forward_units_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	var idBuilder provisioner.IdentityLayerBuilder
	pubKeyPath := strings.TrimSpace(opts.publicKeyPath)
	if pubKeyPath != "" {
		idBuilder, err = service.NewOfflineIdentityLayerBuilder(service.OfflineIdentityLayerBuilderConfig{
			PublicKeyPath: pubKeyPath,
			Runner:        droppedRunner,
		})
		if err != nil {
			writeError(stderr, opts.jsonOutput, "provisioner", &cliError{
				Code:    "identity_layer_init_failed",
				Message: err.Error(),
			})
			return exitFailure
		}
	} else if _, statErr := os.Lstat(defaultProxyPubKeyPath); statErr == nil {
		if b, bErr := service.NewOfflineIdentityLayerBuilder(service.OfflineIdentityLayerBuilderConfig{
			PublicKeyPath: defaultProxyPubKeyPath,
			Runner:        droppedRunner,
		}); bErr == nil {
			idBuilder = b
		} else {
			logger.Warn("skipping default identity layer public key", "path", defaultProxyPubKeyPath, "error", bErr)
		}
	}

	var memEnroller provisioner.MemoryEnroller
	if manifest.AIEngines.AutoEnrollMemory {
		memEnroller, err = service.NewHTTPMemoryEnroller(service.HTTPMemoryEnrollerConfig{
			BaseURL:        strings.TrimSpace(os.Getenv("ANVIL_MEMORY_URL")),
			AdminTokenFile: strings.TrimSpace(os.Getenv("ANVIL_MEMORY_TOKEN_FILE")),
			KeyDir:         keyDir,
		})
		if err != nil {
			writeError(stderr, opts.jsonOutput, "provisioner", &cliError{
				Code:    "memory_enroller_init_failed",
				Message: err.Error(),
			})
			return exitFailure
		}
	}

	provisionSocketPath := strings.TrimSpace(opts.socketPath)
	if provisionSocketPath == "" {
		provisionSocketPath = provisioner.DefaultProvisionSocketPath
	}
	adminSocketPath := strings.TrimSpace(opts.adminSocket)
	if adminSocketPath == "" {
		adminSocketPath = provisioner.DefaultAdminSocketPath
	}
	controlSocketPath := strings.TrimSpace(opts.controlSocket)
	if controlSocketPath == "" {
		controlSocketPath = proxy.DefaultControlSocketPath
	}
	routesPath := strings.TrimSpace(opts.routesPath)
	if routesPath == "" {
		routesPath = filepath.Join(filepath.Dir(provisionSocketPath), "routes.json")
	}

	egressSocket := strings.TrimSpace(opts.egressSocket)
	if egressSocket == "" && manifest.Egress.Transport == config.EgressTransportUnixSocket {
		egressSocket = strings.TrimPrefix(manifest.Egress.BindAddr, "unix://")
	}

	provCfg := provisioner.ConfigFromManifest(manifest)
	provCfg.GuestUnits = opts.guestUnits
	provCfg.Store = store
	provCfg.OwnersPath = ownersPath
	provCfg.ProviderStateDir = filepath.Join(manifest.Storage.DataRoot, "provisioner", "provider-state")
	provCfg.Sandbox = sandboxDriver
	provCfg.Roster = roster
	provCfg.Volumes = volEnsurer
	provCfg.IdentityLayers = idBuilder
	provCfg.RouterKeys = routerKeys
	provCfg.Memory = memEnroller
	provCfg.ForwardUnits = forwardUnits
	provCfg.Control = &provisioner.UnixControlClient{SocketPath: controlSocketPath}
	provCfg.Routes = &provisioner.AtomicRouteFileWriter{Path: routesPath}
	provCfg.RuntimeCredential = &runtimeCred
	provCfg.EgressSocketPath = egressSocket
	if strings.TrimSpace(opts.sandboxesDir) != "" {
		provCfg.SandboxRunDirParent = strings.TrimSpace(opts.sandboxesDir)
	}
	provCfg.Logger = logger

	prov, err := provisioner.New(provCfg)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "provisioner", &cliError{
			Code:    "provisioner_init_failed",
			Message: err.Error(),
		})
		return exitFailure
	}
	defer func() { _ = prov.Close() }()

	sockSrv, err := provisioner.StartSocketServer(provisioner.SocketConfig{
		SocketPath:  provisionSocketPath,
		Provisioner: prov,
		Logger:      logger,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "provisioner", &cliError{
			Code:    "provision_socket_failed",
			Message: err.Error(),
		})
		return exitFailure
	}
	defer func() { _ = sockSrv.Close() }()

	adminSrv, err := provisioner.StartAdminSocketServer(provisioner.AdminSocketConfig{
		SocketPath:  adminSocketPath,
		Provisioner: prov,
		BackupFunc:  makeProvisionerBackupFunc(manifest, store, volMgr),
		Logger:      logger,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "provisioner", &cliError{
			Code:    "admin_socket_failed",
			Message: err.Error(),
		})
		return exitFailure
	}
	defer func() { _ = adminSrv.Close() }()

	logger.Info("bench-provisioner started",
		"provision_socket", sockSrv.SocketPath(),
		"admin_socket", adminSrv.SocketPath(),
		"routes_path", routesPath,
		"db_path", store.Path(),
	)

	if opts.upgradeExisting {
		report, upErr := prov.UpgradeExisting(ctx)
		if upErr != nil && ctx.Err() == nil {
			logger.Warn("explicit upgrade-existing pass completed with errors",
				"upgraded", len(report.Upgraded),
				"error", upErr,
			)
		} else {
			logger.Info("explicit upgrade-existing pass completed",
				"upgraded", len(report.Upgraded),
				"up_to_date", len(report.UpToDate),
			)
		}
	}

	if err := prov.RunReconciler(ctx); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		writeError(stderr, opts.jsonOutput, "provisioner", &cliError{
			Code:    "reconciler_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	logger.Info("bench-provisioner stopped cleanly")
	return exitOK
}

func makeProvisionerBackupFunc(manifest *config.Manifest, store *db.Store, volMgr *storage.Manager) provisioner.AdminBackupFunc {
	return func(ctx context.Context, sandboxID string) (provisioner.AdminBackupRecord, error) {
		rec, err := store.GetVolumeReceipt(ctx, sandboxID)
		if err != nil {
			return provisioner.AdminBackupRecord{}, err
		}
		res, err := volMgr.BackupVolume(ctx, storage.BackupRequest{
			SandboxID:    sandboxID,
			Method:       manifest.Backup.Method,
			MountTarget:  rec.MountTarget,
			ImagePath:    rec.ImagePath,
			TargetDir:    manifest.Backup.TargetDir,
			PasswordFile: manifest.Backup.PasswordFile,
			Store:        store,
		})
		if err != nil {
			return provisioner.AdminBackupRecord{}, err
		}
		return provisioner.AdminBackupRecord{
			SnapshotID: res.SnapshotID,
			SandboxID:  res.SandboxID,
			Method:     res.Method,
			CreatedAt:  res.CreatedAt,
			SizeBytes:  res.SizeBytes,
			Checksum:   res.Checksum,
			Status:     res.Status,
		}, nil
	}
}

func originHost(rawOrigin string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawOrigin))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid public_origin %q", rawOrigin)
	}
	return u.Host, nil
}

func resolveControlDBPath(manifest *config.Manifest, override string) string {
	if p := strings.TrimSpace(override); p != "" {
		return p
	}
	return filepath.Join(manifest.Storage.DataRoot, "provisioner", "control.db")
}

func resolveOwnersMirrorPath(manifest *config.Manifest, override string) string {
	if p := strings.TrimSpace(override); p != "" {
		return p
	}
	if filepath.Clean(manifest.Storage.DataRoot) == defaultDataRootPath {
		return defaultOwnersMirrorPath
	}
	return filepath.Join(manifest.Storage.DataRoot, "provisioner", "owners.json")
}

func parseCSVEnv(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func loadAPIIdentityHMACKey(explicitFile string) ([]byte, error) {
	if p := strings.TrimSpace(explicitFile); p != "" {
		return api.LoadPerResourceHMACKey(p)
	}
	for _, envName := range []string{"BENCH_API_HMAC_KEY", "ANVIL_CONNECT_IDENTITY_KEY", "ANVIL_BENCH_API_HMAC_KEY"} {
		if val := strings.TrimSpace(os.Getenv(envName)); val != "" {
			return decodeHMACSecretValue(val)
		}
	}
	return api.LoadPerResourceHMACKey(defaultAPIIdentityFile)
}

func resolveACAIKID(flagVal string) string {
	if kid := strings.TrimSpace(flagVal); kid != "" {
		return kid
	}
	if envKID := strings.TrimSpace(os.Getenv("ANVIL_ACAI_KID")); envKID != "" {
		return envKID
	}
	return defaultACAIKID
}

func loadDaemonHMACKeyFile(filePath string) ([]byte, error) {
	if strings.EqualFold(filepath.Base(filePath), "gateway.env") {
		return nil, errors.New("shared gateway.env is forbidden; use dedicated per-service key files")
	}
	raw, err := readRegularNoSymlinkBounded(filePath, maxDaemonKeyFileBytes, true)
	if err != nil {
		return nil, err
	}
	defer zeroSecretBytes(raw)

	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	var nonEmpty []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		nonEmpty = append(nonEmpty, trimmed)
	}
	if len(nonEmpty) != 1 {
		return nil, fmt.Errorf("expected single key entry in %q", filepath.Base(filePath))
	}
	val := nonEmpty[0]
	if eq := strings.IndexByte(val, '='); eq >= 0 {
		val = strings.TrimSpace(val[eq+1:])
		val = strings.Trim(val, `"'`)
	}
	return decodeHMACSecretValue(val)
}

func decodeHMACSecretValue(val string) ([]byte, error) {
	val = strings.TrimSpace(val)
	if len(val) >= 64 && len(val)%2 == 0 {
		if decoded, err := hex.DecodeString(val); err == nil && len(decoded) >= crypto.MinHMACKeyBytes {
			return decoded, nil
		}
	}
	secret := []byte(val)
	if len(secret) < crypto.MinHMACKeyBytes {
		return nil, fmt.Errorf("HMAC key must be at least %d bytes", crypto.MinHMACKeyBytes)
	}
	return secret, nil
}

func zeroSecretBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
