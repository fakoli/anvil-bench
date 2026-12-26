package initcli

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/fakoli/anvil-bench/internal/config"
)

// Sentinel errors wrapped by structured *Error values.
var (
	ErrManifestExists   = errors.New("manifest already exists")
	ErrSymlinkTarget    = errors.New("target path traverses or references a symlink")
	ErrInvalidInput     = errors.New("invalid wizard input")
	ErrValidationFailed = errors.New("manifest validation failed")
	ErrAborted          = errors.New("initialization aborted by user")
)

// Default synthetic, public-safe deployment values.
const (
	DefaultPublicOrigin             = "https://bench.example.test"
	DefaultAuthOrigin               = "https://auth.example.test"
	DefaultCloudflareZoneName       = "example.test"
	DefaultCloudflareAccountID      = "00000000000000000000000000000000"
	DefaultCloudflareTunnelID       = "00000000-0000-4000-8000-000000000000"
	DefaultCloudflareCAPoolPath     = "/etc/anvil-bench/edge/cloudflare-origin-ca.pem"
	DefaultCloudflareTokenCredName  = "cloudflared-tunnel-token"
	DefaultCloudflareCaddyListen    = "127.0.0.1:19443"
	DefaultDirectACMECaddyListen    = ":443"
	DefaultBundledConnectManifest   = "/etc/anvil-bench/connect/manifest.json"
	DefaultSharedConnectManifest    = "/etc/anvil-connect/manifest.json"
	DefaultDataRoot                 = "/var/lib/anvil-bench"
	DefaultEgressUnixSocketPath     = "/run/anvil-bench/egress/egress.sock"
	DefaultEgressHostBridgeBindAddr = "127.0.0.1:18471"
	DefaultRouterURL                = "http://127.0.0.1:18480"
	DefaultModel                    = "anvil/llm.primary"
	DefaultBackupSchedule           = "daily"
	DefaultBackupTargetDir          = "/var/backups/anvil-bench"

	defaultVolumeSizeBytes  int64 = 16 * 1024 * 1024 * 1024 // 16 GiB
	defaultVolumeInodeLimit int64 = 524288
	defaultTmpSizeBytes     int64 = 512 * 1024 * 1024       // 512 MiB
	defaultMinHostFreeBytes int64 = 20 * 1024 * 1024 * 1024 // 20 GiB
	defaultMaxSandboxes     int   = 16
	defaultPortMin          int   = 19000
	defaultPortMax          int   = 19127
	defaultCPUs             int   = 4
	defaultMemoryBytes      int64 = 4 * 1024 * 1024 * 1024 // 4 GiB
	defaultRetentionDays    int   = 30

	maxPromptAttempts = 3
)

// Error represents a structured init wizard error suitable for JSON and CLI output.
type Error struct {
	Code    string                   `json:"code"`
	Message string                   `json:"message"`
	Path    string                   `json:"path,omitempty"`
	Issues  []config.ValidationIssue `json:"issues,omitempty"`
	cause   error
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Path != "" {
		return fmt.Sprintf("[%s] %s (%s)", e.Code, e.Message, e.Path)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

type jsonErrorEnvelope struct {
	OK      bool   `json:"ok"`
	Command string `json:"command"`
	Error   *Error `json:"error"`
}

// Options configures a single invocation of the interactive init wizard.
type Options struct {
	ConfigPath   string
	OutputDir    string
	BinaryPath   string
	EdgeMode     string
	IdentityMode string
	Yes          bool
	DryRun       bool
	JSON         bool
	Force        bool
	Stdin        io.Reader
	Stdout       io.Writer
	Stderr       io.Writer
}

// Result holds the validated manifest, rendered four-UID systemd units, and
// secret-file references produced by the init wizard.
type Result struct {
	OK               bool              `json:"ok"`
	Command          string            `json:"command"`
	DryRun           bool              `json:"dry_run"`
	ManifestPath     string            `json:"manifest_path"`
	UnitDir          string            `json:"unit_dir"`
	WrittenFiles     []string          `json:"written_files"`
	Manifest         *config.Manifest  `json:"manifest"`
	RenderedUnits    []RenderedUnit    `json:"rendered_units"`
	SecretReferences []SecretReference `json:"secret_references"`
}

// DefaultManifest returns a schema-valid, public-safe default Manifest for the
// selected edge and identity modes.
func DefaultManifest(edgeMode, identityMode string) (*config.Manifest, error) {
	if edgeMode == "" {
		edgeMode = config.DefaultEdgeMode
	}
	if identityMode == "" {
		identityMode = config.DefaultIdentityMode
	}

	var edgeCfg config.EdgeConfig
	switch edgeMode {
	case config.EdgeModeCloudflare, config.EdgeModeDirectACME:
		applyEdgeModeDefaults(&edgeCfg, edgeMode)
	default:
		return nil, &Error{
			Code:    "invalid_input",
			Message: fmt.Sprintf("invalid edge mode %q: must be %q or %q", edgeMode, config.EdgeModeCloudflare, config.EdgeModeDirectACME),
			cause:   ErrInvalidInput,
		}
	}

	var connectPath string
	switch identityMode {
	case config.IdentityModeBundledConnect:
		connectPath = DefaultBundledConnectManifest
	case config.IdentityModeSharedConnect:
		connectPath = DefaultSharedConnectManifest
	default:
		return nil, &Error{
			Code:    "invalid_input",
			Message: fmt.Sprintf("invalid identity mode %q: must be %q or %q", identityMode, config.IdentityModeBundledConnect, config.IdentityModeSharedConnect),
			cause:   ErrInvalidInput,
		}
	}

	return &config.Manifest{
		Schema:       config.SchemaVersion,
		PublicOrigin: DefaultPublicOrigin,
		Edge:         edgeCfg,
		Identity: config.IdentityConfig{
			Mode:                identityMode,
			ConnectManifestPath: connectPath,
			AuthOrigin:          DefaultAuthOrigin,
		},
		Storage: config.StorageConfig{
			DataRoot:         DefaultDataRoot,
			VolumeSizeBytes:  defaultVolumeSizeBytes,
			VolumeInodeLimit: defaultVolumeInodeLimit,
			TmpSizeBytes:     defaultTmpSizeBytes,
			MinHostFreeBytes: defaultMinHostFreeBytes,
			MaxSandboxes:     defaultMaxSandboxes,
		},
		Egress: config.EgressConfig{
			Transport:             config.DefaultEgressTransport,
			BindAddr:              DefaultEgressUnixSocketPath,
			AllowedPorts:          []int{80, 443},
			AllowDirectRegistries: config.DefaultAllowDirectRegistries,
		},
		Runtime: config.RuntimeConfig{
			Adapter:           config.RuntimeAdapterPiRoam,
			SandboxBackend:    config.SandboxBackendOpenShell,
			PortMin:           defaultPortMin,
			PortMax:           defaultPortMax,
			CPUs:              defaultCPUs,
			MemoryBytes:       defaultMemoryBytes,
			AnvilStateEnabled: true,
			SwarmEnabled:      true,
		},
		AIEngines: config.AIEnginesConfig{
			RouterURL:        DefaultRouterURL,
			DefaultModel:     DefaultModel,
			AutoEnrollMemory: true,
		},
		Backup: config.BackupConfig{
			Enabled:       true,
			Method:        config.DefaultBackupMethod,
			Schedule:      DefaultBackupSchedule,
			RetentionDays: defaultRetentionDays,
			TargetDir:     DefaultBackupTargetDir,
		},
	}, nil
}

// Run executes the init wizard, validates the resulting manifest through
// internal/config, renders the four-UID systemd units and secret-file
// references, and optionally writes files atomically without following symlinks.
func Run(opts Options) (*Result, error) {
	if opts.Stdin == nil {
		opts.Stdin = strings.NewReader("")
	}
	if opts.Stdout == nil {
		opts.Stdout = io.Discard
	}
	if opts.Stderr == nil {
		opts.Stderr = io.Discard
	}
	if strings.TrimSpace(opts.BinaryPath) == "" {
		opts.BinaryPath = DefaultBinaryPath
	} else {
		absBin, absErr := resolveAbsoluteArgPath("binary_path", opts.BinaryPath)
		if absErr != nil {
			return nil, absErr
		}
		opts.BinaryPath = absBin
	}

	manifestPath, unitDir, err := resolveOutputPaths(opts.ConfigPath, opts.OutputDir)
	if err != nil {
		return nil, err
	}

	manifest, err := DefaultManifest(opts.EdgeMode, opts.IdentityMode)
	if err != nil {
		return nil, err
	}

	// Fail closed upfront on symlinked paths or existing targets without --force.
	if err := checkTargetPathSafe(manifestPath, !opts.Force); err != nil {
		return nil, err
	}
	for _, unitName := range []string{UnitProxy, UnitEgress, UnitAPI, UnitProvisioner} {
		if err := checkTargetPathSafe(filepath.Join(unitDir, unitName), !opts.Force); err != nil {
			return nil, err
		}
	}

	if !opts.Yes {
		promptOut := opts.Stdout
		if opts.JSON {
			promptOut = opts.Stderr
		}
		if err := runInteractiveWizard(manifest, opts.Stdin, promptOut, opts.DryRun); err != nil {
			return nil, err
		}
	}

	manifestBytes, err := MarshalManifest(manifest)
	if err != nil {
		return nil, err
	}

	units, err := RenderSystemdUnits(manifest, manifestPath, unitDir, opts.BinaryPath)
	if err != nil {
		return nil, err
	}
	secretRefs := BuildSecretReferences(manifest)

	writtenFiles := make([]string, 0, 1+len(units))
	if !opts.DryRun {
		if err := writeFileAtomicNoSymlink(manifestPath, manifestBytes, manifestFileMode, opts.Force); err != nil {
			return nil, err
		}
		writtenFiles = append(writtenFiles, manifestPath)
		for _, u := range units {
			if err := writeFileAtomicNoSymlink(u.Path, []byte(u.Content), unitFileMode, opts.Force); err != nil {
				return nil, err
			}
			writtenFiles = append(writtenFiles, u.Path)
		}
	}

	res := &Result{
		OK:               true,
		Command:          "init",
		DryRun:           opts.DryRun,
		ManifestPath:     manifestPath,
		UnitDir:          unitDir,
		WrittenFiles:     writtenFiles,
		Manifest:         manifest,
		RenderedUnits:    units,
		SecretReferences: secretRefs,
	}

	if opts.JSON {
		enc := json.NewEncoder(opts.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return nil, &Error{
				Code:    "io_error",
				Message: fmt.Sprintf("failed to encode JSON output: %v", err),
				cause:   err,
			}
		}
	} else {
		writeHumanSummary(opts.Stdout, res)
	}

	return res, nil
}

// RunArgs parses CLI flags for `anvil-bench init`, executes Run, and emits
// structured JSON or human-readable diagnostics on failure.
func RunArgs(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}

	opts := Options{
		EdgeMode:     config.DefaultEdgeMode,
		IdentityMode: config.DefaultIdentityMode,
		BinaryPath:   DefaultBinaryPath,
		Stdin:        stdin,
		Stdout:       stdout,
		Stderr:       stderr,
	}

	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opts.ConfigPath, "config", "", "Path to write the deployment manifest")
	fs.StringVar(&opts.OutputDir, "output-dir", "", "Directory for rendered deployment artifacts")
	fs.StringVar(&opts.BinaryPath, "binary-path", DefaultBinaryPath, "Path to the anvil-bench binary for rendered systemd units")
	fs.StringVar(&opts.EdgeMode, "edge-mode", config.DefaultEdgeMode, "Edge ingress mode: cloudflare or direct-acme")
	fs.StringVar(&opts.IdentityMode, "identity-mode", config.DefaultIdentityMode, "Identity mode: bundled-connect or shared-connect")
	fs.BoolVar(&opts.Yes, "yes", false, "Accept defaults non-interactively")
	fs.BoolVar(&opts.DryRun, "dry-run", false, "Validate and render without writing files")
	fs.BoolVar(&opts.JSON, "json", false, "Emit machine-readable JSON output")
	fs.BoolVar(&opts.Force, "force", false, "Allow overwriting an existing manifest")

	// Pre-scan for --json so unknown/early invalid flags still emit JSON errors.
	jsonPref := detectJSONPreference(args)

	if err := fs.Parse(args); err != nil {
		emitError(stderr, jsonPref, &Error{
			Code:    "invalid_flag",
			Message: err.Error(),
			cause:   ErrInvalidInput,
		})
		return 2
	}
	if fs.NArg() > 0 {
		emitError(stderr, opts.JSON || jsonPref, &Error{
			Code:    "unexpected_argument",
			Message: fmt.Sprintf("unexpected positional argument %q", fs.Arg(0)),
			cause:   ErrInvalidInput,
		})
		return 2
	}

	if _, err := Run(opts); err != nil {
		var initErr *Error
		if !errors.As(err, &initErr) {
			initErr = &Error{
				Code:    "init_failed",
				Message: err.Error(),
				cause:   err,
			}
		}
		emitError(stderr, opts.JSON, initErr)
		return 1
	}
	return 0
}

func detectJSONPreference(args []string) bool {
	jsonMode := false
	for _, arg := range args {
		if arg == "--" {
			break
		}
		switch {
		case arg == "--json" || arg == "-json":
			jsonMode = true
		case strings.HasPrefix(arg, "--json=") || strings.HasPrefix(arg, "-json="):
			val, err := strconv.ParseBool(arg[strings.IndexByte(arg, '=')+1:])
			if err == nil {
				jsonMode = val
			}
		}
	}
	return jsonMode
}

func resolveAbsoluteArgPath(field, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", &Error{
			Code:    "invalid_path",
			Message: fmt.Sprintf("%s must not be empty", field),
			Path:    raw,
			cause:   ErrInvalidInput,
		}
	}
	for _, seg := range strings.Split(trimmed, string(filepath.Separator)) {
		if seg == ".." {
			return "", &Error{
				Code:    "invalid_path",
				Message: fmt.Sprintf("%s %q must not contain parent traversal", field, raw),
				Path:    raw,
				cause:   ErrInvalidInput,
			}
		}
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", &Error{
			Code:    "io_error",
			Message: fmt.Sprintf("failed to resolve absolute path for %s %q: %v", field, raw, err),
			Path:    raw,
			cause:   err,
		}
	}
	if err := validateSystemdArgPath(field, abs); err != nil {
		return "", err
	}
	return abs, nil
}

func resolveOutputPaths(configPath, outputDir string) (manifestPath, unitDir string, err error) {
	cfg := strings.TrimSpace(configPath)
	out := strings.TrimSpace(outputDir)

	switch {
	case out != "" && cfg == "":
		absOut, absErr := resolveAbsoluteArgPath("output_dir", out)
		if absErr != nil {
			return "", "", absErr
		}
		manifestPath = filepath.Join(absOut, "manifest.json")
		unitDir = filepath.Join(absOut, "systemd")
	case out != "" && cfg != "":
		absCfg, absErr := resolveAbsoluteArgPath("manifest_path", cfg)
		if absErr != nil {
			return "", "", absErr
		}
		absOut, absErr := resolveAbsoluteArgPath("output_dir", out)
		if absErr != nil {
			return "", "", absErr
		}
		manifestPath = absCfg
		unitDir = filepath.Join(absOut, "systemd")
	case out == "" && cfg != "":
		absCfg, absErr := resolveAbsoluteArgPath("manifest_path", cfg)
		if absErr != nil {
			return "", "", absErr
		}
		manifestPath = absCfg
		unitDir = filepath.Join(filepath.Dir(absCfg), "systemd")
	default:
		manifestPath = DefaultConfigPath
		unitDir = DefaultSystemdDir
	}

	if err := checkOutputPathCollisions(manifestPath, unitDir); err != nil {
		return "", "", err
	}
	return manifestPath, unitDir, nil
}

func checkOutputPathCollisions(manifestPath, unitDir string) error {
	if manifestPath == unitDir {
		return &Error{
			Code:    "invalid_path",
			Message: fmt.Sprintf("manifest path %q collides with systemd unit directory %q", manifestPath, unitDir),
			Path:    manifestPath,
			cause:   ErrInvalidInput,
		}
	}
	if manifestPath == string(filepath.Separator) || strings.HasPrefix(unitDir, manifestPath+string(filepath.Separator)) {
		return &Error{
			Code:    "invalid_path",
			Message: fmt.Sprintf("manifest path %q overlaps as an ancestor of systemd unit directory %q", manifestPath, unitDir),
			Path:    manifestPath,
			cause:   ErrInvalidInput,
		}
	}
	for _, unitName := range []string{UnitProxy, UnitEgress, UnitAPI, UnitProvisioner} {
		unitPath := filepath.Join(unitDir, unitName)
		if manifestPath == unitPath {
			return &Error{
				Code:    "invalid_path",
				Message: fmt.Sprintf("manifest path %q collides with rendered systemd unit %q", manifestPath, unitPath),
				Path:    manifestPath,
				cause:   ErrInvalidInput,
			}
		}
	}
	return nil
}

func runInteractiveWizard(m *config.Manifest, in io.Reader, out io.Writer, dryRun bool) error {
	p := &prompter{
		reader: bufio.NewReader(in),
		out:    out,
	}

	fmt.Fprintln(out, "Anvil Bench Setup Wizard")
	fmt.Fprintln(out, "Press Enter to accept the default value in [brackets].")
	fmt.Fprintln(out, "Secrets are never prompted or written; only host secret-file references are emitted.")

	// Step 1: Public Origin & Edge Ingress
	fmt.Fprintln(out, "\n[Step 1/5] Public Origin & Edge Ingress")
	pubOrigin, err := p.promptString("Public HTTPS origin", m.PublicOrigin, nil)
	if err != nil {
		return err
	}
	m.PublicOrigin = pubOrigin

	edgeMode, err := p.promptChoice("Edge ingress mode", m.Edge.Mode, []string{
		config.EdgeModeCloudflare,
		config.EdgeModeDirectACME,
	})
	if err != nil {
		return err
	}
	if edgeMode != m.Edge.Mode {
		applyEdgeModeDefaults(&m.Edge, edgeMode)
	}

	if m.Edge.Mode == config.EdgeModeCloudflare {
		zoneName, err := p.promptString("Cloudflare DNS zone name", m.Edge.Cloudflare.ZoneName, nil)
		if err != nil {
			return err
		}
		m.Edge.Cloudflare.ZoneName = zoneName

		accountID, err := p.promptString("Cloudflare account ID (32 lowercase hex)", m.Edge.Cloudflare.AccountID, nil)
		if err != nil {
			return err
		}
		m.Edge.Cloudflare.AccountID = accountID

		tunnelID, err := p.promptString("Cloudflare tunnel ID (36-char UUID)", m.Edge.Cloudflare.TunnelID, nil)
		if err != nil {
			return err
		}
		m.Edge.Cloudflare.TunnelID = tunnelID

		credName, err := p.promptString("Cloudflare tunnel token systemd credential name (reference only)", m.Edge.Cloudflare.TokenCredentialName, nil)
		if err != nil {
			return err
		}
		m.Edge.Cloudflare.TokenCredentialName = credName
	}

	caddyListen, err := p.promptString("Caddy listen address", m.Edge.CaddyListen, nil)
	if err != nil {
		return err
	}
	m.Edge.CaddyListen = caddyListen

	// Step 2: Identity & Anvil Connect
	fmt.Fprintln(out, "\n[Step 2/5] Identity & Anvil Connect")
	idMode, err := p.promptChoice("Identity mode", m.Identity.Mode, []string{
		config.IdentityModeBundledConnect,
		config.IdentityModeSharedConnect,
	})
	if err != nil {
		return err
	}
	if idMode != m.Identity.Mode {
		m.Identity.Mode = idMode
		if idMode == config.IdentityModeSharedConnect {
			m.Identity.ConnectManifestPath = DefaultSharedConnectManifest
		} else {
			m.Identity.ConnectManifestPath = DefaultBundledConnectManifest
		}
	}

	authOrigin, err := p.promptString("Authentication HTTPS origin", m.Identity.AuthOrigin, nil)
	if err != nil {
		return err
	}
	m.Identity.AuthOrigin = authOrigin

	connectPath, err := p.promptString("Anvil Connect manifest path", m.Identity.ConnectManifestPath, nil)
	if err != nil {
		return err
	}
	m.Identity.ConnectManifestPath = connectPath

	adminPrincipal, err := p.promptString("Optional admin host principal (human:<64-hex>, blank to skip)", m.Identity.AdminHostPrincipal, nil)
	if err != nil {
		return err
	}
	m.Identity.AdminHostPrincipal = adminPrincipal

	// Step 3: Egress & Network Isolation
	fmt.Fprintln(out, "\n[Step 3/5] Egress & Network Isolation")
	egressTransport, err := p.promptChoice("Egress transport", m.Egress.Transport, []string{
		config.EgressTransportUnixSocket,
		config.EgressTransportHostBridge,
	})
	if err != nil {
		return err
	}
	if egressTransport != m.Egress.Transport {
		m.Egress.Transport = egressTransport
		if egressTransport == config.EgressTransportHostBridge {
			m.Egress.BindAddr = DefaultEgressHostBridgeBindAddr
		} else {
			m.Egress.BindAddr = DefaultEgressUnixSocketPath
		}
	}

	egressBind, err := p.promptString("Egress bind address", m.Egress.BindAddr, nil)
	if err != nil {
		return err
	}
	m.Egress.BindAddr = egressBind

	allowDirectReg, err := p.promptBool("Allow direct package registry access", m.Egress.AllowDirectRegistries)
	if err != nil {
		return err
	}
	m.Egress.AllowDirectRegistries = allowDirectReg

	// Step 4: Runtime, Storage & AI Engines
	fmt.Fprintln(out, "\n[Step 4/5] Runtime, Storage & AI Engines")
	adapter, err := p.promptChoice("Runtime adapter", m.Runtime.Adapter, []string{
		config.RuntimeAdapterPiRoam,
		config.RuntimeAdapterHermes,
	})
	if err != nil {
		return err
	}
	m.Runtime.Adapter = adapter

	backend, err := p.promptChoice("Sandbox backend", m.Runtime.SandboxBackend, []string{
		config.SandboxBackendOpenShell,
		config.SandboxBackendFirecracker,
		config.SandboxBackendKata,
	})
	if err != nil {
		return err
	}
	m.Runtime.SandboxBackend = backend

	dataRoot, err := p.promptString("Storage data root", m.Storage.DataRoot, nil)
	if err != nil {
		return err
	}
	m.Storage.DataRoot = dataRoot

	maxSandboxes, err := p.promptInt("Maximum concurrent sandboxes", m.Storage.MaxSandboxes, config.MinMaxSandboxes, config.MaxMaxSandboxes)
	if err != nil {
		return err
	}
	m.Storage.MaxSandboxes = maxSandboxes

	routerURL, err := p.promptString("AI router URL (use 127.0.0.1 for loopback)", m.AIEngines.RouterURL, nil)
	if err != nil {
		return err
	}
	m.AIEngines.RouterURL = routerURL

	defaultModel, err := p.promptString("Default AI model", m.AIEngines.DefaultModel, nil)
	if err != nil {
		return err
	}
	m.AIEngines.DefaultModel = defaultModel

	// Step 5: Crash-Consistent Backups
	fmt.Fprintln(out, "\n[Step 5/5] Crash-Consistent Backups")
	backupEnabled, err := p.promptBool("Enable crash-consistent backups", m.Backup.Enabled)
	if err != nil {
		return err
	}
	m.Backup.Enabled = backupEnabled

	backupMethod, err := p.promptChoice("Backup method", m.Backup.Method, []string{
		config.BackupMethodRestic,
		config.BackupMethodXFSReflink,
		config.BackupMethodBorg,
	})
	if err != nil {
		return err
	}
	m.Backup.Method = backupMethod

	backupTarget, err := p.promptString("Backup target directory", m.Backup.TargetDir, nil)
	if err != nil {
		return err
	}
	m.Backup.TargetDir = backupTarget

	if !dryRun {
		proceed, err := p.promptBool("Write validated manifest and four-UID systemd units", true)
		if err != nil {
			return err
		}
		if !proceed {
			return &Error{
				Code:    "aborted",
				Message: "initialization aborted before writing files",
				cause:   ErrAborted,
			}
		}
	}

	return nil
}

func applyEdgeModeDefaults(edge *config.EdgeConfig, mode string) {
	edge.Mode = mode
	if mode == config.EdgeModeDirectACME {
		edge.CaddyListen = DefaultDirectACMECaddyListen
		edge.LocalTunnelEnabled = false
		edge.TrustCFConnectingIPOnLoopback = false
		edge.Cloudflare = nil
		return
	}
	edge.CaddyListen = DefaultCloudflareCaddyListen
	edge.LocalTunnelEnabled = true
	edge.TrustCFConnectingIPOnLoopback = true
	edge.Cloudflare = &config.CloudflareConfig{
		AccountID:           DefaultCloudflareAccountID,
		ZoneName:            DefaultCloudflareZoneName,
		TunnelID:            DefaultCloudflareTunnelID,
		CAPoolPath:          DefaultCloudflareCAPoolPath,
		TokenCredentialName: DefaultCloudflareTokenCredName,
	}
}

type prompter struct {
	reader *bufio.Reader
	out    io.Writer
}

func (p *prompter) readLine() (string, error) {
	line, err := p.reader.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) {
			if len(line) == 0 {
				return "", &Error{
					Code:    "aborted",
					Message: "unexpected EOF while reading wizard input",
					cause:   ErrAborted,
				}
			}
			return strings.TrimSpace(line), nil
		}
		return "", &Error{
			Code:    "io_error",
			Message: fmt.Sprintf("failed to read wizard input: %v", err),
			cause:   err,
		}
	}
	return strings.TrimSpace(line), nil
}

func (p *prompter) promptString(label, def string, validate func(string) error) (string, error) {
	for attempt := 0; attempt < maxPromptAttempts; attempt++ {
		if def != "" {
			fmt.Fprintf(p.out, "%s [%s]: ", label, def)
		} else {
			fmt.Fprintf(p.out, "%s: ", label)
		}
		val, err := p.readLine()
		if err != nil {
			return "", err
		}
		if val == "" {
			val = def
		}
		if validate == nil {
			return val, nil
		}
		if vErr := validate(val); vErr != nil {
			fmt.Fprintf(p.out, "  invalid value: %v\n", vErr)
			continue
		}
		return val, nil
	}
	return "", &Error{
		Code:    "invalid_input",
		Message: fmt.Sprintf("exceeded maximum attempts for %q", label),
		cause:   ErrInvalidInput,
	}
}

func (p *prompter) promptChoice(label, def string, choices []string) (string, error) {
	allowed := make(map[string]struct{}, len(choices))
	for _, c := range choices {
		allowed[c] = struct{}{}
	}
	promptLabel := fmt.Sprintf("%s (%s)", label, strings.Join(choices, "/"))
	return p.promptString(promptLabel, def, func(v string) error {
		if _, ok := allowed[v]; !ok {
			return fmt.Errorf("must be one of: %s", strings.Join(choices, ", "))
		}
		return nil
	})
}

func (p *prompter) promptBool(label string, def bool) (bool, error) {
	defStr := "false"
	if def {
		defStr = "true"
	}
	val, err := p.promptString(label+" (true/false)", defStr, func(v string) error {
		switch strings.ToLower(v) {
		case "true", "t", "yes", "y", "1", "false", "f", "no", "n", "0":
			return nil
		default:
			return fmt.Errorf("must be true/false or yes/no")
		}
	})
	if err != nil {
		return false, err
	}
	switch strings.ToLower(val) {
	case "true", "t", "yes", "y", "1":
		return true, nil
	default:
		return false, nil
	}
}

func (p *prompter) promptInt(label string, def, minVal, maxVal int) (int, error) {
	val, err := p.promptString(label, strconv.Itoa(def), func(v string) error {
		n, parseErr := strconv.Atoi(v)
		if parseErr != nil {
			return fmt.Errorf("must be an integer")
		}
		if n < minVal || n > maxVal {
			return fmt.Errorf("must be between %d and %d", minVal, maxVal)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	n, _ := strconv.Atoi(val)
	return n, nil
}

func wrapValidationError(err error) *Error {
	var valErr *config.ValidationError
	if errors.As(err, &valErr) {
		return &Error{
			Code:    "validation_failed",
			Message: valErr.Error(),
			Issues:  valErr.Issues,
			cause:   ErrValidationFailed,
		}
	}
	return &Error{
		Code:    "validation_failed",
		Message: err.Error(),
		cause:   ErrValidationFailed,
	}
}

func emitError(w io.Writer, jsonMode bool, err *Error) {
	if jsonMode {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(jsonErrorEnvelope{
			OK:      false,
			Command: "init",
			Error:   err,
		})
		return
	}
	fmt.Fprintf(w, "anvil-bench init: error %s\n", err.Error())
}

func writeHumanSummary(w io.Writer, res *Result) {
	modeLabel := "Applied"
	if res.DryRun {
		modeLabel = "Dry-run (zero files written)"
	}
	fmt.Fprintf(w, "Anvil Bench init complete — %s\n", modeLabel)
	fmt.Fprintf(w, "  Manifest:      %s\n", res.ManifestPath)
	fmt.Fprintf(w, "  Edge mode:     %s\n", res.Manifest.Edge.Mode)
	fmt.Fprintf(w, "  Identity mode: %s\n", res.Manifest.Identity.Mode)
	fmt.Fprintf(w, "  Egress:        %s (%s)\n", res.Manifest.Egress.Transport, res.Manifest.Egress.BindAddr)
	fmt.Fprintf(w, "  Backup:        %s (enabled=%t)\n", res.Manifest.Backup.Method, res.Manifest.Backup.Enabled)
	fmt.Fprintln(w, "  Systemd units (four isolated UIDs):")
	for _, u := range res.RenderedUnits {
		fmt.Fprintf(w, "    - %s (User=%s, Group=%s, Mode=%s)\n", u.Path, u.User, u.Group, u.Mode)
	}
	fmt.Fprintln(w, "  Secret-file references (host-managed; zero literal secrets emitted):")
	for _, s := range res.SecretReferences {
		fmt.Fprintf(w, "    - %s [%s] %s (%s %s)\n", s.Name, s.Service, s.Path, s.Owner, s.Mode)
	}
}
