package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/fakoli/anvil-bench/internal/config"
	"github.com/fakoli/anvil-bench/internal/initcli"
)

const maxSystemdUnitFileBytes int64 = 256 * 1024

type validateResponse struct {
	OK              bool             `json:"ok"`
	Command         string           `json:"command"`
	ManifestPath    string           `json:"manifest_path"`
	Schema          string           `json:"schema"`
	PublicOrigin    string           `json:"public_origin"`
	EdgeMode        string           `json:"edge_mode"`
	IdentityMode    string           `json:"identity_mode"`
	EgressTransport string           `json:"egress_transport"`
	SystemdChecked  bool             `json:"systemd_checked"`
	SystemdDir      string           `json:"systemd_dir,omitempty"`
	RenderedUnits   int              `json:"rendered_units"`
	Manifest        *config.Manifest `json:"manifest"`
}

func runInit(_ context.Context, opts *cmdOptions, stdin io.Reader, stdout, stderr io.Writer) int {
	initOpts := initcli.Options{
		ConfigPath:          opts.configPath,
		OutputDir:           opts.outputDir,
		SystemdDir:          opts.systemdDir,
		BinaryPath:          opts.binaryPath,
		EdgeMode:            opts.edgeMode,
		IdentityMode:        opts.identityMode,
		PublicOrigin:        opts.publicOrigin,
		AuthOrigin:          opts.authOrigin,
		CloudflareZone:      opts.cloudflareZone,
		CloudflareAccountID: opts.cloudflareAccountID,
		CloudflareTunnelID:  opts.cloudflareTunnelID,
		DataRoot:            opts.dataRoot,
		RouterURL:           opts.routerURL,
		DefaultModel:        opts.defaultModel,
		BackupTarget:        opts.backupTarget,
		Yes:                 opts.yes,
		DryRun:              opts.dryRun,
		JSON:                opts.jsonOutput,
		Force:               opts.force,
		Stdin:               stdin,
		Stdout:              stdout,
		Stderr:              stderr,
	}

	if _, err := initcli.Run(initOpts); err != nil {
		var initErr *initcli.Error
		if errors.As(err, &initErr) {
			writeError(stderr, opts.jsonOutput, "init", &cliError{
				Code:    initErr.Code,
				Message: initErr.Message,
				Issues:  initErr.Issues,
			})
		} else {
			writeError(stderr, opts.jsonOutput, "init", &cliError{
				Code:    "init_failed",
				Message: err.Error(),
			})
		}
		return exitFailure
	}
	return exitOK
}

func runValidate(_ context.Context, opts *cmdOptions, _ io.Reader, stdout, stderr io.Writer) int {
	manifest, err := config.LoadManifest(opts.configPath)
	if err != nil {
		var valErr *config.ValidationError
		if errors.As(err, &valErr) {
			writeError(stderr, opts.jsonOutput, "validate", &cliError{
				Code:    "validation_failed",
				Message: valErr.Error(),
				Issues:  valErr.Issues,
			})
		} else {
			writeError(stderr, opts.jsonOutput, "validate", &cliError{
				Code:    "validation_failed",
				Message: err.Error(),
			})
		}
		return exitFailure
	}

	systemdChecked := false
	renderedCount := 0
	if opts.strict {
		// Verify manifest-driven systemd unit rendering against canonical hardening invariants.
		rendered, renderErr := initcli.RenderSystemdUnits(
			manifest,
			initcli.DefaultConfigPath,
			initcli.DefaultSystemdDir,
			initcli.DefaultBinaryPath,
		)
		if renderErr != nil {
			writeError(stderr, opts.jsonOutput, "validate", &cliError{
				Code:    "systemd_render_failed",
				Message: fmt.Sprintf("failed to render systemd units from manifest: %v", renderErr),
			})
			return exitFailure
		}
		renderedMap := make(map[string]string, len(rendered))
		for _, u := range rendered {
			renderedMap[u.Name] = u.Content
		}
		if err := config.ValidateSystemdUnitMap(renderedMap); err != nil {
			writeError(stderr, opts.jsonOutput, "validate", &cliError{
				Code:    "systemd_validation_failed",
				Message: err.Error(),
			})
			return exitFailure
		}
		systemdChecked = true
		renderedCount = len(rendered)
	}

	systemdDir := strings.TrimSpace(opts.systemdDir)
	if systemdDir != "" {
		unitMap, loadErr := loadSystemdUnitDir(systemdDir)
		if loadErr != nil {
			writeError(stderr, opts.jsonOutput, "validate", &cliError{
				Code:    "systemd_load_failed",
				Message: loadErr.Error(),
			})
			return exitFailure
		}
		if err := config.ValidateSystemdUnitMap(unitMap); err != nil {
			writeError(stderr, opts.jsonOutput, "validate", &cliError{
				Code:    "systemd_validation_failed",
				Message: err.Error(),
			})
			return exitFailure
		}
		systemdChecked = true
	}

	absPath, absErr := filepath.Abs(opts.configPath)
	if absErr != nil {
		absPath = opts.configPath
	}

	resp := validateResponse{
		OK:              true,
		Command:         "validate",
		ManifestPath:    absPath,
		Schema:          manifest.Schema,
		PublicOrigin:    manifest.PublicOrigin,
		EdgeMode:        manifest.Edge.Mode,
		IdentityMode:    manifest.Identity.Mode,
		EgressTransport: manifest.Egress.Transport,
		SystemdChecked:  systemdChecked,
		SystemdDir:      systemdDir,
		RenderedUnits:   renderedCount,
		Manifest:        manifest,
	}

	if opts.jsonOutput {
		writeJSON(stdout, resp)
		return exitOK
	}

	fmt.Fprintf(stdout, "Anvil Bench manifest valid: %s\n", resp.ManifestPath)
	fmt.Fprintf(stdout, "  Schema:        %s\n", resp.Schema)
	fmt.Fprintf(stdout, "  Public origin: %s\n", resp.PublicOrigin)
	fmt.Fprintf(stdout, "  Edge mode:     %s\n", resp.EdgeMode)
	fmt.Fprintf(stdout, "  Identity mode: %s\n", resp.IdentityMode)
	fmt.Fprintf(stdout, "  Egress:        %s (%s)\n", resp.EgressTransport, manifest.Egress.BindAddr)
	if resp.SystemdChecked {
		fmt.Fprintf(stdout, "  Systemd check: passed (%d canonical units)\n", resp.RenderedUnits)
	} else {
		fmt.Fprintf(stdout, "  Systemd check: skipped (--strict=false)\n")
	}
	return exitOK
}

// loadSystemdUnitDir reads regular non-symlink .service/.timer unit files from dir.
func loadSystemdUnitDir(dir string) (map[string]string, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve systemd dir %q: %w", dir, err)
	}
	if err := verifyNoSymlinkPath(absDir); err != nil {
		return nil, fmt.Errorf("systemd dir %q: %w", absDir, err)
	}
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return nil, fmt.Errorf("read systemd dir %q: %w", absDir, err)
	}

	units := make(map[string]string)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".service") && !strings.HasSuffix(name, ".timer") {
			continue
		}
		p := filepath.Join(absDir, name)
		data, readErr := readRegularNoSymlinkBounded(p, maxSystemdUnitFileBytes, false)
		if readErr != nil {
			return nil, fmt.Errorf("read systemd unit %q: %w", name, readErr)
		}
		units[name] = string(data)
	}
	return units, nil
}

func verifyNoSymlinkPath(absPath string) error {
	clean := filepath.Clean(absPath)
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("path %q must be absolute", absPath)
	}
	cur := string(os.PathSeparator)
	for _, seg := range strings.Split(clean, string(os.PathSeparator)) {
		if seg == "" {
			continue
		}
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink component %q", cur)
		}
	}
	return nil
}

// readRegularNoSymlinkBounded reads a regular non-symlink file up to maxBytes.
// When rejectWorldPerm is true, any world-accessible permission bit (mode & 0o007 != 0)
// fails closed.
func readRegularNoSymlinkBounded(path string, maxBytes int64, rejectWorldPerm bool) ([]byte, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := verifyNoSymlinkPath(absPath); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(absPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", absPath)
	}
	if rejectWorldPerm && fi.Mode().Perm()&0o007 != 0 {
		return nil, fmt.Errorf("secret file %q permissions %#o are world-accessible; require 0640 or stricter", absPath, fi.Mode().Perm())
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("%q exceeds maximum size of %d bytes", absPath, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%q exceeds maximum size of %d bytes", absPath, maxBytes)
	}
	return data, nil
}
