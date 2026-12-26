package initcli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/fakoli/anvil-bench/internal/config"
)

func TestInitYesDryRunJSONDefaults(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	var stdout, stderr bytes.Buffer

	code := RunArgs([]string{
		"--output-dir", tmpDir,
		"--yes",
		"--dry-run",
		"--json",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stderr=%s", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr on success, got: %s", stderr.String())
	}

	// Verify zero files or subdirectories were written to disk.
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", tmpDir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected zero files written in --dry-run, found %d entries", len(entries))
	}

	var res Result
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal JSON output: %v\nraw=%s", err, stdout.String())
	}
	if !res.OK || res.Command != "init" || !res.DryRun {
		t.Fatalf("unexpected envelope: ok=%v cmd=%q dry_run=%v", res.OK, res.Command, res.DryRun)
	}
	if len(res.WrittenFiles) != 0 {
		t.Fatalf("expected empty written_files on dry-run, got %v", res.WrittenFiles)
	}

	// Verify defaults and strict schema validation via internal/config.
	if res.Manifest == nil {
		t.Fatalf("expected non-nil manifest")
	}
	if err := res.Manifest.Validate(); err != nil {
		t.Fatalf("Manifest.Validate() failed: %v", err)
	}
	manifestBytes, err := json.Marshal(res.Manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	if _, err := config.ParseManifest(manifestBytes); err != nil {
		t.Fatalf("config.ParseManifest failed: %v", err)
	}

	if res.Manifest.Edge.Mode != config.EdgeModeCloudflare {
		t.Fatalf("expected edge.mode=%q, got %q", config.EdgeModeCloudflare, res.Manifest.Edge.Mode)
	}
	if res.Manifest.Identity.Mode != config.IdentityModeBundledConnect {
		t.Fatalf("expected identity.mode=%q, got %q", config.IdentityModeBundledConnect, res.Manifest.Identity.Mode)
	}
	if res.Manifest.Egress.Transport != config.EgressTransportUnixSocket {
		t.Fatalf("expected egress.transport=%q, got %q", config.EgressTransportUnixSocket, res.Manifest.Egress.Transport)
	}
	if res.Manifest.Egress.AllowDirectRegistries {
		t.Fatalf("expected egress.allow_direct_registries=false")
	}
	if res.Manifest.Backup.Method != config.BackupMethodRestic {
		t.Fatalf("expected backup.method=%q, got %q", config.BackupMethodRestic, res.Manifest.Backup.Method)
	}
	if !strings.Contains(res.Manifest.PublicOrigin, "example.test") {
		t.Fatalf("expected synthetic example.test public_origin, got %q", res.Manifest.PublicOrigin)
	}
	if !strings.Contains(res.Manifest.AIEngines.RouterURL, "127.0.0.1") {
		t.Fatalf("expected 127.0.0.1 loopback router_url, got %q", res.Manifest.AIEngines.RouterURL)
	}

	// Verify four distinct-UID systemd units.
	if len(res.RenderedUnits) != 4 {
		t.Fatalf("expected 4 rendered units, got %d", len(res.RenderedUnits))
	}
	expectedUsers := map[string]string{
		UnitProxy:       "bench-proxy",
		UnitEgress:      "bench-egress",
		UnitAPI:         "bench-api",
		UnitProvisioner: "root",
	}
	seenUsers := make(map[string]bool)
	for _, u := range res.RenderedUnits {
		wantUser, ok := expectedUsers[u.Name]
		if !ok {
			t.Fatalf("unexpected rendered unit %q", u.Name)
		}
		if u.User != wantUser {
			t.Fatalf("unit %s: expected User=%q, got %q", u.Name, wantUser, u.User)
		}
		if seenUsers[u.User] {
			t.Fatalf("duplicate UID/user %q across rendered units", u.User)
		}
		seenUsers[u.User] = true
		if !strings.HasPrefix(u.Path, filepath.Join(tmpDir, "systemd")) {
			t.Fatalf("unit %s: expected path under %s, got %q", u.Name, filepath.Join(tmpDir, "systemd"), u.Path)
		}
		if !strings.Contains(u.Content, "User="+wantUser) {
			t.Fatalf("unit %s content missing User=%s", u.Name, wantUser)
		}
	}

	// Verify security & public-safety invariants across the entire JSON payload.
	rawOut := stdout.String()
	for _, forbidden := range []string{"localhost", "gateway.env", "BEGIN PRIVATE KEY", "BEGIN OPENSSH PRIVATE KEY"} {
		if strings.Contains(rawOut, forbidden) {
			t.Fatalf("output contains forbidden string %q", forbidden)
		}
	}

	// Verify bench-api uses per-resource 0600 HMAC env file and bench-egress has zero secret refs.
	var foundAPIEnv bool
	for _, ref := range res.SecretReferences {
		if ref.Service == UnitEgress {
			t.Fatalf("bench-egress must not have any secret references, found %+v", ref)
		}
		if ref.Service == UnitAPI && ref.Mode == "0600" && strings.Contains(ref.Path, "bench-api-identity.env") {
			foundAPIEnv = true
		}
	}
	if !foundAPIEnv {
		t.Fatalf("expected per-resource 0600 bench-api-identity.env secret reference, got %+v", res.SecretReferences)
	}
}

func TestInitWritesAtomicFilesAndRefusesOverwriteWithoutForce(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	var stdout, stderr bytes.Buffer

	code := RunArgs([]string{
		"--output-dir", tmpDir,
		"--yes",
		"--json",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("first init failed with exit %d: %s", code, stderr.String())
	}

	manifestPath := filepath.Join(tmpDir, "manifest.json")
	loaded, err := config.LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("config.LoadManifest(%s) failed: %v", manifestPath, err)
	}
	if loaded.Edge.Mode != config.EdgeModeCloudflare {
		t.Fatalf("expected cloudflare mode, got %q", loaded.Edge.Mode)
	}

	info, err := os.Stat(manifestPath)
	if err != nil {
		t.Fatalf("stat manifest: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o644 {
		t.Fatalf("expected manifest mode 0644, got %04o", got)
	}

	for _, unitName := range []string{UnitProxy, UnitEgress, UnitAPI, UnitProvisioner} {
		up := filepath.Join(tmpDir, "systemd", unitName)
		uinfo, err := os.Stat(up)
		if err != nil {
			t.Fatalf("expected rendered unit %s to exist: %v", up, err)
		}
		if got := uinfo.Mode().Perm(); got != 0o644 {
			t.Fatalf("unit %s: expected mode 0644, got %04o", unitName, got)
		}
	}

	// Second run without --force must fail non-zero with structured manifest_exists error.
	stdout.Reset()
	stderr.Reset()
	code = RunArgs([]string{
		"--output-dir", tmpDir,
		"--yes",
		"--json",
	}, strings.NewReader(""), &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit when overwriting existing manifest without --force")
	}
	var errEnv jsonErrorEnvelope
	if err := json.Unmarshal(stderr.Bytes(), &errEnv); err != nil {
		t.Fatalf("expected structured JSON error on stderr, got: %s (%v)", stderr.String(), err)
	}
	if errEnv.OK || errEnv.Error == nil || errEnv.Error.Code != "manifest_exists" {
		t.Fatalf("expected manifest_exists error, got %+v", errEnv)
	}

	// Direct Run() also wraps ErrManifestExists.
	_, err = Run(Options{
		OutputDir: tmpDir,
		Yes:       true,
	})
	if !errors.Is(err, ErrManifestExists) {
		t.Fatalf("expected ErrManifestExists, got %v", err)
	}

	// Re-run with --force and --edge-mode direct-acme --identity-mode shared-connect succeeds.
	stdout.Reset()
	stderr.Reset()
	code = RunArgs([]string{
		"--output-dir", tmpDir,
		"--edge-mode", "direct-acme",
		"--identity-mode", "shared-connect",
		"--yes",
		"--force",
		"--json",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected --force overwrite to succeed, got exit %d: %s", code, stderr.String())
	}

	reloaded, err := config.LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("reload manifest after --force: %v", err)
	}
	if reloaded.Edge.Mode != config.EdgeModeDirectACME {
		t.Fatalf("expected direct-acme after --force, got %q", reloaded.Edge.Mode)
	}
	if reloaded.Edge.TrustCFConnectingIPOnLoopback {
		t.Fatalf("direct-acme must never set trust_cf_connecting_ip_on_loopback=true")
	}
	if reloaded.Edge.Cloudflare != nil {
		t.Fatalf("direct-acme must not populate edge.cloudflare")
	}
	if reloaded.Identity.Mode != config.IdentityModeSharedConnect {
		t.Fatalf("expected shared-connect, got %q", reloaded.Identity.Mode)
	}
}

func TestInteractiveWizardDirectACMEAndSharedConnect(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	// Answers for each prompt in sequence:
	// Step 1: public origin, edge mode (direct-acme), caddy listen
	// Step 2: identity mode (shared-connect), auth origin, connect path, admin principal
	// Step 3: egress transport (host-bridge), bind addr, allow direct registries
	// Step 4: adapter, backend, data root, max sandboxes, router URL, default model
	// Step 5: backup enabled, backup method, backup target, confirm write
	answers := strings.Join([]string{
		"https://custom.example.test",
		"direct-acme",
		":443",
		"shared-connect",
		"https://sso.example.test",
		"/etc/anvil-connect/manifest.json",
		"",
		"host-bridge",
		"127.0.0.1:18471",
		"false",
		"pi-roam",
		"openshell",
		"/var/lib/anvil-bench",
		"8",
		"http://127.0.0.1:18480",
		"anvil/llm.primary",
		"true",
		"borg",
		"/var/backups/anvil-bench",
		"yes",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	res, err := Run(Options{
		OutputDir: tmpDir,
		Stdin:     strings.NewReader(answers),
		Stdout:    &stdout,
		Stderr:    &stderr,
	})
	if err != nil {
		t.Fatalf("interactive Run failed: %v", err)
	}
	if res.Manifest.PublicOrigin != "https://custom.example.test" {
		t.Fatalf("unexpected public_origin: %q", res.Manifest.PublicOrigin)
	}
	if res.Manifest.Edge.Mode != config.EdgeModeDirectACME {
		t.Fatalf("unexpected edge.mode: %q", res.Manifest.Edge.Mode)
	}
	if res.Manifest.Identity.Mode != config.IdentityModeSharedConnect {
		t.Fatalf("unexpected identity.mode: %q", res.Manifest.Identity.Mode)
	}
	if res.Manifest.Egress.Transport != config.EgressTransportHostBridge {
		t.Fatalf("unexpected egress.transport: %q", res.Manifest.Egress.Transport)
	}
	if res.Manifest.Storage.MaxSandboxes != 8 {
		t.Fatalf("unexpected max_sandboxes: %d", res.Manifest.Storage.MaxSandboxes)
	}
	if res.Manifest.Backup.Method != config.BackupMethodBorg {
		t.Fatalf("unexpected backup.method: %q", res.Manifest.Backup.Method)
	}
	if len(res.WrittenFiles) != 5 {
		t.Fatalf("expected 5 written files (manifest + 4 units), got %d", len(res.WrittenFiles))
	}

	// Verify written manifest parses cleanly via internal/config.
	if _, err := config.LoadManifest(filepath.Join(tmpDir, "manifest.json")); err != nil {
		t.Fatalf("LoadManifest failed: %v", err)
	}
}

func TestInteractiveWizardRejectsLocalhostViaConfigValidator(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	// Accept defaults for prompts 1..18, provide localhost router URL at prompt 19;
	// wizard must fail closed via internal/config validation and write zero files.
	answers := strings.Repeat("\n", 18) + "http://localhost:18480\n" + strings.Repeat("\n", 4) + "yes\n"

	_, err := Run(Options{
		OutputDir: tmpDir,
		Stdin:     strings.NewReader(answers),
		Stdout:    &bytes.Buffer{},
		Stderr:    &bytes.Buffer{},
	})
	if !errors.Is(err, ErrValidationFailed) {
		t.Fatalf("expected ErrValidationFailed for localhost router URL, got %v", err)
	}
	entries, readErr := os.ReadDir(tmpDir)
	if readErr != nil {
		t.Fatalf("ReadDir: %v", readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("expected zero files written when validation fails, found %d", len(entries))
	}
}

func TestInteractiveWizardAbortWritesNothing(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	// Accept all defaults across 23 prompts, then answer "no" at final confirmation (prompt 24).
	answers := strings.Repeat("\n", 23) + "no\n"

	_, err := Run(Options{
		OutputDir: tmpDir,
		Stdin:     strings.NewReader(answers),
		Stdout:    &bytes.Buffer{},
		Stderr:    &bytes.Buffer{},
	})
	if !errors.Is(err, ErrAborted) {
		t.Fatalf("expected ErrAborted, got %v", err)
	}
	entries, readErr := os.ReadDir(tmpDir)
	if readErr != nil {
		t.Fatalf("ReadDir: %v", readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("expected zero files written on abort, found %d", len(entries))
	}
}

func TestSymlinkTargetsRejectedFailClosed(t *testing.T) {
	t.Parallel()

	baseDir := t.TempDir()
	realDir := filepath.Join(baseDir, "real")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatalf("mkdir real: %v", err)
	}

	// Case 1: symlinked output directory.
	linkDir := filepath.Join(baseDir, "link-out")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	_, err := Run(Options{
		OutputDir: linkDir,
		Yes:       true,
	})
	if !errors.Is(err, ErrSymlinkTarget) {
		t.Fatalf("expected ErrSymlinkTarget for symlinked output dir, got %v", err)
	}

	// Case 2: symlinked manifest target file (even with --force and even on --dry-run).
	targetDir := filepath.Join(baseDir, "target")
	if err := os.Mkdir(targetDir, 0o755); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	outsideFile := filepath.Join(realDir, "outside.json")
	if err := os.WriteFile(outsideFile, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	manifestLink := filepath.Join(targetDir, "manifest.json")
	if err := os.Symlink(outsideFile, manifestLink); err != nil {
		t.Fatalf("symlink manifest: %v", err)
	}
	for _, dryRun := range []bool{false, true} {
		_, err := Run(Options{
			OutputDir: targetDir,
			Yes:       true,
			Force:     true,
			DryRun:    dryRun,
		})
		if !errors.Is(err, ErrSymlinkTarget) {
			t.Fatalf("dryRun=%v: expected ErrSymlinkTarget for symlinked manifest, got %v", dryRun, err)
		}
	}

	// Case 3: dangling symlink target.
	danglingDir := filepath.Join(baseDir, "dangling")
	if err := os.Mkdir(danglingDir, 0o755); err != nil {
		t.Fatalf("mkdir dangling: %v", err)
	}
	if err := os.Symlink(filepath.Join(realDir, "nonexistent.json"), filepath.Join(danglingDir, "manifest.json")); err != nil {
		t.Fatalf("symlink dangling: %v", err)
	}
	_, err = Run(Options{
		OutputDir: danglingDir,
		Yes:       true,
		Force:     true,
	})
	if !errors.Is(err, ErrSymlinkTarget) {
		t.Fatalf("expected ErrSymlinkTarget for dangling symlink, got %v", err)
	}
}

func TestSystemdUnitsHardeningInvariants(t *testing.T) {
	t.Parallel()

	m, err := DefaultManifest(config.EdgeModeCloudflare, config.IdentityModeBundledConnect)
	if err != nil {
		t.Fatalf("DefaultManifest: %v", err)
	}
	units, err := RenderSystemdUnits(m, "/etc/anvil-bench/manifest.json", "/etc/systemd/system", DefaultBinaryPath)
	if err != nil {
		t.Fatalf("RenderSystemdUnits: %v", err)
	}

	byName := make(map[string]RenderedUnit, len(units))
	for _, u := range units {
		byName[u.Name] = u
	}

	if !strings.Contains(byName[UnitProxy].Content, "IPAddressDeny=any") {
		t.Fatalf("bench-proxy unit must enforce IPAddressDeny=any")
	}
	if !strings.Contains(byName[UnitEgress].Content, "InaccessiblePaths=/etc/anvil-bench/proxy") {
		t.Fatalf("bench-egress unit must isolate /etc/anvil-bench/proxy")
	}
	if !strings.Contains(byName[UnitAPI].Content, "EnvironmentFile=/etc/anvil-bench/api/bench-api-identity.env") {
		t.Fatalf("bench-api unit must reference per-resource bench-api-identity.env")
	}
	if strings.Contains(byName[UnitAPI].Content, "gateway.env") {
		t.Fatalf("bench-api unit must never reference shared gateway.env")
	}
	if !strings.Contains(byName[UnitProvisioner].Content, "User=root") {
		t.Fatalf("bench-provisioner unit must run minimal root")
	}
	if !strings.Contains(byName[UnitProvisioner].Content, "ExecStartPre=+/usr/bin/chgrp bench-proxy /run/anvil-bench/provisioner") {
		t.Fatalf("bench-provisioner unit must grant bench-proxy traversal to /run/anvil-bench/provisioner")
	}
}

func TestInteractiveWizardEOFAbortsWithoutWrites(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		input string
	}{
		{name: "empty_stdin", input: ""},
		{name: "eof_before_confirmation", input: strings.Repeat("\n", 23)},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			_, err := Run(Options{
				OutputDir: tmpDir,
				Force:     true,
				Stdin:     strings.NewReader(tc.input),
				Stdout:    &bytes.Buffer{},
				Stderr:    &bytes.Buffer{},
			})
			if !errors.Is(err, ErrAborted) {
				t.Fatalf("expected ErrAborted on %s, got %v", tc.name, err)
			}
			entries, readErr := os.ReadDir(tmpDir)
			if readErr != nil {
				t.Fatalf("ReadDir: %v", readErr)
			}
			if len(entries) != 0 {
				t.Fatalf("expected zero files written on %s, found %d", tc.name, len(entries))
			}
		})
	}

	// Non-empty final line without trailing newline is preserved.
	tmpDir := t.TempDir()
	input := strings.Repeat("\n", 23) + "yes"
	res, err := Run(Options{
		OutputDir: tmpDir,
		Stdin:     strings.NewReader(input),
		Stdout:    &bytes.Buffer{},
		Stderr:    &bytes.Buffer{},
	})
	if err != nil {
		t.Fatalf("expected non-empty final line without trailing newline to succeed, got %v", err)
	}
	if len(res.WrittenFiles) != 5 {
		t.Fatalf("expected 5 written files, got %d", len(res.WrittenFiles))
	}
}

func TestInitRefusesOverwriteExistingSystemdUnitWithoutForce(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	systemdDir := filepath.Join(tmpDir, "systemd")
	if err := os.MkdirAll(systemdDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	existingUnit := filepath.Join(systemdDir, UnitAPI)
	sentinel := "# operator-managed unit\n"
	if err := os.WriteFile(existingUnit, []byte(sentinel), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Fresh manifest path, existing unit file: must fail closed without --force and write nothing.
	_, err := Run(Options{
		OutputDir: tmpDir,
		Yes:       true,
	})
	if !errors.Is(err, ErrManifestExists) {
		t.Fatalf("expected ErrManifestExists when unit exists without --force, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(tmpDir, "manifest.json")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("manifest.json must not be created when unit preflight fails, got err=%v", statErr)
	}
	gotUnit, readErr := os.ReadFile(existingUnit)
	if readErr != nil {
		t.Fatalf("ReadFile: %v", readErr)
	}
	if string(gotUnit) != sentinel {
		t.Fatalf("existing unit content was modified without --force: got %q", string(gotUnit))
	}

	// With --force, overwrite succeeds.
	if _, err := Run(Options{
		OutputDir: tmpDir,
		Yes:       true,
		Force:     true,
	}); err != nil {
		t.Fatalf("expected --force overwrite to succeed, got %v", err)
	}
}

func TestCommitFileAtNoReplaceFailsOnExisting(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	dstPath := filepath.Join(tmpDir, "manifest.json")
	if err := os.WriteFile(dstPath, []byte("original"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	tmpName := ".manifest.json.tmp-test"
	if err := os.WriteFile(filepath.Join(tmpDir, tmpName), []byte("replacement"), 0o644); err != nil {
		t.Fatalf("WriteFile tmp: %v", err)
	}

	dirFD, err := openNoEINTR(tmpDir, 0, 0)
	if err != nil {
		t.Fatalf("open dir: %v", err)
	}
	defer func() { _ = os.NewFile(uintptr(dirFD), tmpDir).Close() }()

	err = commitFileAt(dirFD, tmpName, "manifest.json", dstPath, false)
	if !errors.Is(err, ErrManifestExists) {
		t.Fatalf("expected ErrManifestExists from atomic no-replace commit, got %v", err)
	}
	got, readErr := os.ReadFile(dstPath)
	if readErr != nil {
		t.Fatalf("ReadFile: %v", readErr)
	}
	if string(got) != "original" {
		t.Fatalf("destination was overwritten despite force=false: got %q", string(got))
	}
}

func TestRelativePathsResolvedAndPercentSpecifiersRejected(t *testing.T) {
	// Not parallel because os.Chdir mutates process cwd.
	tmpDir := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	res, err := Run(Options{
		OutputDir:  "./out",
		BinaryPath: "./bin/anvil-bench",
		Yes:        true,
		DryRun:     true,
	})
	if err != nil {
		t.Fatalf("expected relative paths to resolve cleanly, got %v", err)
	}
	if !filepath.IsAbs(res.ManifestPath) || !filepath.IsAbs(res.UnitDir) {
		t.Fatalf("expected absolute manifest_path and unit_dir, got %q / %q", res.ManifestPath, res.UnitDir)
	}
	wantBin := filepath.Join(tmpDir, "bin", "anvil-bench")
	for _, u := range res.RenderedUnits {
		if !strings.Contains(u.Content, "ExecStart="+wantBin+" ") {
			t.Fatalf("unit %s ExecStart did not use resolved absolute binary path %q:\n%s", u.Name, wantBin, u.Content)
		}
		if !strings.Contains(u.Content, "--config "+res.ManifestPath) {
			t.Fatalf("unit %s ExecStart did not use resolved absolute manifest path %q:\n%s", u.Name, res.ManifestPath, u.Content)
		}
	}

	// Paths containing systemd '%' specifiers or quoting characters must fail closed.
	for _, bad := range []string{filepath.Join(tmpDir, "bad%n"), filepath.Join(tmpDir, `bad"quote`)} {
		_, err := Run(Options{
			OutputDir: bad,
			Yes:       true,
			DryRun:    true,
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for %q, got %v", bad, err)
		}
	}
}

func TestRunArgsJSONErrorOnEarlyInvalidFlag(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"--bogus", "--json"},
		{"--json", "--bogus"},
	} {
		var stdout, stderr bytes.Buffer
		code := RunArgs(args, strings.NewReader(""), &stdout, &stderr)
		if code != 2 {
			t.Fatalf("args=%v: expected exit 2, got %d", args, code)
		}
		var env jsonErrorEnvelope
		if err := json.Unmarshal(stderr.Bytes(), &env); err != nil {
			t.Fatalf("args=%v: expected structured JSON error on stderr, got %q (%v)", args, stderr.String(), err)
		}
		if env.OK || env.Error == nil || env.Error.Code != "invalid_flag" {
			t.Fatalf("args=%v: unexpected error envelope %+v", args, env)
		}
	}

	var stdout, stderr bytes.Buffer
	code := RunArgs([]string{"--bogus", "--json=false"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d", code)
	}
	if strings.HasPrefix(strings.TrimSpace(stderr.String()), "{") {
		t.Fatalf("expected plain-text error for --json=false, got %q", stderr.String())
	}

	// Positional argument before --json must also emit structured JSON error.
	stdout.Reset()
	stderr.Reset()
	code = RunArgs([]string{"extra-pos", "--json"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2 for positional arg before --json, got %d", code)
	}
	var posEnv jsonErrorEnvelope
	if err := json.Unmarshal(stderr.Bytes(), &posEnv); err != nil {
		t.Fatalf("expected JSON error for positional arg before --json, got %q (%v)", stderr.String(), err)
	}
	if posEnv.OK || posEnv.Error == nil || posEnv.Error.Code != "unexpected_argument" {
		t.Fatalf("unexpected error envelope: %+v", posEnv)
	}
}

func TestOutputPathCollisionsRejected(t *testing.T) {
	t.Parallel()

	baseDir := t.TempDir()
	cases := []struct {
		name       string
		configPath string
		outputDir  string
	}{
		{
			name:       "manifest_equals_unit_dir",
			configPath: filepath.Join(baseDir, "out", "systemd"),
			outputDir:  filepath.Join(baseDir, "out"),
		},
		{
			name:       "manifest_ancestor_of_unit_dir",
			configPath: filepath.Join(baseDir, "overlap"),
			outputDir:  filepath.Join(baseDir, "overlap"),
		},
		{
			name:       "manifest_collides_with_rendered_unit",
			configPath: filepath.Join(baseDir, "out", "systemd", UnitProxy),
			outputDir:  filepath.Join(baseDir, "out"),
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Run(Options{
				ConfigPath: tc.configPath,
				OutputDir:  tc.outputDir,
				Yes:        true,
				Force:      true,
				DryRun:     true,
			})
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("%s: expected ErrInvalidInput, got %v", tc.name, err)
			}
			var initErr *Error
			if !errors.As(err, &initErr) || initErr.Code != "invalid_path" {
				t.Fatalf("%s: expected invalid_path error code, got %v", tc.name, err)
			}
		})
	}
}

func TestNewParentDirectoriesChmoddedUnderRestrictiveUmask(t *testing.T) {
	// Not parallel because syscall.Umask mutates process-wide umask.
	oldMask := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(oldMask) })

	tmpDir := t.TempDir()
	outDir := filepath.Join(tmpDir, "nested", "bench")
	if _, err := Run(Options{
		OutputDir: outDir,
		Yes:       true,
	}); err != nil {
		t.Fatalf("Run under umask 0077 failed: %v", err)
	}

	for _, dir := range []string{
		filepath.Join(tmpDir, "nested"),
		outDir,
		filepath.Join(outDir, "systemd"),
	} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("Stat(%s): %v", dir, err)
		}
		if got := info.Mode().Perm(); got != 0o755 {
			t.Fatalf("dir %s: expected 0755 despite umask 0077, got %04o", dir, got)
		}
	}
}
