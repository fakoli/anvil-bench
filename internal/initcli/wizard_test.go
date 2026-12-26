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

	if res.Manifest.Runtime.CPUs != 2 {
		t.Fatalf("expected runtime.cpus=2, got %d", res.Manifest.Runtime.CPUs)
	}
	if res.Manifest.Storage.MinHostFreeBytes != 24*1024*1024*1024 {
		t.Fatalf("expected storage.min_host_free_bytes=24 GiB, got %d", res.Manifest.Storage.MinHostFreeBytes)
	}
	if res.Manifest.Storage.TmpSizeBytes != 256*1024*1024 {
		t.Fatalf("expected storage.tmp_size_bytes=256 MiB, got %d", res.Manifest.Storage.TmpSizeBytes)
	}
	if res.Manifest.Edge.Cloudflare == nil || res.Manifest.Edge.Cloudflare.TokenCredentialName != "cloudflare-tunnel-token" {
		t.Fatalf("expected default token_credential_name=cloudflare-tunnel-token, got %+v", res.Manifest.Edge.Cloudflare)
	}
	if res.Manifest.Backup.TargetDir != "/var/backups/anvil-bench" {
		t.Fatalf("expected backup.target_dir=/var/backups/anvil-bench, got %q", res.Manifest.Backup.TargetDir)
	}

	// Verify all 7 canonical systemd units (4 isolated-UID daemons + backup service/timer + forward@ template).
	if len(res.RenderedUnits) != 7 {
		t.Fatalf("expected 7 rendered units, got %d", len(res.RenderedUnits))
	}
	expectedUsers := map[string]string{
		UnitProxy:           "bench-proxy",
		UnitEgress:          "bench-egress",
		UnitAPI:             "bench-api",
		UnitProvisioner:     "root",
		UnitBackup:          "root",
		UnitBackupTimer:     "root",
		UnitForwardTemplate: "",
	}
	seenDaemonUsers := make(map[string]bool)
	for _, u := range res.RenderedUnits {
		wantUser, ok := expectedUsers[u.Name]
		if !ok {
			t.Fatalf("unexpected rendered unit %q", u.Name)
		}
		if u.User != wantUser {
			t.Fatalf("unit %s: expected User=%q, got %q", u.Name, wantUser, u.User)
		}
		if u.Name == UnitProxy || u.Name == UnitEgress || u.Name == UnitAPI || u.Name == UnitProvisioner {
			if seenDaemonUsers[u.User] {
				t.Fatalf("duplicate UID/user %q across core daemon units", u.User)
			}
			seenDaemonUsers[u.User] = true
		}
		if !strings.HasPrefix(u.Path, filepath.Join(tmpDir, "systemd")) {
			t.Fatalf("unit %s: expected path under %s, got %q", u.Name, filepath.Join(tmpDir, "systemd"), u.Path)
		}
		if wantUser != "" && u.Name != UnitBackupTimer && !strings.Contains(u.Content, "User="+wantUser) {
			t.Fatalf("unit %s content missing User=%s", u.Name, wantUser)
		}
	}

	// Verify security & public-safety invariants across the entire JSON payload.
	// Note: IPAddressAllow=localhost in systemd units is permitted; localhost URLs are forbidden.
	rawOut := stdout.String()
	for _, forbidden := range []string{"://localhost", "gateway.env", "BEGIN PRIVATE KEY", "BEGIN OPENSSH PRIVATE KEY"} {
		if strings.Contains(rawOut, forbidden) {
			t.Fatalf("output contains forbidden string %q", forbidden)
		}
	}

	// Verify bench-api uses per-resource 0600 HMAC env file, backup.key ref is present,
	// and bench-egress has zero secret refs.
	var foundAPIEnv, foundBackupKey, foundCFToken bool
	for _, ref := range res.SecretReferences {
		if ref.Service == UnitEgress {
			t.Fatalf("bench-egress must not have any secret references, found %+v", ref)
		}
		if ref.Service == UnitAPI && ref.Mode == "0600" && strings.Contains(ref.Path, "bench-api-identity.env") {
			foundAPIEnv = true
		}
		if ref.Service == UnitBackup && ref.Mode == "0600" && ref.Path == DefaultBackupKeyPath {
			foundBackupKey = true
		}
		if ref.Name == "cloudflare-tunnel-token" && ref.Mode == "0600" && ref.Path == "/etc/anvil-bench/edge/cloudflare-tunnel-token" {
			foundCFToken = true
		}
	}
	if !foundAPIEnv {
		t.Fatalf("expected per-resource 0600 bench-api-identity.env secret reference, got %+v", res.SecretReferences)
	}
	if !foundBackupKey {
		t.Fatalf("expected 0600 backup.key secret reference, got %+v", res.SecretReferences)
	}
	if !foundCFToken {
		t.Fatalf("expected 0600 cloudflare-tunnel-token secret reference, got %+v", res.SecretReferences)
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

	for _, unitName := range allUnitNames() {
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
	if len(res.WrittenFiles) != 8 {
		t.Fatalf("expected 8 written files (manifest + 7 units), got %d", len(res.WrittenFiles))
	}

	// Verify written manifest parses cleanly via internal/config.
	if _, err := config.LoadManifest(filepath.Join(tmpDir, "manifest.json")); err != nil {
		t.Fatalf("LoadManifest failed: %v", err)
	}
}

func TestInteractiveWizardRejectsLocalhostViaConfigValidator(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	// Accept defaults for prompts 1..18, provide localhost router URL 3 times at prompt 19;
	// immediate per-prompt validation must reject all 3 attempts and write zero files.
	answers := strings.Repeat("\n", 18) +
		"http://localhost:18480\n" +
		"http://localhost:18480\n" +
		"http://localhost:18480\n"

	var stdout bytes.Buffer
	_, err := Run(Options{
		OutputDir: tmpDir,
		Stdin:     strings.NewReader(answers),
		Stdout:    &stdout,
		Stderr:    &bytes.Buffer{},
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput after 3 invalid localhost router URL attempts, got %v", err)
	}
	if !strings.Contains(stdout.String(), "invalid value:") {
		t.Fatalf("expected immediate inline validation feedback, got:\n%s", stdout.String())
	}
	entries, readErr := os.ReadDir(tmpDir)
	if readErr != nil {
		t.Fatalf("ReadDir: %v", readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("expected zero files written when validation fails, found %d", len(entries))
	}

	// Non-interactive --yes with --router-url localhost must also fail closed via ErrValidationFailed.
	_, err = Run(Options{
		OutputDir: tmpDir,
		RouterURL: "http://localhost:18480",
		Yes:       true,
		DryRun:    true,
	})
	if !errors.Is(err, ErrValidationFailed) {
		t.Fatalf("expected ErrValidationFailed for --yes localhost router URL, got %v", err)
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
	unitMap := make(map[string]string, len(units))
	for _, u := range units {
		byName[u.Name] = u
		unitMap[u.Name] = u.Content
	}

	// Rendered units must pass the exact shared ValidateSystemdUnitMap hardening suite.
	if err := config.ValidateSystemdUnitMap(unitMap); err != nil {
		t.Fatalf("ValidateSystemdUnitMap failed on RenderSystemdUnits output:\n%v", err)
	}

	// Verify encrypted backup.key password_file renders LoadCredentialEncrypted and still passes ValidateSystemdUnitMap.
	mEnc := cloneManifest(m)
	mEnc.Backup.PasswordFile = "/etc/credstore.encrypted/backup.key"
	encUnits, err := RenderSystemdUnits(mEnc, "/etc/anvil-bench/manifest.json", "/etc/systemd/system", DefaultBinaryPath)
	if err != nil {
		t.Fatalf("RenderSystemdUnits (encrypted backup key): %v", err)
	}
	encMap := make(map[string]string, len(encUnits))
	for _, u := range encUnits {
		encMap[u.Name] = u.Content
	}
	if !strings.Contains(encMap[UnitBackup], "LoadCredentialEncrypted=backup.key:/etc/credstore.encrypted/backup.key") {
		t.Fatalf("expected LoadCredentialEncrypted for /etc/credstore.encrypted/backup.key, got:\n%s", encMap[UnitBackup])
	}
	if err := config.ValidateSystemdUnitMap(encMap); err != nil {
		t.Fatalf("ValidateSystemdUnitMap failed with LoadCredentialEncrypted:\n%v", err)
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
	if len(res.WrittenFiles) != 8 {
		t.Fatalf("expected 8 written files, got %d", len(res.WrittenFiles))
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
		if u.Name == UnitBackupTimer || u.Name == UnitForwardTemplate {
			continue
		}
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

func TestExplicitDefaultConfigKeepsSystemdUnitDir(t *testing.T) {
	t.Parallel()

	manifestPath, unitDir, err := resolveOutputPaths(DefaultConfigPath, "", "")
	if err != nil {
		t.Fatalf("resolveOutputPaths(%q): %v", DefaultConfigPath, err)
	}
	if manifestPath != DefaultConfigPath {
		t.Fatalf("expected manifest_path=%q, got %q", DefaultConfigPath, manifestPath)
	}
	if unitDir != DefaultSystemdDir {
		t.Fatalf("expected unit_dir=%q when --config %s is passed without --systemd-dir, got %q", DefaultSystemdDir, DefaultConfigPath, unitDir)
	}

	// Passing --systemd-dir explicitly overrides the default unit_dir.
	customUnits := filepath.Join(t.TempDir(), "custom-units")
	manifestPath, unitDir, err = resolveOutputPaths(DefaultConfigPath, "", customUnits)
	if err != nil {
		t.Fatalf("resolveOutputPaths with --systemd-dir: %v", err)
	}
	if manifestPath != DefaultConfigPath || unitDir != customUnits {
		t.Fatalf("unexpected paths: manifest=%q unit_dir=%q", manifestPath, unitDir)
	}
}

func TestInteractiveStep1InvalidPromptRetriesImmediately(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	// Attempt 1 on Step 1 prompt 1 is invalid ("http://not-https.example.test");
	// Attempt 2 supplies a valid HTTPS origin, followed by defaults for the remaining 22 prompts and "yes".
	answers := "http://not-https.example.test\nhttps://retry-ok.example.test\n" +
		strings.Repeat("\n", 22) + "yes\n"

	var stdout bytes.Buffer
	res, err := Run(Options{
		OutputDir: tmpDir,
		Stdin:     strings.NewReader(answers),
		Stdout:    &stdout,
		Stderr:    &bytes.Buffer{},
	})
	if err != nil {
		t.Fatalf("expected Step 1 retry to succeed, got %v\nstdout=%s", err, stdout.String())
	}
	if res.Manifest.PublicOrigin != "https://retry-ok.example.test" {
		t.Fatalf("expected retried public_origin, got %q", res.Manifest.PublicOrigin)
	}
	out := stdout.String()
	idxInvalid := strings.Index(out, "invalid value:")
	idxStep2 := strings.Index(out, "[Step 2/5]")
	if idxInvalid < 0 || idxStep2 < 0 || idxInvalid > idxStep2 {
		t.Fatalf("expected Step 1 invalid value feedback BEFORE Step 2, got:\n%s", out)
	}
}

func TestSystemdDirAndYesOverrideFlags(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "etc", "manifest.json")
	sysDir := filepath.Join(tmpDir, "units")

	var stdout, stderr bytes.Buffer
	code := RunArgs([]string{
		"--config", cfgPath,
		"--systemd-dir", sysDir,
		"--public-origin", "https://override.example.test",
		"--auth-origin", "https://login.example.test",
		"--cloudflare-zone", "example.test",
		"--cloudflare-account-id", "11111111111111111111111111111111",
		"--cloudflare-tunnel-id", "11111111-2222-4333-8444-555555555555",
		"--data-root", "/var/lib/custom-bench",
		"--router-url", "http://127.0.0.1:19999",
		"--default-model", "anvil/llm.override",
		"--backup-target", "/var/backups/custom-bench",
		"--yes",
		"--json",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("RunArgs with overrides failed (exit %d): %s", code, stderr.String())
	}

	var res Result
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if res.ManifestPath != cfgPath || res.UnitDir != sysDir {
		t.Fatalf("unexpected paths: manifest=%q unit_dir=%q", res.ManifestPath, res.UnitDir)
	}
	if res.Manifest.PublicOrigin != "https://override.example.test" ||
		res.Manifest.Identity.AuthOrigin != "https://login.example.test" ||
		res.Manifest.Edge.Cloudflare.AccountID != "11111111111111111111111111111111" ||
		res.Manifest.Edge.Cloudflare.TunnelID != "11111111-2222-4333-8444-555555555555" ||
		res.Manifest.Storage.DataRoot != "/var/lib/custom-bench" ||
		res.Manifest.AIEngines.RouterURL != "http://127.0.0.1:19999" ||
		res.Manifest.AIEngines.DefaultModel != "anvil/llm.override" ||
		res.Manifest.Backup.TargetDir != "/var/backups/custom-bench" {
		t.Fatalf("overrides not applied: %+v", res.Manifest)
	}
	for _, name := range allUnitNames() {
		if _, err := os.Stat(filepath.Join(sysDir, name)); err != nil {
			t.Fatalf("expected unit %s in --systemd-dir %s: %v", name, sysDir, err)
		}
	}

	// Cloudflare override flags must fail closed in direct-acme mode.
	_, err := Run(Options{
		OutputDir:      t.TempDir(),
		EdgeMode:       config.EdgeModeDirectACME,
		CloudflareZone: "example.test",
		Yes:            true,
		DryRun:         true,
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for cloudflare override in direct-acme mode, got %v", err)
	}
}

func TestMidWriteFailureRollsBackOnlyNewlyWrittenFiles(t *testing.T) {
	// Not parallel because it swaps package-level writeFileHook.
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "manifest.json")
	sysDir := filepath.Join(tmpDir, "systemd")
	if err := os.MkdirAll(sysDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	// Pre-create one existing unit file; rollback must NOT delete pre-existing files.
	preExistingPath := filepath.Join(sysDir, UnitProxy)
	if err := os.WriteFile(preExistingPath, []byte("# pre-existing\n"), 0o644); err != nil {
		t.Fatalf("WriteFile pre-existing: %v", err)
	}

	origHook := writeFileHook
	t.Cleanup(func() { writeFileHook = origHook })

	injectedErr := errors.New("simulated mid-write disk failure")
	writeCount := 0
	writeFileHook = func(targetPath string, data []byte, fileMode uint32, force bool) error {
		writeCount++
		// Let manifest.json (1), UnitProxy (2, pre-existing), and UnitEgress (3, new) succeed,
		// then fail on UnitAPI (4).
		if writeCount == 4 {
			return &Error{
				Code:    "io_error",
				Message: "simulated failure",
				Path:    targetPath,
				cause:   injectedErr,
			}
		}
		return origHook(targetPath, data, fileMode, force)
	}

	_, err := Run(Options{
		ConfigPath: cfgPath,
		SystemdDir: sysDir,
		Yes:        true,
		Force:      true,
	})
	if !errors.Is(err, injectedErr) {
		t.Fatalf("expected injected write error, got %v", err)
	}

	// Newly written manifest.json and UnitEgress must be rolled back (removed).
	for _, rolledBack := range []string{cfgPath, filepath.Join(sysDir, UnitEgress)} {
		if _, statErr := os.Lstat(rolledBack); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected newly written file %s to be rolled back, statErr=%v", rolledBack, statErr)
		}
	}

	// Pre-existing UnitProxy must NOT have been deleted by rollback.
	if _, statErr := os.Lstat(preExistingPath); statErr != nil {
		t.Fatalf("expected pre-existing file %s to survive rollback, statErr=%v", preExistingPath, statErr)
	}
}
