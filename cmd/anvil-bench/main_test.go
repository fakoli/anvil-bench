package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fakoli/anvil-bench/internal/config"
	"github.com/fakoli/anvil-bench/internal/crypto"
	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/initcli"
	"github.com/fakoli/anvil-bench/internal/provisioner"
	"github.com/fakoli/anvil-bench/internal/proxy"
	"github.com/fakoli/anvil-bench/internal/storage"
)

var expectedSubcommands = []string{
	"init",
	"validate",
	"proxy",
	"egress",
	"api",
	"provisioner",
	"backup",
	"restore",
}

func TestRootHelpListsAllEightSubcommands(t *testing.T) {
	t.Parallel()

	cases := [][]string{
		{"--help"},
		{"-h"},
		{"help"},
	}

	for _, args := range cases {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := run(args, &stdout, &stderr)
			if code != exitOK {
				t.Fatalf("expected exit %d, got %d (stderr=%q)", exitOK, code, stderr.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("expected empty stderr, got %q", stderr.String())
			}
			out := stdout.String()
			for _, sub := range expectedSubcommands {
				if !strings.Contains(out, sub) {
					t.Errorf("root help output missing subcommand %q:\n%s", sub, out)
				}
			}
		})
	}
}

func TestRootHelpJSON(t *testing.T) {
	t.Parallel()

	cases := [][]string{
		{"--json", "--help"},
		{"--help", "--json"},
		{"help", "--json"},
	}

	for _, args := range cases {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := run(args, &stdout, &stderr)
			if code != exitOK {
				t.Fatalf("expected exit %d, got %d (stderr=%q)", exitOK, code, stderr.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("expected empty stderr, got %q", stderr.String())
			}
			var resp jsonHelpResponse
			if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
				t.Fatalf("invalid JSON help output: %v\nraw=%q", err, stdout.String())
			}
			if !resp.OK {
				t.Fatalf("expected ok=true, got false")
			}
			if len(resp.Subcommands) != len(expectedSubcommands) {
				t.Fatalf("expected %d subcommands, got %d", len(expectedSubcommands), len(resp.Subcommands))
			}
			got := make(map[string]bool, len(resp.Subcommands))
			for _, s := range resp.Subcommands {
				got[s.Name] = true
			}
			for _, want := range expectedSubcommands {
				if !got[want] {
					t.Errorf("JSON root help missing subcommand %q", want)
				}
			}
		})
	}
}

func TestEverySubcommandHelp(t *testing.T) {
	t.Parallel()

	for _, sub := range expectedSubcommands {
		for _, flagName := range []string{"--help", "-h"} {
			t.Run(sub+"_"+flagName, func(t *testing.T) {
				t.Parallel()
				var stdout, stderr bytes.Buffer
				code := run([]string{sub, flagName}, &stdout, &stderr)
				if code != exitOK {
					t.Fatalf("expected exit %d for %s %s, got %d (stderr=%q)", exitOK, sub, flagName, code, stderr.String())
				}
				if stderr.Len() != 0 {
					t.Fatalf("expected empty stderr, got %q", stderr.String())
				}
				out := stdout.String()
				if !strings.Contains(out, "anvil-bench "+sub) {
					t.Errorf("help for %q missing usage header:\n%s", sub, out)
				}
				if !strings.Contains(out, "--json") {
					t.Errorf("help for %q missing --json flag:\n%s", sub, out)
				}
			})
		}

		t.Run("help_"+sub, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := run([]string{"help", sub}, &stdout, &stderr)
			if code != exitOK {
				t.Fatalf("expected exit %d for help %s, got %d", exitOK, sub, code)
			}
			if !strings.Contains(stdout.String(), "--json") {
				t.Errorf("help %s missing --json flag:\n%s", sub, stdout.String())
			}
		})

		t.Run(sub+"_help_json", func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := run([]string{sub, "--help", "--json"}, &stdout, &stderr)
			if code != exitOK {
				t.Fatalf("expected exit %d, got %d (stderr=%q)", exitOK, code, stderr.String())
			}
			var resp jsonHelpResponse
			if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
				t.Fatalf("invalid JSON help output for %s: %v\nraw=%q", sub, err, stdout.String())
			}
			if !resp.OK || resp.Command != sub {
				t.Fatalf("unexpected help response: %+v", resp)
			}
			hasJSONFlag := false
			for _, f := range resp.Flags {
				if f.Name == "--json" {
					hasJSONFlag = true
					break
				}
			}
			if !hasJSONFlag {
				t.Errorf("JSON help for %q missing --json flag", sub)
			}
		})
	}
}

func TestJSONErrorsAndFlagSwallowingPrevention(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		args        []string
		wantExit    int
		wantCode    string
		wantCommand string
	}{
		{
			name:        "missing subcommand with --json",
			args:        []string{"--json"},
			wantExit:    exitUsageError,
			wantCode:    "missing_command",
			wantCommand: "",
		},
		{
			name:        "unknown root flag before --json",
			args:        []string{"--bogus", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "unknown_flag",
			wantCommand: "",
		},
		{
			name:        "unknown root flag after --json",
			args:        []string{"--json", "--bogus"},
			wantExit:    exitUsageError,
			wantCode:    "unknown_flag",
			wantCommand: "",
		},
		{
			name:        "unknown subcommand before --json",
			args:        []string{"nonexistent", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "unknown_command",
			wantCommand: "nonexistent",
		},
		{
			name:        "unknown subcommand after --json",
			args:        []string{"--json", "nonexistent"},
			wantExit:    exitUsageError,
			wantCode:    "unknown_command",
			wantCommand: "nonexistent",
		},
		{
			name:        "unknown subcommand flag before --json",
			args:        []string{"proxy", "--bogus", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "unknown_flag",
			wantCommand: "proxy",
		},
		{
			name:        "unknown subcommand flag after --json",
			args:        []string{"--json", "proxy", "--bogus"},
			wantExit:    exitUsageError,
			wantCode:    "unknown_flag",
			wantCommand: "proxy",
		},
		{
			name:        "validate missing required manifest path",
			args:        []string{"validate", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "missing_argument",
			wantCommand: "validate",
		},
		{
			name:        "validate conflicting config flag and positional arg",
			args:        []string{"validate", "--config", "/etc/anvil-bench/manifest.json", "extra.json", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "invalid_arguments",
			wantCommand: "validate",
		},
		{
			name:        "proxy missing required --config",
			args:        []string{"proxy", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "missing_argument",
			wantCommand: "proxy",
		},
		{
			name:        "proxy --config missing value before --json",
			args:        []string{"proxy", "--config", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "missing_argument",
			wantCommand: "proxy",
		},
		{
			name:        "proxy --config missing value before --listen sibling flag",
			args:        []string{"proxy", "--config", "--listen", "127.0.0.1:18470", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "missing_argument",
			wantCommand: "proxy",
		},
		{
			name:        "proxy --config missing value after --json",
			args:        []string{"--json", "proxy", "--config"},
			wantExit:    exitUsageError,
			wantCode:    "missing_argument",
			wantCommand: "proxy",
		},
		{
			name:        "egress missing required --config",
			args:        []string{"egress", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "missing_argument",
			wantCommand: "egress",
		},
		{
			name:        "api missing required --config",
			args:        []string{"api", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "missing_argument",
			wantCommand: "api",
		},
		{
			name:        "provisioner missing required --config",
			args:        []string{"provisioner", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "missing_argument",
			wantCommand: "provisioner",
		},
		{
			name:        "backup missing required --output",
			args:        []string{"backup", "--config", "/etc/anvil-bench/manifest.json", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "missing_argument",
			wantCommand: "backup",
		},
		{
			name:        "backup --snapshot without --sandbox rejected",
			args:        []string{"backup", "--config", "/etc/anvil-bench/manifest.json", "--output", "/var/backups/anvil-bench", "--snapshot", "snap-1", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "invalid_arguments",
			wantCommand: "backup",
		},
		{
			name:        "backup --output does not swallow sibling --verify flag",
			args:        []string{"backup", "--config", "/etc/anvil-bench/manifest.json", "--output", "--verify", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "missing_argument",
			wantCommand: "backup",
		},
		{
			name:        "backup --output --verify --json fails closed with missing_argument",
			args:        []string{"backup", "--output", "--verify", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "missing_argument",
			wantCommand: "backup",
		},
		{
			name:        "init --config --yes --json does not swallow --yes",
			args:        []string{"init", "--config", "--yes", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "missing_argument",
			wantCommand: "init",
		},
		{
			name:        "restore --input --verify --json does not swallow --verify",
			args:        []string{"restore", "--config", "/etc/anvil-bench/manifest.json", "--input", "--verify", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "missing_argument",
			wantCommand: "restore",
		},
		{
			name:        "restore missing required --input",
			args:        []string{"restore", "--config", "/etc/anvil-bench/manifest.json", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "missing_argument",
			wantCommand: "restore",
		},
		{
			name:        "init invalid edge mode",
			args:        []string{"init", "--edge-mode", "invalid", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "invalid_flag",
			wantCommand: "init",
		},
		{
			name:        "init invalid identity mode",
			args:        []string{"init", "--identity-mode", "invalid", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "invalid_flag",
			wantCommand: "init",
		},
		{
			name:        "init unexpected positional arg",
			args:        []string{"init", "extra", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "unexpected_argument",
			wantCommand: "init",
		},
		{
			name:        "help unknown subcommand",
			args:        []string{"help", "nope", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "unknown_command",
			wantCommand: "nope",
		},
		{
			name:        "invalid boolean on root --json",
			args:        []string{"--json", "--json=notabool"},
			wantExit:    exitUsageError,
			wantCode:    "invalid_flag",
			wantCommand: "",
		},
		{
			name:        "trailing --json overrides leading --json=false on root unknown flag",
			args:        []string{"--json=false", "--bogus", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "unknown_flag",
			wantCommand: "",
		},
		{
			name:        "trailing --json overrides leading --json=false on help unknown flag",
			args:        []string{"help", "--json=false", "--bogus", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "unknown_flag",
			wantCommand: "help",
		},
		{
			name:        "triple-dash flag fails with invalid_flag",
			args:        []string{"proxy", "---config", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "invalid_flag",
			wantCommand: "proxy",
		},
		{
			name:        "triple-dash flag before --help fails closed with invalid_flag",
			args:        []string{"proxy", "---config", "--help", "--json"},
			wantExit:    exitUsageError,
			wantCode:    "invalid_flag",
			wantCommand: "proxy",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			if code != tc.wantExit {
				t.Fatalf("args=%v: expected exit %d, got %d (stdout=%q stderr=%q)",
					tc.args, tc.wantExit, code, stdout.String(), stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("args=%v: expected empty stdout on error, got %q", tc.args, stdout.String())
			}
			var resp jsonErrorResponse
			if err := json.Unmarshal(stderr.Bytes(), &resp); err != nil {
				t.Fatalf("args=%v: expected valid JSON error on stderr, got error %v\nraw=%q",
					tc.args, err, stderr.String())
			}
			if resp.OK {
				t.Fatalf("args=%v: expected ok=false, got true", tc.args)
			}
			if resp.Command != tc.wantCommand {
				t.Errorf("args=%v: expected command=%q, got %q", tc.args, tc.wantCommand, resp.Command)
			}
			if resp.Error.Code != tc.wantCode {
				t.Errorf("args=%v: expected error.code=%q, got %q (message=%q)",
					tc.args, tc.wantCode, resp.Error.Code, resp.Error.Message)
			}
			if strings.TrimSpace(resp.Error.Message) == "" {
				t.Errorf("args=%v: expected non-empty error.message", tc.args)
			}
		})
	}
}

func TestPlainTextErrorsAndNilWritersNeverPanic(t *testing.T) {
	t.Parallel()

	t.Run("no args plain text error", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := run(nil, &stdout, &stderr)
		if code != exitUsageError {
			t.Fatalf("expected exit %d, got %d", exitUsageError, code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("expected empty stdout, got %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), "missing_command") {
			t.Fatalf("expected missing_command error in stderr, got %q", stderr.String())
		}
	})

	t.Run("nil writers do not panic", func(t *testing.T) {
		t.Parallel()
		if code := run([]string{"--help"}, nil, nil); code != exitOK {
			t.Fatalf("expected exit %d, got %d", exitOK, code)
		}
		if code := run([]string{"unknown", "--json"}, nil, nil); code != exitUsageError {
			t.Fatalf("expected exit %d, got %d", exitUsageError, code)
		}
	})

	t.Run("help after dangling value flag shows help", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := run([]string{"proxy", "--config", "--help"}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("expected exit %d, got %d (stderr=%q)", exitOK, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "anvil-bench proxy") {
			t.Fatalf("expected proxy help, got %q", stdout.String())
		}
	})

	t.Run("json=false overrides global --json", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := run([]string{"--json", "proxy", "--json=false", "--bogus"}, &stdout, &stderr)
		if code != exitUsageError {
			t.Fatalf("expected exit %d, got %d", exitUsageError, code)
		}
		if strings.HasPrefix(strings.TrimSpace(stderr.String()), "{") {
			t.Fatalf("expected plain text error when --json=false overrides --json, got %q", stderr.String())
		}
	})

	t.Run("trailing --json=false overrides leading --json on root and help errors", func(t *testing.T) {
		t.Parallel()
		for _, args := range [][]string{
			{"--json", "--bogus", "--json=false"},
			{"help", "--json", "--bogus", "--json=false"},
		} {
			var stdout, stderr bytes.Buffer
			code := run(args, &stdout, &stderr)
			if code != exitUsageError {
				t.Fatalf("args=%v: expected exit %d, got %d", args, exitUsageError, code)
			}
			if strings.HasPrefix(strings.TrimSpace(stderr.String()), "{") {
				t.Fatalf("args=%v: expected plain text error, got %q", args, stderr.String())
			}
		}
	})

	t.Run("triple-dash flag fails with invalid_flag in plain text", func(t *testing.T) {
		t.Parallel()
		for _, args := range [][]string{
			{"proxy", "---config"},
			{"proxy", "---config", "--help"},
		} {
			var stdout, stderr bytes.Buffer
			code := run(args, &stdout, &stderr)
			if code != exitUsageError {
				t.Fatalf("args=%v: expected exit %d, got %d (stdout=%q stderr=%q)", args, exitUsageError, code, stdout.String(), stderr.String())
			}
			if !strings.Contains(stderr.String(), "[invalid_flag]") {
				t.Fatalf("args=%v: expected [invalid_flag] in stderr, got %q", args, stderr.String())
			}
		}
	})

	t.Run("double dash passes dash-prefixed manifest path to validate", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := run([]string{"validate", "--json", "--", "--manifest.json"}, &stdout, &stderr)
		if code != exitFailure {
			t.Fatalf("expected exit %d, got %d (stderr=%q)", exitFailure, code, stderr.String())
		}
		var resp jsonErrorResponse
		if err := json.Unmarshal(stderr.Bytes(), &resp); err != nil {
			t.Fatalf("expected valid JSON error, got %v", err)
		}
		if resp.Error.Code != "validation_failed" {
			t.Fatalf("expected validation_failed, got %q", resp.Error.Code)
		}
	})
}

func TestInitAndValidateSubcommandsIntegration(t *testing.T) {
	t.Parallel()

	outDir := t.TempDir()

	// 1. Dry-run with --output-dir must succeed without colliding with /etc/anvil-bench/manifest.json.
	var dryOut, dryErr bytes.Buffer
	code := run([]string{"init", "--output-dir", outDir, "--yes", "--dry-run", "--json"}, &dryOut, &dryErr)
	if code != exitOK {
		t.Fatalf("init dry-run failed (exit=%d): stderr=%s", code, dryErr.String())
	}
	var dryRes initcli.Result
	if err := json.Unmarshal(dryOut.Bytes(), &dryRes); err != nil {
		t.Fatalf("decode init dry-run JSON: %v\nraw=%s", err, dryOut.String())
	}
	if !dryRes.OK || !dryRes.DryRun {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if dryRes.ManifestPath != filepath.Join(outDir, "manifest.json") {
		t.Fatalf("expected manifest path inside output-dir, got %q", dryRes.ManifestPath)
	}
	if len(dryRes.WrittenFiles) != 0 {
		t.Fatalf("expected 0 written files on dry-run, got %v", dryRes.WrittenFiles)
	}
	if len(dryRes.RenderedUnits) < 6 {
		t.Fatalf("expected >= 6 rendered units, got %d", len(dryRes.RenderedUnits))
	}

	// 2. Real write with custom --binary-path and --systemd-dir.
	customUnitsDir := filepath.Join(outDir, "custom-units")
	var writeOut, writeErr bytes.Buffer
	code = run([]string{
		"init",
		"--output-dir", outDir,
		"--systemd-dir", customUnitsDir,
		"--binary-path", "/opt/anvil-bench/anvil-bench",
		"--yes",
		"--json",
	}, &writeOut, &writeErr)
	if code != exitOK {
		t.Fatalf("init write failed (exit=%d): stderr=%s", code, writeErr.String())
	}
	var writeRes initcli.Result
	if err := json.Unmarshal(writeOut.Bytes(), &writeRes); err != nil {
		t.Fatalf("decode init write JSON: %v", err)
	}
	if !writeRes.OK || writeRes.DryRun || len(writeRes.WrittenFiles) < 7 {
		t.Fatalf("unexpected write result: %+v", writeRes)
	}
	proxyUnitBytes, err := os.ReadFile(filepath.Join(customUnitsDir, config.SystemdUnitProxy))
	if err != nil {
		t.Fatalf("read rendered proxy unit: %v", err)
	}
	if !strings.Contains(string(proxyUnitBytes), "/opt/anvil-bench/anvil-bench proxy") {
		t.Fatalf("expected custom --binary-path in rendered proxy unit:\n%s", string(proxyUnitBytes))
	}

	// 3. Validate written manifest via --config and via positional arg + canonical deploy/systemd.
	repoRoot := findRepoRoot(t)
	var valOut, valErr bytes.Buffer
	code = run([]string{
		"validate",
		"--config", writeRes.ManifestPath,
		"--systemd-dir", filepath.Join(repoRoot, "deploy", "systemd"),
		"--json",
	}, &valOut, &valErr)
	if code != exitOK {
		t.Fatalf("validate --config failed (exit=%d): stderr=%s", code, valErr.String())
	}
	var valResp validateResponse
	if err := json.Unmarshal(valOut.Bytes(), &valResp); err != nil {
		t.Fatalf("decode validate JSON: %v\nraw=%s", err, valOut.String())
	}
	if !valResp.OK || !valResp.SystemdChecked || valResp.Schema != config.SchemaVersion {
		t.Fatalf("unexpected validate response: %+v", valResp)
	}

	// 4. Positional validate in plain text + --strict=false skips canonical systemd check.
	var posOut, posErr bytes.Buffer
	code = run([]string{"validate", writeRes.ManifestPath}, &posOut, &posErr)
	if code != exitOK {
		t.Fatalf("positional validate failed (exit=%d): stderr=%s", code, posErr.String())
	}
	if !strings.Contains(posOut.String(), "Anvil Bench manifest valid:") {
		t.Fatalf("unexpected plain validate output: %q", posOut.String())
	}

	var nonStrictOut, nonStrictErr bytes.Buffer
	code = run([]string{"validate", "--strict=false", "--config", writeRes.ManifestPath, "--json"}, &nonStrictOut, &nonStrictErr)
	if code != exitOK {
		t.Fatalf("validate --strict=false failed (exit=%d): stderr=%s", code, nonStrictErr.String())
	}
	var nonStrictResp validateResponse
	if err := json.Unmarshal(nonStrictOut.Bytes(), &nonStrictResp); err != nil {
		t.Fatalf("decode non-strict validate JSON: %v", err)
	}
	if !nonStrictResp.OK || nonStrictResp.SystemdChecked {
		t.Fatalf("expected ok=true and systemd_checked=false for --strict=false, got %+v", nonStrictResp)
	}

	// 5. Invalid manifest fails closed with structured validation_failed JSON.
	badManifestPath := filepath.Join(outDir, "bad-manifest.json")
	if err := os.WriteFile(badManifestPath, []byte(`{"schema":"wrong/v0"}`), 0o644); err != nil {
		t.Fatalf("write bad manifest: %v", err)
	}
	var badOut, badErr bytes.Buffer
	code = run([]string{"validate", "--config", badManifestPath, "--json"}, &badOut, &badErr)
	if code != exitFailure {
		t.Fatalf("expected exit %d for invalid manifest, got %d", exitFailure, code)
	}
	var badResp jsonErrorResponse
	if err := json.Unmarshal(badErr.Bytes(), &badResp); err != nil {
		t.Fatalf("decode bad validate JSON: %v", err)
	}
	if badResp.Error.Code != "validation_failed" || len(badResp.Error.Issues) == 0 {
		t.Fatalf("expected validation_failed with issues, got %+v", badResp)
	}
}

func TestProxyDaemonStartReloadAndGracefulStop(t *testing.T) {
	t.Parallel()

	sockDir := shortTempDir(t, "ab-prx-")
	dataDir := t.TempDir()
	manifestPath := writeTestManifest(t, dataDir, filepath.Join(sockDir, "egress.sock"))

	keyDir := filepath.Join(dataDir, "proxy-keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatalf("mkdir keyDir: %v", err)
	}

	acaiKey := bytes.Repeat([]byte("a"), 32)
	cookieKey := bytes.Repeat([]byte("c"), 32)
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	edPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})

	if err := os.WriteFile(filepath.Join(keyDir, "connect-identity.key"), []byte(hex.EncodeToString(acaiKey)+"\n"), 0o600); err != nil {
		t.Fatalf("write acai key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "ed25519.key"), edPEM, 0o600); err != nil {
		t.Fatalf("write ed25519 key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "cookie.key"), []byte(hex.EncodeToString(cookieKey)+"\n"), 0o600); err != nil {
		t.Fatalf("write cookie key: %v", err)
	}

	routesPath := filepath.Join(dataDir, "routes.json")
	if err := os.WriteFile(routesPath, []byte(`{"schema":"anvil-bench-routes/v1","routes":[]}`), 0o640); err != nil {
		t.Fatalf("write routes.json: %v", err)
	}

	stateDir := filepath.Join(dataDir, "proxy-state")
	controlSock := filepath.Join(sockDir, "ctl.sock")
	provSock := filepath.Join(sockDir, "prov.sock")
	listenAddr := allocLoopbackAddr(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr bytes.Buffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- runContext(ctx, []string{
			"proxy",
			"--config", manifestPath,
			"--listen", listenAddr,
			"--control-socket", controlSock,
			"--provision-socket", provSock,
			"--routes", routesPath,
			"--state-dir", stateDir,
			"--key-dir", keyDir,
		}, nil, &stdout, &stderr)
	}()

	// Wait for /healthz on loopback TCP and control.sock UDS.
	waitForHTTPStatus(t, "http://"+listenAddr+"/healthz", http.StatusOK)

	ctlResp, err := proxy.SendControlCommand(context.Background(), controlSock, proxy.ControlRequest{Action: "reload"})
	if err != nil {
		t.Fatalf("control.sock reload failed: %v (stderr=%s)", err, stderr.String())
	}
	if !ctlResp.OK {
		t.Fatalf("expected control.sock reload ok=true, got %+v", ctlResp)
	}

	// Verify standalone FK-free revocations.db was created inside stateDir (not control.db).
	if _, err := os.Stat(filepath.Join(stateDir, "revocations.db")); err != nil {
		t.Fatalf("expected revocations.db in stateDir: %v", err)
	}

	cancel()
	select {
	case code := <-exitCh:
		if code != exitOK {
			t.Fatalf("proxy exited with %d (stderr=%s)", code, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for proxy graceful shutdown")
	}
}

func TestEgressDaemonStartAndGracefulStop(t *testing.T) {
	t.Parallel()

	sockDir := shortTempDir(t, "ab-egr-")
	dataDir := t.TempDir()
	egressSock := filepath.Join(sockDir, "egress.sock")
	manifestPath := writeTestManifest(t, dataDir, egressSock)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr bytes.Buffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- runContext(ctx, []string{
			"egress",
			"--config", manifestPath,
			"--listen", egressSock,
		}, nil, &stdout, &stderr)
	}()

	waitForUnixSocket(t, egressSock)

	// Send an HTTP proxy SSRF request to loopback over the egress UDS and verify fail-closed 403.
	conn, err := net.DialTimeout("unix", egressSock, 3*time.Second)
	if err != nil {
		t.Fatalf("dial egress UDS: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = io.WriteString(conn, "GET http://127.0.0.1:18468/api/v1/admin/users HTTP/1.1\r\nHost: 127.0.0.1:18468\r\nConnection: close\r\n\r\n")
	if err != nil {
		_ = conn.Close()
		t.Fatalf("write egress request: %v", err)
	}
	rawResp, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read egress response: %v", err)
	}
	if !strings.HasPrefix(string(rawResp), "HTTP/1.1 403 ") {
		t.Fatalf("expected HTTP 403 SSRF denial from egress daemon, got %q", string(rawResp))
	}

	cancel()
	select {
	case code := <-exitCh:
		if code != exitOK {
			t.Fatalf("egress exited with %d (stderr=%s)", code, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for egress graceful shutdown")
	}
}

func TestProvisionerAndAPIDaemonsStartServeAndGracefulStop(t *testing.T) {
	t.Parallel()

	sockDir := shortTempDir(t, "ab-pa-")
	dataDir := t.TempDir()
	egressSock := filepath.Join(sockDir, "egress.sock")
	provSock := filepath.Join(sockDir, "prov.sock")
	adminSock := filepath.Join(sockDir, "admin.sock")
	ctlSock := filepath.Join(sockDir, "ctl.sock")
	routesPath := filepath.Join(dataDir, "routes.json")
	sandboxesDir := filepath.Join(sockDir, "sbx")
	if err := os.MkdirAll(sandboxesDir, 0o700); err != nil {
		t.Fatalf("mkdir sandboxesDir: %v", err)
	}
	manifestPath := writeTestManifest(t, dataDir, egressSock)

	// 1. Start bench-provisioner.
	provCtx, provCancel := context.WithCancel(context.Background())
	defer provCancel()

	var provOut, provErr bytes.Buffer
	provExit := make(chan int, 1)
	go func() {
		provExit <- runContext(provCtx, []string{
			"provisioner",
			"--config", manifestPath,
			"--socket", provSock,
			"--admin-socket", adminSock,
			"--control-socket", ctlSock,
			"--routes", routesPath,
			"--sandboxes-dir", sandboxesDir,
		}, nil, &provOut, &provErr)
	}()

	waitForUnixSocket(t, provSock)
	waitForUnixSocket(t, adminSock)

	adminClient := provisioner.NewUnixAdminClient(adminSock, 5*time.Second)
	stResp, err := adminClient.Call(context.Background(), provisioner.AdminRequest{Action: "status"})
	if err != nil {
		t.Fatalf("admin.sock status failed: %v (stderr=%s)", err, provErr.String())
	}
	if !stResp.OK || stResp.Status == nil || !stResp.Status.Healthy {
		t.Fatalf("unexpected admin.sock status: %+v", stResp)
	}

	// 2. Start bench-api talking exclusively to bench-provisioner over admin.sock.
	apiKeyBytes := bytes.Repeat([]byte("b"), 32)
	apiKeyFile := filepath.Join(dataDir, "bench-api-identity.env")
	if err := os.WriteFile(apiKeyFile, []byte("BENCH_API_HMAC_KEY="+hex.EncodeToString(apiKeyBytes)+"\n"), 0o600); err != nil {
		t.Fatalf("write api key file: %v", err)
	}
	apiListenAddr := allocLoopbackAddr(t)

	apiCtx, apiCancel := context.WithCancel(context.Background())
	defer apiCancel()

	var apiOut, apiErr bytes.Buffer
	apiExit := make(chan int, 1)
	go func() {
		apiExit <- runContext(apiCtx, []string{
			"api",
			"--config", manifestPath,
			"--listen", apiListenAddr,
			"--admin-socket", adminSock,
			"--identity-key-file", apiKeyFile,
			"--socket-root", sockDir,
		}, nil, &apiOut, &apiErr)
	}()

	waitForTCPPort(t, apiListenAddr)

	// Send an authenticated acai1 GET /api/v1/me/session request and verify 200 OK.
	principal := "human:" + strings.Repeat("a", 64)
	now := time.Now().UTC()
	targetPath := "/api/v1/me/session"
	token, err := crypto.SignACAI1(apiKeyBytes, crypto.ACAI1Claims{
		V:            crypto.ACAI1Version,
		Iss:          crypto.ACAI1Issuer,
		KID:          defaultACAIKID,
		Resource:     "bench",
		Sub:          principal,
		Role:         "member",
		SID:          strings.Repeat("1", 32),
		Epoch:        strings.Repeat("2", 64),
		PG:           1,
		SG:           1,
		Host:         "bench.example.test",
		Method:       http.MethodGet,
		TargetSHA256: crypto.TargetSHA256(targetPath),
		IAT:          now.Unix(),
		Exp:          now.Add(30 * time.Second).Unix(),
		SessionExp:   now.Add(1 * time.Hour).Unix(),
		JTI:          strings.Repeat("3", 32),
	})
	if err != nil {
		t.Fatalf("sign acai1: %v", err)
	}

	req, err := http.NewRequest(http.MethodGet, "http://"+apiListenAddr+targetPath, nil)
	if err != nil {
		t.Fatalf("build api request: %v", err)
	}
	req.Host = "bench.example.test"
	req.Header.Set(crypto.ACAI1HeaderName, token)
	req.Header.Set("Accept", "application/json")

	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/me/session failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200 from bench-api /api/v1/me/session, got %d body=%s (stderr=%s)",
			resp.StatusCode, string(body), apiErr.String())
	}
	var sess struct {
		Principal string `json:"principal"`
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(body, &sess); err != nil {
		t.Fatalf("decode session JSON: %v", err)
	}
	if sess.Principal != principal || sess.CSRFToken == "" {
		t.Fatalf("unexpected session payload: %+v", sess)
	}

	// Graceful shutdown of both daemons.
	apiCancel()
	select {
	case code := <-apiExit:
		if code != exitOK {
			t.Fatalf("api exited with %d (stderr=%s)", code, apiErr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for api graceful shutdown")
	}

	provCancel()
	select {
	case code := <-provExit:
		if code != exitOK {
			t.Fatalf("provisioner exited with %d (stderr=%s)", code, provErr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for provisioner graceful shutdown")
	}
}

func TestBackupAndRestoreSubcommandsIntegration(t *testing.T) {
	// Not parallel because we temporarily install a fake SystemOps for volume backup/restore.
	dataDir := t.TempDir()
	backupDir := t.TempDir()
	restoreDir := filepath.Join(t.TempDir(), "restored-cp")
	volRestoreDir := filepath.Join(t.TempDir(), "restored-vol")
	sockDir := shortTempDir(t, "ab-bak-")
	manifestPath := writeTestManifest(t, dataDir, filepath.Join(sockDir, "egress.sock"))

	// Seed control.db and owners.json.
	dbPath := filepath.Join(dataDir, "provisioner", "control.db")
	ownersPath := filepath.Join(dataDir, "provisioner", "owners.json")
	store, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("open control.db: %v", err)
	}
	principal := "human:" + strings.Repeat("b", 64)
	if _, err := store.EnsurePrincipal(context.Background(), principal, "alice"); err != nil {
		t.Fatalf("ensure principal: %v", err)
	}
	if err := store.CreateBench(context.Background(), db.Bench{
		SandboxID:      "alice",
		OwnerPrincipal: principal,
		Track:          "guest",
		WorkspaceName:  "guest-alice",
		Port:           19001,
		Phase:          "running",
	}); err != nil {
		t.Fatalf("create bench: %v", err)
	}
	if err := db.WriteOwnersMirror(ownersPath, map[string]string{"alice": principal}); err != nil {
		t.Fatalf("write owners.json: %v", err)
	}

	// 1. Real control-plane backup (VACUUM INTO + owners.json) and restore/verify.
	_ = store.Close()

	var cpOut, cpErr bytes.Buffer
	code := run([]string{
		"backup",
		"--config", manifestPath,
		"--output", backupDir,
		"--method", "xfs-reflink",
		"--json",
	}, &cpOut, &cpErr)
	if code != exitOK {
		t.Fatalf("control-plane backup failed (exit=%d): stderr=%s", code, cpErr.String())
	}
	var cpResp backupCommandResponse
	if err := json.Unmarshal(cpOut.Bytes(), &cpResp); err != nil {
		t.Fatalf("decode backup JSON: %v\nraw=%s", err, cpOut.String())
	}
	if !cpResp.OK || cpResp.ControlPlane == nil || !cpResp.ControlPlane.OwnersIncluded {
		t.Fatalf("unexpected control-plane backup response: %+v", cpResp)
	}

	// Verify control-plane snapshot via restore --verify and restore --target.
	var verOut, verErr bytes.Buffer
	code = run([]string{
		"restore",
		"--config", manifestPath,
		"--input", backupDir,
		"--verify",
		"--json",
	}, &verOut, &verErr)
	if code != exitOK {
		t.Fatalf("control-plane restore --verify failed (exit=%d): stderr=%s", code, verErr.String())
	}

	var restOut, restErr bytes.Buffer
	code = run([]string{
		"restore",
		"--config", manifestPath,
		"--input", backupDir,
		"--target", restoreDir,
		"--json",
	}, &restOut, &restErr)
	if code != exitOK {
		t.Fatalf("control-plane restore --target failed (exit=%d): stderr=%s", code, restErr.String())
	}
	if _, err := os.Stat(filepath.Join(restoreDir, "control.db")); err != nil {
		t.Fatalf("expected restored control.db: %v", err)
	}
	if _, err := os.Stat(filepath.Join(restoreDir, "owners.json")); err != nil {
		t.Fatalf("expected restored owners.json: %v", err)
	}

	// 2. Volume backup & restore with --sandbox + --verify using an in-process xfs-reflink fake.
	imgPath := filepath.Join(dataDir, "volumes", "alice.ext4")
	mountTarget := filepath.Join(dataDir, "mounts", "alice")
	if err := os.MkdirAll(filepath.Dir(imgPath), 0o700); err != nil {
		t.Fatalf("mkdir volumes: %v", err)
	}
	if err := os.MkdirAll(mountTarget, 0o700); err != nil {
		t.Fatalf("mkdir mountTarget: %v", err)
	}
	if err := os.WriteFile(imgPath, []byte("synthetic-ext4-image-payload-for-cli-test"), 0o600); err != nil {
		t.Fatalf("write ext4 fixture: %v", err)
	}

	store, err = db.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen control.db: %v", err)
	}
	if err := store.RecordVolumeReceipt(context.Background(), db.VolumeReceipt{
		SandboxID:      "alice",
		VolumeName:     "bench-alice",
		FSUUID:         "11111111-2222-4333-8444-555555555555",
		ImagePath:      imgPath,
		MountTarget:    mountTarget,
		SizeBytes:      db.DefaultVolumeSizeBytes,
		InodeLimit:     db.DefaultVolumeInodeLimit,
		OwnerPrincipal: principal,
	}); err != nil {
		t.Fatalf("record volume receipt: %v", err)
	}
	_ = store.Close()

	origFactory := newStorageManager
	fakeOps := &fakeBackupSystemOps{mountedTarget: mountTarget, imagePath: imgPath}
	newStorageManager = func() *storage.Manager {
		return storage.NewManager(fakeOps)
	}
	t.Cleanup(func() {
		newStorageManager = origFactory
	})

	volBackupDir := t.TempDir()
	var vbOut, vbErr bytes.Buffer
	code = run([]string{
		"backup",
		"--config", manifestPath,
		"--output", volBackupDir,
		"--sandbox", "alice",
		"--method", "xfs-reflink",
		"--verify",
		"--json",
	}, &vbOut, &vbErr)
	if code != exitOK {
		t.Fatalf("volume backup failed (exit=%d): stderr=%s", code, vbErr.String())
	}
	var vbResp backupCommandResponse
	if err := json.Unmarshal(vbOut.Bytes(), &vbResp); err != nil {
		t.Fatalf("decode volume backup JSON: %v", err)
	}
	if !vbResp.OK || len(vbResp.Volumes) != 1 || len(vbResp.Verifications) != 1 {
		t.Fatalf("unexpected volume backup response: %+v", vbResp)
	}
	snapID := vbResp.Volumes[0].SnapshotID

	var vrOut, vrErr bytes.Buffer
	code = run([]string{
		"restore",
		"--config", manifestPath,
		"--input", volBackupDir,
		"--sandbox", "alice",
		"--snapshot", snapID,
		"--method", "xfs-reflink",
		"--target", volRestoreDir,
		"--json",
	}, &vrOut, &vrErr)
	if code != exitOK {
		t.Fatalf("volume restore failed (exit=%d): stderr=%s", code, vrErr.String())
	}
	var vrResp restoreCommandResponse
	if err := json.Unmarshal(vrOut.Bytes(), &vrResp); err != nil {
		t.Fatalf("decode volume restore JSON: %v", err)
	}
	if !vrResp.OK || vrResp.Volume == nil || vrResp.Volume.Checksum != vbResp.Volumes[0].Checksum {
		t.Fatalf("unexpected volume restore response: %+v", vrResp)
	}

	// 3. Fail-closed checks (F-02, F-03, F-04):
	// (a) restic backup without --password-file must fail closed (never downgrade to local).
	var noPassOut, noPassErr bytes.Buffer
	code = run([]string{
		"backup",
		"--config", manifestPath,
		"--output", t.TempDir(),
		"--method", "restic",
		"--json",
	}, &noPassOut, &noPassErr)
	if code != exitFailure {
		t.Fatalf("expected restic backup without --password-file to fail closed, got exit=%d stdout=%s", code, noPassOut.String())
	}

	// (b) restic control-plane backup with --verify must fail closed with verify_unsupported.
	pwFile := filepath.Join(t.TempDir(), "backup.key")
	if err := os.WriteFile(pwFile, []byte("synthetic-backup-passphrase-for-test\n"), 0o600); err != nil {
		t.Fatalf("write pwFile: %v", err)
	}
	var verUnsupOut, verUnsupErr bytes.Buffer
	code = run([]string{
		"backup",
		"--config", manifestPath,
		"--output", t.TempDir(),
		"--method", "restic",
		"--password-file", pwFile,
		"--verify",
		"--json",
	}, &verUnsupOut, &verUnsupErr)
	if code != exitFailure {
		t.Fatalf("expected restic control-plane --verify to fail closed, got exit=%d", code)
	}
	var verUnsupResp jsonErrorResponse
	if err := json.Unmarshal(verUnsupErr.Bytes(), &verUnsupResp); err != nil {
		t.Fatalf("decode verify_unsupported JSON: %v", err)
	}
	if verUnsupResp.Error.Code != "verify_unsupported" {
		t.Fatalf("expected verify_unsupported, got %+v", verUnsupResp)
	}

	// (c) restore without --sandbox on restic method fails closed with unsupported_method.
	var restUnsupOut, restUnsupErr bytes.Buffer
	code = run([]string{
		"restore",
		"--config", manifestPath,
		"--input", t.TempDir(),
		"--method", "restic",
		"--verify",
		"--json",
	}, &restUnsupOut, &restUnsupErr)
	if code != exitFailure {
		t.Fatalf("expected restic control-plane restore to fail closed, got exit=%d", code)
	}
	var restUnsupResp jsonErrorResponse
	if err := json.Unmarshal(restUnsupErr.Bytes(), &restUnsupResp); err != nil {
		t.Fatalf("decode unsupported_method JSON: %v", err)
	}
	if restUnsupResp.Error.Code != "unsupported_method" {
		t.Fatalf("expected unsupported_method, got %+v", restUnsupResp)
	}

	// (d) malformed manifest.json inside a local control-plane snapshot fails closed (F-04).
	if err := os.WriteFile(filepath.Join(cpResp.ControlPlane.ArtifactPath, "manifest.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt manifest.json: %v", err)
	}
	var badMetaOut, badMetaErr bytes.Buffer
	code = run([]string{
		"restore",
		"--config", manifestPath,
		"--input", cpResp.ControlPlane.ArtifactPath,
		"--verify",
		"--json",
	}, &badMetaOut, &badMetaErr)
	if code != exitFailure {
		t.Fatalf("expected corrupt manifest.json to fail closed, got exit=%d stdout=%s", code, badMetaOut.String())
	}
}

func TestACAIKIDEnvFallbackAndProxyHealthAddrFlag(t *testing.T) {
	// Not parallel because t.Setenv mutates process environment.
	t.Setenv("ANVIL_ACAI_KID", "k2-rotated")

	if got := resolveACAIKID(""); got != "k2-rotated" {
		t.Fatalf("expected ANVIL_ACAI_KID fallback \"k2-rotated\", got %q", got)
	}
	if got := resolveACAIKID("k3-flag"); got != "k3-flag" {
		t.Fatalf("expected explicit flag \"k3-flag\" to override env, got %q", got)
	}

	// Verify both proxy and api subcommands register --acai-kid with default ""
	// so ANVIL_ACAI_KID is reachable when the flag is omitted.
	for _, name := range []string{"proxy", "api"} {
		var found bool
		for _, c := range allSubcommands() {
			if c.Name != name {
				continue
			}
			found = true
			var opts cmdOptions
			fs := newSubcommandFlagSet(c, &opts)
			f := fs.Lookup("acai-kid")
			if f == nil {
				t.Fatalf("%s missing --acai-kid flag", name)
			}
			if f.DefValue != "" {
				t.Fatalf("%s --acai-kid default must be empty so ANVIL_ACAI_KID works, got %q", name, f.DefValue)
			}
		}
		if !found {
			t.Fatalf("subcommand %q not found", name)
		}
	}

	// Verify api rejects non-loopback --proxy-health-addr fail-closed (F-07).
	sockDir := shortTempDir(t, "ab-kid-")
	dataDir := t.TempDir()
	manifestPath := writeTestManifest(t, dataDir, filepath.Join(sockDir, "egress.sock"))
	apiKeyBytes := bytes.Repeat([]byte("e"), 32)
	apiKeyFile := filepath.Join(dataDir, "bench-api-identity.env")
	if err := os.WriteFile(apiKeyFile, []byte("BENCH_API_HMAC_KEY="+hex.EncodeToString(apiKeyBytes)+"\n"), 0o600); err != nil {
		t.Fatalf("write api key: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	code := run([]string{
		"api",
		"--config", manifestPath,
		"--identity-key-file", apiKeyFile,
		"--proxy-health-addr", "0.0.0.0:18470",
		"--json",
	}, &outBuf, &errBuf)
	if code != exitFailure {
		t.Fatalf("expected non-loopback --proxy-health-addr to fail closed, got exit=%d", code)
	}
	var errResp jsonErrorResponse
	if err := json.Unmarshal(errBuf.Bytes(), &errResp); err != nil {
		t.Fatalf("decode api error JSON: %v", err)
	}
	if errResp.Error.Code != "invalid_flag" {
		t.Fatalf("expected invalid_flag for non-loopback --proxy-health-addr, got %+v", errResp)
	}
}

func TestPackageReleaseScriptDeterministic(t *testing.T) {
	t.Parallel()

	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available on PATH")
	}

	repoRoot := findRepoRoot(t)
	scriptPath := filepath.Join(repoRoot, "scripts", "package_release.py")

	// Stage a synthetic binary to test deterministic packaging without nested `go build`.
	binDir := t.TempDir()
	fakeBin := filepath.Join(binDir, "anvil-bench")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\necho anvil-bench\n"), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}

	outDir1 := filepath.Join(t.TempDir(), "rel1")
	outDir2 := filepath.Join(t.TempDir(), "rel2")

	runPackager := func(outDir string) map[string]any {
		cmd := exec.Command(py, scriptPath,
			"--version", "0.1.0-test",
			"--output-dir", outDir,
			"--binary", fakeBin,
			"--goos", "linux",
			"--goarch", "amd64",
			"--source-date-epoch", "1700000000",
			"--json",
		)
		cmd.Dir = repoRoot
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("package_release.py failed: %v\noutput=%s", err, string(out))
		}
		var parsed map[string]any
		if err := json.Unmarshal(out, &parsed); err != nil {
			t.Fatalf("decode package_release JSON: %v\nraw=%s", err, string(out))
		}
		return parsed
	}

	res1 := runPackager(outDir1)
	res2 := runPackager(outDir2)

	sha1, _ := res1["sha256"].(string)
	sha2, _ := res2["sha256"].(string)
	if len(sha1) != 64 || sha1 != sha2 {
		t.Fatalf("expected identical deterministic SHA-256 across runs, got %q vs %q", sha1, sha2)
	}

	archivePath, _ := res1["archive"].(string)
	archiveBytes, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatalf("read release archive: %v", err)
	}
	actualSum := sha256.Sum256(archiveBytes)
	if hex.EncodeToString(actualSum[:]) != sha1 {
		t.Fatalf("archive SHA-256 mismatch: computed=%s reported=%s", hex.EncodeToString(actualSum[:]), sha1)
	}

	sumsPath, _ := res1["sha256sums"].(string)
	sumsBytes, err := os.ReadFile(sumsPath)
	if err != nil {
		t.Fatalf("read SHA256SUMS: %v", err)
	}
	wantLine := fmt.Sprintf("%s  anvil-bench-0.1.0-test-linux-amd64.tar.gz\n", sha1)
	if string(sumsBytes) != wantLine {
		t.Fatalf("unexpected SHA256SUMS content:\ngot:  %q\nwant: %q", string(sumsBytes), wantLine)
	}
}

// --- Test helpers ---

func findRepoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	dir := wd
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate go.mod above %q", wd)
		}
		dir = parent
	}
}

func shortTempDir(t *testing.T, prefix string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", prefix)
	if err != nil {
		t.Fatalf("mkdir short temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func writeTestManifest(t *testing.T, dataRoot, egressSock string) string {
	t.Helper()
	m, err := initcli.DefaultManifest(config.EdgeModeCloudflare, config.IdentityModeBundledConnect)
	if err != nil {
		t.Fatalf("default manifest: %v", err)
	}
	m.Storage.DataRoot = dataRoot
	m.Egress.Transport = config.EgressTransportUnixSocket
	m.Egress.BindAddr = egressSock
	m.Backup.TargetDir = t.TempDir()

	raw, err := initcli.MarshalManifest(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	path := filepath.Join(dataRoot, "manifest.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	return path
}

func allocLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate loopback port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitForHTTPStatus(t *testing.T, url string, wantStatus int) {
	t.Helper()
	client := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == wantStatus {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for HTTP %d from %s", wantStatus, url)
}

func waitForTCPPort(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for TCP listener %s", addr)
}

func waitForUnixSocket(t *testing.T, sockPath string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("unix", sockPath, 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for Unix socket %s", sockPath)
}

// fakeBackupSystemOps simulates fsfreeze + cp --reflink=always for offline CLI tests.
type fakeBackupSystemOps struct {
	mountedTarget string
	imagePath     string
}

func (f *fakeBackupSystemOps) FreeBytes(context.Context, string) (int64, error) {
	return 100 << 30, nil
}

func (f *fakeBackupSystemOps) IsMounted(_ context.Context, mountTarget string) (storage.MountInfo, error) {
	if filepath.Clean(mountTarget) == filepath.Clean(f.mountedTarget) {
		return storage.MountInfo{
			Mounted: true,
			FSType:  "ext4",
			Source:  "/dev/loop0",
			Options: "rw,nosuid,nodev",
		}, nil
	}
	return storage.MountInfo{}, nil
}

func (f *fakeBackupSystemOps) RunCommand(_ context.Context, name string, args ...string) ([]byte, error) {
	switch name {
	case "fsfreeze":
		return nil, nil
	case "losetup":
		for _, a := range args {
			if a == "BACK-FILE" {
				return []byte(f.imagePath + "\n"), nil
			}
		}
		return []byte("/dev/loop0\n"), nil
	case "cp":
		if len(args) >= 2 {
			src := args[len(args)-2]
			dst := args[len(args)-1]
			data, err := os.ReadFile(src)
			if err != nil {
				return nil, err
			}
			return nil, os.WriteFile(dst, data, 0o600)
		}
		return nil, errors.New("invalid cp args")
	default:
		return nil, fmt.Errorf("unexpected command %q %v", name, args)
	}
}

func (f *fakeBackupSystemOps) UnitActiveState(context.Context, string) (string, error) {
	return "inactive", nil
}

func (f *fakeBackupSystemOps) RemoveUnitFile(context.Context, string) error {
	return nil
}

func (f *fakeBackupSystemOps) DaemonReload(context.Context) error {
	return nil
}
