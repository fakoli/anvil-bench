package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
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

func TestJSONErrorsForInvalidInput(t *testing.T) {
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
			name:        "proxy --config missing value before --json and another flag",
			args:        []string{"proxy", "--config", "--json", "--listen", "127.0.0.1:18470"},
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

func TestUnimplementedSubcommandsReturnStructuredNonZeroError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		command string
		args    []string
	}{
		{
			name:    "init",
			command: "init",
			args:    []string{"init", "--yes", "--dry-run", "--json"},
		},
		{
			name:    "validate with flag",
			command: "validate",
			args:    []string{"validate", "--config", "/etc/anvil-bench/manifest.json", "--json"},
		},
		{
			name:    "validate with positional before --json",
			command: "validate",
			args:    []string{"validate", "/etc/anvil-bench/manifest.json", "--json"},
		},
		{
			name:    "proxy",
			command: "proxy",
			args:    []string{"proxy", "--config", "/etc/anvil-bench/manifest.json", "--listen", "127.0.0.1:18470", "--json"},
		},
		{
			name:    "egress",
			command: "egress",
			args:    []string{"egress", "--config", "/etc/anvil-bench/manifest.json", "--json"},
		},
		{
			name:    "api",
			command: "api",
			args:    []string{"api", "--config", "/etc/anvil-bench/manifest.json", "--listen", "127.0.0.1:18468", "--json"},
		},
		{
			name:    "provisioner",
			command: "provisioner",
			args:    []string{"provisioner", "--config", "/etc/anvil-bench/manifest.json", "--json"},
		},
		{
			name:    "backup",
			command: "backup",
			args:    []string{"backup", "--config", "/etc/anvil-bench/manifest.json", "--output", "/var/backups/anvil-bench/snap", "--json"},
		},
		{
			name:    "restore",
			command: "restore",
			args:    []string{"restore", "--config", "/etc/anvil-bench/manifest.json", "--input", "/var/backups/anvil-bench/snap", "--verify", "--json"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			if code != exitNotImplemented {
				t.Fatalf("expected exit %d, got %d (stdout=%q stderr=%q)",
					exitNotImplemented, code, stdout.String(), stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("expected empty stdout, got %q", stdout.String())
			}
			var resp jsonErrorResponse
			if err := json.Unmarshal(stderr.Bytes(), &resp); err != nil {
				t.Fatalf("expected valid JSON error, got %v\nraw=%q", err, stderr.String())
			}
			if resp.OK {
				t.Fatalf("expected ok=false")
			}
			if resp.Command != tc.command {
				t.Errorf("expected command=%q, got %q", tc.command, resp.Command)
			}
			if resp.Error.Code != "not_implemented" {
				t.Errorf("expected error.code=not_implemented, got %q", resp.Error.Code)
			}
			if !strings.Contains(resp.Error.Message, "not yet implemented") {
				t.Errorf("expected not yet implemented message, got %q", resp.Error.Message)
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

	t.Run("plain text unimplemented subcommand", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := run([]string{"init", "--yes"}, &stdout, &stderr)
		if code != exitNotImplemented {
			t.Fatalf("expected exit %d, got %d", exitNotImplemented, code)
		}
		if !strings.Contains(stderr.String(), "not_implemented") {
			t.Fatalf("expected not_implemented in stderr, got %q", stderr.String())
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
		if code != exitNotImplemented {
			t.Fatalf("expected exit %d, got %d (stderr=%q)", exitNotImplemented, code, stderr.String())
		}
		var resp jsonErrorResponse
		if err := json.Unmarshal(stderr.Bytes(), &resp); err != nil {
			t.Fatalf("expected valid JSON error, got %v", err)
		}
		if resp.Error.Code != "not_implemented" {
			t.Fatalf("expected not_implemented, got %q", resp.Error.Code)
		}
	})
}
