package config

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func repoSystemdDir(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", "deploy", "systemd"))
}

func loadRepoSystemdUnits(t *testing.T) map[string]string {
	t.Helper()
	dir := repoSystemdDir(t)
	expected := ExpectedSystemdUnits()
	units := make(map[string]string, len(expected))
	for _, name := range expected {
		fullPath := filepath.Join(dir, name)
		info, err := os.Lstat(fullPath)
		if err != nil {
			t.Fatalf("failed to stat %s: %v", fullPath, err)
		}
		if !info.Mode().IsRegular() {
			t.Fatalf("%s must be a regular file (mode=%v)", fullPath, info.Mode())
		}
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			t.Fatalf("failed to read %s: %v", fullPath, err)
		}
		units[name] = string(raw)
	}
	return units
}

func cloneUnits(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func TestSystemdUnitTemplatesHardeningInvariants(t *testing.T) {
	units := loadRepoSystemdUnits(t)
	if err := ValidateSystemdUnitMap(units); err != nil {
		t.Fatalf("ValidateSystemdUnitMap failed:\n%v", err)
	}

	t.Run("synthetic router.example.ts.net host is allowed", func(t *testing.T) {
		mutated := cloneUnits(units)
		mutated[SystemdUnitEgress] += "\n# Synthetic upstream example: router.example.ts.net\n"
		if err := ValidateSystemdUnitMap(mutated); err != nil {
			t.Fatalf("expected synthetic router.example.ts.net to be allowed, got: %v", err)
		}
	})

	t.Run("companion backup timer passes alongside 6 service units", func(t *testing.T) {
		mutated := cloneUnits(units)
		timerRaw, err := os.ReadFile(filepath.Join(repoSystemdDir(t), "anvil-bench-backup.timer"))
		if err != nil {
			t.Fatalf("read backup timer: %v", err)
		}
		mutated["anvil-bench-backup.timer"] = string(timerRaw)
		if err := ValidateSystemdUnitMap(mutated); err != nil {
			t.Fatalf("expected companion backup timer to pass ValidateSystemdUnitMap, got: %v", err)
		}
	})

	t.Run("backup service accepts LoadCredentialEncrypted", func(t *testing.T) {
		mutated := cloneUnits(units)
		mutated[SystemdUnitBackup] = strings.Replace(
			mutated[SystemdUnitBackup],
			"LoadCredential=backup.key:/etc/anvil-bench/provisioner/backup.key",
			"LoadCredentialEncrypted=backup.key:/etc/credstore.encrypted/backup.key",
			1,
		)
		if err := ValidateSystemdUnitMap(mutated); err != nil {
			t.Fatalf("expected LoadCredentialEncrypted to be accepted, got: %v", err)
		}
	})
}

func TestSystemdParserEdgeCases(t *testing.T) {
	t.Run("repeated keys, comments, line continuations, and list resets", func(t *testing.T) {
		raw := `
# Leading hash comment
; Leading semicolon comment
[Unit]
Description=Synthetic Parser Test

[Service]
User=bench-egress
InaccessiblePaths=/etc/anvil-bench/proxy \
# Comment inside continuation per systemd.syntax(7)
  /run/anvil-bench/proxy
InaccessiblePaths=/run/anvil-bench/provisioner
ReadWritePaths=/tmp/one /tmp/two
ReadWritePaths=
ReadWritePaths=/run/anvil-bench/egress
EnvironmentFile=/etc/anvil-bench/a.env
EnvironmentFile=
EnvironmentFile=/etc/anvil-bench/b.env
NoNewPrivileges=false
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
`
		u, err := parseSystemdUnit(raw)
		if err != nil {
			t.Fatalf("parseSystemdUnit failed: %v", err)
		}

		gotInacc := u.effectiveList("Service", "InaccessiblePaths")
		wantInacc := []string{"/etc/anvil-bench/proxy", "/run/anvil-bench/proxy", "/run/anvil-bench/provisioner"}
		if !slices.Equal(gotInacc, wantInacc) {
			t.Errorf("InaccessiblePaths = %v, want %v", gotInacc, wantInacc)
		}

		gotRW := u.effectiveList("Service", "ReadWritePaths")
		wantRW := []string{"/run/anvil-bench/egress"}
		if !slices.Equal(gotRW, wantRW) {
			t.Errorf("ReadWritePaths after reset = %v, want %v", gotRW, wantRW)
		}

		gotEnv := u.effectiveSingleValues("Service", "EnvironmentFile")
		wantEnv := []string{"/etc/anvil-bench/b.env"}
		if !slices.Equal(gotEnv, wantEnv) {
			t.Errorf("EnvironmentFile after reset = %v, want %v", gotEnv, wantEnv)
		}

		if got, ok := u.scalar("Service", "NoNewPrivileges"); !ok || got != "true" {
			t.Errorf("NoNewPrivileges = (%q, %v), want (\"true\", true)", got, ok)
		}
	})

	malformedCases := []struct {
		name string
		raw  string
	}{
		{
			name: "assignment before any section",
			raw:  "User=bench-proxy\n[Service]\n",
		},
		{
			name: "unclosed section header",
			raw:  "[Service\nUser=bench-proxy\n",
		},
		{
			name: "empty section header",
			raw:  "[]\nUser=bench-proxy\n",
		},
		{
			name: "missing equals sign",
			raw:  "[Service]\nNoNewPrivileges\n",
		},
		{
			name: "empty key",
			raw:  "[Service]\n=true\n",
		},
		{
			name: "unterminated line continuation",
			raw:  "[Service]\nInaccessiblePaths=/etc/anvil-bench/proxy \\\n",
		},
	}

	for _, tc := range malformedCases {
		t.Run("malformed: "+tc.name, func(t *testing.T) {
			if _, err := parseSystemdUnit(tc.raw); err == nil {
				t.Fatalf("expected parseSystemdUnit to reject %s, got nil error", tc.name)
			}
		})
	}
}

func TestSystemdHardeningGuardCatchesViolations(t *testing.T) {
	baseline := loadRepoSystemdUnits(t)

	// Confirm clean baseline first via exported ValidateSystemdUnitMap.
	if err := ValidateSystemdUnitMap(baseline); err != nil {
		t.Fatalf("baseline units unexpectedly failed validation: %v", err)
	}

	cases := []struct {
		name        string
		mutate      func(units map[string]string)
		wantSubstr  string
		wantUnitKey string
	}{
		{
			name: "missing backup service fails closed",
			mutate: func(u map[string]string) {
				delete(u, SystemdUnitBackup)
			},
			wantUnitKey: SystemdUnitBackup,
			wantSubstr:  "missing required systemd unit",
		},
		{
			name: "missing forward template fails closed",
			mutate: func(u map[string]string) {
				delete(u, SystemdUnitForwardTemplate)
			},
			wantUnitKey: SystemdUnitForwardTemplate,
			wantSubstr:  "missing required systemd unit",
		},
		{
			name: "duplicate OS user across units",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] = strings.Replace(u[SystemdUnitEgress], "User=bench-egress", "User=bench-proxy", 1)
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  "duplicates",
		},
		{
			name: "non-root unit running as root",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(u[SystemdUnitAPI], "User=bench-api", "User=root", 1)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  "non-root unit must not run as User",
		},
		{
			name: "NoNewPrivileges overridden to false on proxy",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(u[SystemdUnitProxy], "NoNewPrivileges=true", "NoNewPrivileges=true\nNoNewPrivileges=false", 1)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  `NoNewPrivileges="false"`,
		},
		{
			name: "NoNewPrivileges omitted on egress",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] = strings.Replace(u[SystemdUnitEgress], "NoNewPrivileges=true\n", "", 1)
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  `NoNewPrivileges=""`,
		},
		{
			name: "NoNewPrivileges omitted on forward template",
			mutate: func(u map[string]string) {
				u[SystemdUnitForwardTemplate] = strings.Replace(u[SystemdUnitForwardTemplate], "NoNewPrivileges=true\n", "", 1)
			},
			wantUnitKey: SystemdUnitForwardTemplate,
			wantSubstr:  `NoNewPrivileges=""`,
		},
		{
			name: "ProtectSystem relaxed from strict to full",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] = strings.Replace(u[SystemdUnitEgress], "ProtectSystem=strict", "ProtectSystem=full", 1)
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  `ProtectSystem="full"`,
		},
		{
			name: "ProtectHome disabled on api",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(u[SystemdUnitAPI], "ProtectHome=true", "ProtectHome=false", 1)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  `ProtectHome="false"`,
		},
		{
			name: "PrivateTmp disabled on proxy",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(u[SystemdUnitProxy], "PrivateTmp=true", "PrivateTmp=false", 1)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  `PrivateTmp="false"`,
		},
		{
			name: "non-empty CapabilityBoundingSet on non-root unit",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(u[SystemdUnitProxy], "CapabilityBoundingSet=", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE", 1)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  "CapabilityBoundingSet must be empty",
		},
		{
			name: "missing CapabilityBoundingSet on non-root unit",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] = strings.Replace(u[SystemdUnitEgress], "CapabilityBoundingSet=\n", "", 1)
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  "missing explicit empty CapabilityBoundingSet=",
		},
		{
			name: "non-empty AmbientCapabilities on non-root unit",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(u[SystemdUnitAPI], "AmbientCapabilities=", "AmbientCapabilities=CAP_NET_RAW", 1)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  "AmbientCapabilities must be empty",
		},
		{
			name: "bench-proxy missing IPAddressDeny=any",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(u[SystemdUnitProxy], "IPAddressDeny=any\n", "", 1)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  `IPAddressDeny must include "any"`,
		},
		{
			name: "bench-proxy missing IPAddressAllow=localhost",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(u[SystemdUnitProxy], "IPAddressAllow=localhost\n", "", 1)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  `IPAddressAllow must include "localhost"`,
		},
		{
			name: "bench-proxy allows non-loopback IP range",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(u[SystemdUnitProxy], "IPAddressAllow=localhost", "IPAddressAllow=localhost 10.0.0.0/8", 1)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  "non-loopback target",
		},
		{
			name: "bench-proxy missing StateDirectory=anvil-bench/proxy",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(u[SystemdUnitProxy], "StateDirectory=anvil-bench/proxy\n", "", 1)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  `StateDirectory=""`,
		},
		{
			name: "bench-proxy StateDirectoryMode wider than 0700",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(u[SystemdUnitProxy], "StateDirectoryMode=0700", "StateDirectoryMode=0750", 1)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  `StateDirectoryMode="0750", want "0700"`,
		},
		{
			name: "bench-proxy leaks /var/lib/anvil-bench/mounts",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(u[SystemdUnitProxy], " /var/lib/anvil-bench/mounts", "", 1)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  "InaccessiblePaths must cover /var/lib/anvil-bench/mounts",
		},
		{
			name: "bench-proxy leaks /run/anvil-bench/api-bridge",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(u[SystemdUnitProxy], " /run/anvil-bench/api-bridge", "", 1)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  "InaccessiblePaths must cover /run/anvil-bench/api-bridge",
		},
		{
			name: "bench-proxy leaks /run/anvil-bench/sandboxes",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(u[SystemdUnitProxy], "/run/anvil-bench/sandboxes ", "", 1)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  "InaccessiblePaths must cover /run/anvil-bench/sandboxes",
		},
		{
			name: "bench-proxy leaks /run/anvil-bench/egress",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(u[SystemdUnitProxy], " /run/anvil-bench/egress", "", 1)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  "InaccessiblePaths must cover /run/anvil-bench/egress",
		},
		{
			name: "bench-egress sets IPAddressDeny=any",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] = strings.Replace(u[SystemdUnitEgress], "[Install]", "IPAddressDeny=any\n\n[Install]", 1)
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  "must not set IPAddressDeny=any",
		},
		{
			name: "bench-egress missing /etc/anvil-bench/proxy in InaccessiblePaths",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] = strings.Replace(u[SystemdUnitEgress], "/etc/anvil-bench/proxy ", "", 1)
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  "InaccessiblePaths must cover /etc/anvil-bench/proxy",
		},
		{
			name: "bench-egress missing /run/anvil-bench/provisioner in InaccessiblePaths",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] = strings.Replace(u[SystemdUnitEgress], " /run/anvil-bench/provisioner", "", 1)
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  "InaccessiblePaths must cover /run/anvil-bench/provisioner",
		},
		{
			name: "bench-egress leaks /var/lib/anvil-bench/mounts",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] = strings.Replace(u[SystemdUnitEgress], " /var/lib/anvil-bench/mounts", "", 1)
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  "InaccessiblePaths must cover /var/lib/anvil-bench/mounts",
		},
		{
			name: "bench-egress leaks /run/anvil-bench/sandboxes",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] = strings.Replace(u[SystemdUnitEgress], " /run/anvil-bench/sandboxes", "", 1)
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  "InaccessiblePaths must cover /run/anvil-bench/sandboxes",
		},
		{
			name: "bench-egress leaks /run/anvil-bench/api-bridge",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] = strings.Replace(u[SystemdUnitEgress], " /run/anvil-bench/api-bridge", "", 1)
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  "InaccessiblePaths must cover /run/anvil-bench/api-bridge",
		},
		{
			name: "bench-egress resets InaccessiblePaths with empty directive",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] = strings.Replace(
					u[SystemdUnitEgress],
					"[Install]",
					"InaccessiblePaths=\n\n[Install]",
					1,
				)
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  "InaccessiblePaths must cover /etc/anvil-bench/proxy",
		},
		{
			name: "bench-egress uses optional dash prefix on InaccessiblePaths",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] = strings.Replace(u[SystemdUnitEgress], "/etc/anvil-bench/proxy", "-/etc/anvil-bench/proxy", 1)
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  "InaccessiblePaths must cover /etc/anvil-bench/proxy",
		},
		{
			name: "bench-api missing IPAddressDeny=any",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(u[SystemdUnitAPI], "IPAddressDeny=any\n", "", 1)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  `IPAddressDeny must include "any"`,
		},
		{
			name: "bench-api missing ReadWritePaths for /run/anvil-bench/api-bridge",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(u[SystemdUnitAPI], "\n  /run/anvil-bench/api-bridge /run/anvil-bench/sandboxes", "\n  /run/anvil-bench/sandboxes", 1)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  "ReadWritePaths must include /run/anvil-bench/api-bridge",
		},
		{
			name: "bench-api missing ReadWritePaths for /run/anvil-bench/sandboxes",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(u[SystemdUnitAPI], "\n  /run/anvil-bench/api-bridge /run/anvil-bench/sandboxes", "\n  /run/anvil-bench/api-bridge", 1)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  "ReadWritePaths must include /run/anvil-bench/sandboxes",
		},
		{
			name: "bench-api masks /run/anvil-bench/api-bridge in InaccessiblePaths",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(u[SystemdUnitAPI], "[Install]", "InaccessiblePaths=/run/anvil-bench/api-bridge\n\n[Install]", 1)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  "InaccessiblePaths must not mask /run/anvil-bench/api-bridge",
		},
		{
			name: "bench-api missing InaccessiblePaths for proxy secrets",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(u[SystemdUnitAPI], "/etc/anvil-bench/proxy ", "", 1)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  "InaccessiblePaths must cover /etc/anvil-bench/proxy",
		},
		{
			name: "bench-api leaks /var/lib/anvil-bench/volumes",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(u[SystemdUnitAPI], "/var/lib/anvil-bench/volumes ", "", 1)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  "InaccessiblePaths must cover /var/lib/anvil-bench/volumes",
		},
		{
			name: "bench-api leaks /var/lib/anvil-bench/mounts",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(u[SystemdUnitAPI], " /var/lib/anvil-bench/mounts", "", 1)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  "InaccessiblePaths must cover /var/lib/anvil-bench/mounts",
		},
		{
			name: "bench-api references shared gateway.env",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(
					u[SystemdUnitAPI],
					"EnvironmentFile=/etc/anvil-bench/api/bench-api-identity.env",
					"EnvironmentFile=/etc/anvil-connect/gateway.env",
					1,
				)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  "gateway.env",
		},
		{
			name: "any unit mentions gateway.env even in a comment",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] += "\n# Do not use gateway.env\n"
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  "gateway.env",
		},
		{
			name: "bench-api mounts extra EnvironmentFile",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(
					u[SystemdUnitAPI],
					"EnvironmentFile=/etc/anvil-bench/api/bench-api-identity.env",
					"EnvironmentFile=/etc/anvil-bench/api/bench-api-identity.env\nEnvironmentFile=/etc/anvil-bench/api/extra.env",
					1,
				)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  "EnvironmentFile must bind strictly to",
		},
		{
			name: "bench-api uses optional dash prefix on EnvironmentFile",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(
					u[SystemdUnitAPI],
					"EnvironmentFile=/etc/anvil-bench/api/bench-api-identity.env",
					"EnvironmentFile=-/etc/anvil-bench/api/bench-api-identity.env",
					1,
				)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  "EnvironmentFile must bind strictly to",
		},
		{
			name: "bench-provisioner wrong user",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(u[SystemdUnitProvisioner], "User=root", "User=bench-provisioner", 1)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  `User="bench-provisioner", want "root"`,
		},
		{
			name: "bench-provisioner missing RuntimeDirectoryMode=0750",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(u[SystemdUnitProvisioner], "RuntimeDirectoryMode=0750", "RuntimeDirectoryMode=0777", 1)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  `RuntimeDirectoryMode="0777"`,
		},
		{
			name: "bench-provisioner missing /dev/loop-control DeviceAllow",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(u[SystemdUnitProvisioner], "DeviceAllow=/dev/loop-control rw\n", "", 1)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  `DeviceAllow must include "/dev/loop-control rw"`,
		},
		{
			name: "bench-provisioner missing block-loop DeviceAllow",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(u[SystemdUnitProvisioner], "DeviceAllow=block-loop rw\n", "", 1)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  `DeviceAllow must include "block-loop rw"`,
		},
		{
			name: "bench-provisioner enables ProtectClock=true",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(u[SystemdUnitProvisioner], "[Install]", "ProtectClock=true\n\n[Install]", 1)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  "breaks loop device mounts",
		},
		{
			name: "bench-provisioner enables PrivateDevices=true",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(u[SystemdUnitProvisioner], "[Install]", "PrivateDevices=true\n\n[Install]", 1)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  "blocks /dev/loop-control",
		},
		{
			name: "bench-provisioner sets ProtectHome=true",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(u[SystemdUnitProvisioner], "\nInaccessiblePaths=/root\n", "\nProtectHome=true\nInaccessiblePaths=/root\n", 1)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  "masks /run/user/1000",
		},
		{
			name: "bench-provisioner omits InaccessiblePaths=/root",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(u[SystemdUnitProvisioner], "\nInaccessiblePaths=/root\n", "\n", 1)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  "InaccessiblePaths must cover /root",
		},
		{
			name: "bench-provisioner missing mounts StateDirectory",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(u[SystemdUnitProvisioner], " anvil-bench/mounts", "", 1)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  "StateDirectory must include anvil-bench/mounts",
		},
		{
			name: "bench-provisioner missing api-bridge RuntimeDirectory",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(u[SystemdUnitProvisioner], " anvil-bench/api-bridge", "", 1)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  "RuntimeDirectory must include anvil-bench/api-bridge",
		},
		{
			name: "bench-provisioner missing sandboxes RuntimeDirectory",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(u[SystemdUnitProvisioner], " anvil-bench/sandboxes", "", 1)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  "RuntimeDirectory must include anvil-bench/sandboxes",
		},
		{
			name: "bench-provisioner missing bench-api chgrp ExecStartPre",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(u[SystemdUnitProvisioner], "ExecStartPre=+/usr/bin/chgrp bench-api /run/anvil-bench/api-bridge\n", "", 1)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  "ExecStartPre must include",
		},
		{
			name: "bench-provisioner missing sandboxes chmod 0711 ExecStartPre",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(u[SystemdUnitProvisioner], "ExecStartPre=+/usr/bin/chmod 0711 /run/anvil-bench/sandboxes\n", "", 1)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  "chmod 0711 /run/anvil-bench/sandboxes",
		},
		{
			name: "backup service missing LoadCredential backup.key",
			mutate: func(u map[string]string) {
				u[SystemdUnitBackup] = strings.Replace(u[SystemdUnitBackup], "LoadCredential=backup.key:/etc/anvil-bench/provisioner/backup.key\n", "", 1)
			},
			wantUnitKey: SystemdUnitBackup,
			wantSubstr:  "must declare strictly LoadCredential=backup.key",
		},
		{
			name: "backup service smuggles extra LoadCredential for proxy key",
			mutate: func(u map[string]string) {
				u[SystemdUnitBackup] = strings.Replace(
					u[SystemdUnitBackup],
					"LoadCredential=backup.key:/etc/anvil-bench/provisioner/backup.key",
					"LoadCredential=backup.key:/etc/anvil-bench/provisioner/backup.key\nLoadCredential=leaked:/etc/anvil-bench/proxy/ed25519.key",
					1,
				)
			},
			wantUnitKey: SystemdUnitBackup,
			wantSubstr:  "must declare strictly LoadCredential=backup.key",
		},
		{
			name: "egress service smuggles proxy key via LoadCredential",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] = strings.Replace(u[SystemdUnitEgress], "[Install]", "LoadCredential=leaked:/etc/anvil-bench/proxy/ed25519.key\n\n[Install]", 1)
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  "must not declare LoadCredential",
		},
		{
			name: "inline SetCredential secret rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitBackup] += "\nSetCredential=backup.key:synthetic-inline-secret\n"
			},
			wantUnitKey: SystemdUnitBackup,
			wantSubstr:  "must not embed inline secrets via SetCredential",
		},
		{
			name: "inline SetCredential secret followed by empty reset still rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitBackup] += "\nSetCredential=backup.key:synthetic-inline-secret\nSetCredential=\n"
			},
			wantUnitKey: SystemdUnitBackup,
			wantSubstr:  "must not embed inline secrets via SetCredential",
		},
		{
			name: "inline SetCredentialEncrypted followed by empty reset still rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitBackup] += "\nSetCredentialEncrypted=backup.key:synthetic-inline-blob\nSetCredentialEncrypted=\n"
			},
			wantUnitKey: SystemdUnitBackup,
			wantSubstr:  "must not embed inline secrets via SetCredentialEncrypted",
		},
		{
			name: "bench-provisioner ProtectHome=read-only rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(u[SystemdUnitProvisioner], "\nInaccessiblePaths=/root\n", "\nProtectHome=read-only\nInaccessiblePaths=/root\n", 1)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  `ProtectHome="read-only"`,
		},
		{
			name: "trailing --config override rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(
					u[SystemdUnitProxy],
					"--config /etc/anvil-bench/manifest.json",
					"--config /etc/anvil-bench/manifest.json --config /tmp/override.json",
					1,
				)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  "must pass --config /etc/anvil-bench/manifest.json",
		},
		{
			name: "single-dash -config override rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(
					u[SystemdUnitProxy],
					"--config /etc/anvil-bench/manifest.json",
					"--config /etc/anvil-bench/manifest.json -config /tmp/override.json",
					1,
				)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  "must pass --config /etc/anvil-bench/manifest.json",
		},
		{
			name: "single-dash -password-file override rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitBackup] = strings.Replace(
					u[SystemdUnitBackup],
					"--password-file %d/backup.key",
					"--password-file %d/backup.key -password-file=/etc/anvil-bench/proxy/ed25519.key",
					1,
				)
			},
			wantUnitKey: SystemdUnitBackup,
			wantSubstr:  "must pass --password-file %d/backup.key",
		},
		{
			name: "backup service enables PrivateTmp=true",
			mutate: func(u map[string]string) {
				u[SystemdUnitBackup] = strings.Replace(u[SystemdUnitBackup], "\nPrivateTmp=false\n", "\nPrivateTmp=true\n", 1)
			},
			wantUnitKey: SystemdUnitBackup,
			wantSubstr:  `PrivateTmp="true", want "false"`,
		},
		{
			name: "backup service leaks /etc/anvil-bench/proxy",
			mutate: func(u map[string]string) {
				u[SystemdUnitBackup] = strings.Replace(u[SystemdUnitBackup], "/etc/anvil-bench/proxy ", "", 1)
			},
			wantUnitKey: SystemdUnitBackup,
			wantSubstr:  "InaccessiblePaths must cover /etc/anvil-bench/proxy",
		},
		{
			name: "backup service passes wrong password-file",
			mutate: func(u map[string]string) {
				u[SystemdUnitBackup] = strings.Replace(u[SystemdUnitBackup], "--password-file %d/backup.key", "--password-file /etc/anvil-bench/provisioner/backup.key", 1)
			},
			wantUnitKey: SystemdUnitBackup,
			wantSubstr:  "must pass --password-file %d/backup.key",
		},
		{
			name: "forward template sets User=root",
			mutate: func(u map[string]string) {
				u[SystemdUnitForwardTemplate] = strings.Replace(u[SystemdUnitForwardTemplate], "Type=simple", "Type=simple\nUser=root", 1)
			},
			wantUnitKey: SystemdUnitForwardTemplate,
			wantSubstr:  "must not set User=",
		},
		{
			name: "forward template reads root provisioner runtime dir",
			mutate: func(u map[string]string) {
				u[SystemdUnitForwardTemplate] = strings.Replace(
					u[SystemdUnitForwardTemplate],
					"EnvironmentFile=%E/anvil-bench/forward-%i.env",
					"EnvironmentFile=/run/anvil-bench/provisioner/forward-%i.env",
					1,
				)
			},
			wantUnitKey: SystemdUnitForwardTemplate,
			wantSubstr:  "EnvironmentFile must bind strictly to [%E/anvil-bench/forward-%i.env]",
		},
		{
			name: "forward template binds non-loopback address",
			mutate: func(u map[string]string) {
				u[SystemdUnitForwardTemplate] = strings.Replace(u[SystemdUnitForwardTemplate], "--bind 127.0.0.1", "--bind 0.0.0.0", 1)
			},
			wantUnitKey: SystemdUnitForwardTemplate,
			wantSubstr:  "disallowed non-loopback IPv4 literal",
		},
		{
			name: "localhost URL rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(u[SystemdUnitAPI], "Documentation=https://bench.example.test/docs/architecture", "Documentation=http://localhost:18468/docs", 1)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  "localhost URLs",
		},
		{
			name: "non-synthetic external URL rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(u[SystemdUnitProxy], "https://bench.example.test/docs/architecture", "https://not-synthetic.invalid/docs", 1)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  "non-synthetic host",
		},
		{
			name: "literal secret in Environment directive rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(u[SystemdUnitAPI], "[Install]", "Environment=ANVIL_HMAC_SECRET=deadbeef1234\n\n[Install]", 1)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  "must not embed literal secrets",
		},
		{
			name: "literal private key marker rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] += "\n# -----BEGIN PRIVATE KEY-----\n"
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  "literal secret or private key material",
		},
		{
			name: "email address rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] += "\n# maintainer: operator@example.invalid\n"
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  "email addresses",
		},
		{
			name: "personal home directory rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] += "\n# /home/alice/bin\n"
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  "personal home directory",
		},
		{
			name: "non-loopback IPv4 rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(u[SystemdUnitAPI], "127.0.0.1:18468", "0.0.0.0:18468", 1)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  "disallowed non-loopback IPv4 literal",
		},
		{
			name: "disallowed tailnet host after allowed router.example.ts.net rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] += "\n# router.example.ts.net -> prod.private-net.ts.net\n"
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  `non-synthetic tailnet host "prod.private-net.ts.net"`,
		},
		{
			name: "bare example.ts.net without subdomain rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] += "\n# example.ts.net\n"
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  `non-synthetic tailnet host "example.ts.net"`,
		},
		{
			name: "provisioner bare StateDirectory=anvil-bench rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(
					u[SystemdUnitProvisioner],
					"StateDirectory=anvil-bench/provisioner anvil-bench/volumes anvil-bench/mounts",
					"StateDirectory=anvil-bench",
					1,
				)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  "must not claim bare anvil-bench",
		},
		{
			name: "provisioner missing bench-proxy chgrp ExecStartPre rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(
					u[SystemdUnitProvisioner],
					"ExecStartPre=+/usr/bin/chgrp bench-proxy /run/anvil-bench/provisioner\n",
					"",
					1,
				)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  "ExecStartPre must include",
		},
		{
			name: "provisioner missing RuntimeDirectoryPreserve=yes rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitProvisioner] = strings.Replace(u[SystemdUnitProvisioner], "RuntimeDirectoryPreserve=yes\n", "", 1)
			},
			wantUnitKey: SystemdUnitProvisioner,
			wantSubstr:  `RuntimeDirectoryPreserve="", want "yes"`,
		},
		{
			name: "proxy missing After=anvil-bench-provisioner.service rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(u[SystemdUnitProxy], "After=network-online.target anvil-bench-provisioner.service", "After=network-online.target", 1)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  "After must include anvil-bench-provisioner.service",
		},
		{
			name: "egress missing After=anvil-bench-proxy.service rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitEgress] = strings.Replace(u[SystemdUnitEgress], " anvil-bench-proxy.service", "", 1)
			},
			wantUnitKey: SystemdUnitEgress,
			wantSubstr:  "After must include anvil-bench-proxy.service",
		},
		{
			name: "api missing After=anvil-bench-provisioner.service rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitAPI] = strings.Replace(u[SystemdUnitAPI], " anvil-bench-provisioner.service", "", 1)
			},
			wantUnitKey: SystemdUnitAPI,
			wantSubstr:  "After must include anvil-bench-provisioner.service",
		},
		{
			name: "ExecStart config path suffix spoofing rejected",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(
					u[SystemdUnitProxy],
					"--config /etc/anvil-bench/manifest.json",
					"--config /etc/anvil-bench/manifest.json.evil",
					1,
				)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  "must pass --config /etc/anvil-bench/manifest.json",
		},
		{
			name: "ExecStart missing subcommand rejected without panic",
			mutate: func(u map[string]string) {
				u[SystemdUnitProxy] = strings.Replace(
					u[SystemdUnitProxy],
					"ExecStart=/usr/local/bin/anvil-bench proxy --config /etc/anvil-bench/manifest.json --listen 127.0.0.1:18470",
					"ExecStart=/usr/local/bin/anvil-bench",
					1,
				)
			},
			wantUnitKey: SystemdUnitProxy,
			wantSubstr:  "must invoke /usr/local/bin/anvil-bench proxy",
		},
		{
			name: "companion timer hygiene violation rejected",
			mutate: func(u map[string]string) {
				u["anvil-bench-backup.timer"] = "[Unit]\nDescription=Bad Timer\nDocumentation=http://localhost:9000/bad\n[Timer]\nOnCalendar=daily\n"
			},
			wantUnitKey: "anvil-bench-backup.timer",
			wantSubstr:  "localhost URLs",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := cloneUnits(baseline)
			tc.mutate(mutated)
			err := ValidateSystemdUnitMap(mutated)
			if err == nil {
				t.Fatalf("expected error containing %q for %s, got nil", tc.wantSubstr, tc.wantUnitKey)
			}
			errText := err.Error()
			if !strings.Contains(errText, tc.wantUnitKey) || !strings.Contains(errText, tc.wantSubstr) {
				t.Fatalf("expected error matching unit=%q substr=%q, got:\n%s",
					tc.wantUnitKey, tc.wantSubstr, errText)
			}
		})
	}
}
