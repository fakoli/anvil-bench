package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordedCommand struct {
	Req CommandRequest
}

type fakeRunner struct {
	mu       sync.Mutex
	commands []recordedCommand
	handler  func(ctx context.Context, req CommandRequest) (CommandResult, error)
}

func (f *fakeRunner) Run(ctx context.Context, req CommandRequest) (CommandResult, error) {
	f.mu.Lock()
	cloned := CommandRequest{
		Name:  req.Name,
		Args:  append([]string(nil), req.Args...),
		Env:   append([]string(nil), req.Env...),
		Stdin: append([]byte(nil), req.Stdin...),
		Dir:   req.Dir,
	}
	f.commands = append(f.commands, recordedCommand{Req: cloned})
	handler := f.handler
	f.mu.Unlock()

	if handler != nil {
		return handler(ctx, cloned)
	}
	return CommandResult{ExitCode: 0}, nil
}

func (f *fakeRunner) Calls() []recordedCommand {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedCommand, len(f.commands))
	copy(out, f.commands)
	return out
}

type fakeInspector struct {
	mu      sync.Mutex
	records map[string]ContainerInspect
}

func newFakeInspector() *fakeInspector {
	return &fakeInspector{
		records: make(map[string]ContainerInspect),
	}
}

func (f *fakeInspector) Set(ws string, rec ContainerInspect) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records[ws] = rec
}

func (f *fakeInspector) Inspect(_ context.Context, ws string) (ContainerInspect, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.records[ws]
	if !ok {
		return ContainerInspect{}, fmt.Errorf("%w: workspace %q", ErrNotFound, ws)
	}
	return rec, nil
}

func compliantInspect(ws, image, volName string, state State) ContainerInspect {
	return ContainerInspect{
		ID:            "ctr-" + ws,
		Name:          ws,
		WorkspaceName: ws,
		State:         state,
		Running:       state == StateRunning,
		Image:         image,
		ImageDigest:   "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		CPUs:          2,
		NanoCPUs:      2_000_000_000,
		MemoryBytes:   MaxMemoryBytes,
		SwapBytes:     0,
		PidsLimit:     MaxPidsLimit,
		Mounts: []MountSpec{
			{
				Type:        MountTypeVolume,
				Name:        volName,
				Source:      volName,
				Destination: DataMountDestination,
				Subpath:     "data",
				ReadOnly:    false,
				NoSUID:      true,
				NoDev:       true,
			},
			{
				Type:        MountTypeTmpfs,
				Destination: "/tmp",
				NoExec:      true,
				NoSUID:      true,
				NoDev:       true,
				SizeBytes:   DefaultTmpfsBytes,
			},
			{
				Type:        MountTypeBind,
				Source:      "/.openshell/runtime",
				Destination: "/.openshell/runtime",
				ReadOnly:    true,
			},
		},
		Providers: []ProviderStatus{
			{
				Name:        "anvil_router",
				Protocol:    ProviderProtocolREST,
				Enforcement: ProviderEnforcementEnforce,
				Attached:    true,
			},
		},
	}
}

func validRouterProvider() ProviderSpec {
	return ProviderSpec{
		Name:             "anvil_router",
		Endpoint:         "http://127.0.0.1:8443/v1",
		Protocol:         ProviderProtocolREST,
		Enforcement:      ProviderEnforcementEnforce,
		CredentialEnv:    "ANVIL_ROUTER_KEY",
		CredentialFile:   "/etc/anvil-bench/provisioner/router-alice.key",
		CredentialDigest: strings.Repeat("a", 64),
		Binaries:         []string{"/opt/node/bin/node"},
		AllowedPaths:     []string{"/v1/models", "/v1/chat/completions", "/v1/responses"},
		Headers: map[string]string{
			"Authorization": "Bearer $ANVIL_ROUTER_KEY",
			"X-Region":      "asia-east1",
			"X-Task":        "task-123",
		},
	}
}

func TestDeriveWorkspaceName(t *testing.T) {
	t.Parallel()

	t.Run("short valid IDs use guest- prefix within 19 chars", func(t *testing.T) {
		cases := []struct {
			id   string
			want string
		}{
			{"a", "guest-a"},
			{"alice", "guest-alice"},
			{"bob-1", "guest-bob-1"},
			{"a234567890123", "guest-a234567890123"}, // exact 13-char boundary -> 19 chars
		}
		for _, tc := range cases {
			got := DeriveWorkspaceName(tc.id)
			if got != tc.want {
				t.Errorf("DeriveWorkspaceName(%q) = %q, want %q", tc.id, got, tc.want)
			}
			if len(got) > MaxWorkspaceNameLen {
				t.Errorf("DeriveWorkspaceName(%q) length %d > %d", tc.id, len(got), MaxWorkspaceNameLen)
			}
		}
	})

	t.Run("IDs longer than 13 chars hash deterministically to g-<12-hex>", func(t *testing.T) {
		id14 := "a2345678901234" // 14 chars -> exceeds 13
		sum := sha256.Sum256([]byte(id14))
		want := "g-" + hex.EncodeToString(sum[:6])

		got1 := DeriveWorkspaceName(id14)
		got2 := DeriveWorkspaceName(id14)
		if got1 != want || got2 != want {
			t.Fatalf("DeriveWorkspaceName(%q) = %q/%q, want %q", id14, got1, got2, want)
		}
		if len(got1) != 14 || len(got1) > MaxWorkspaceNameLen {
			t.Fatalf("expected hashed workspace len 14 <= 19, got %d (%q)", len(got1), got1)
		}

		// Collision resistance on long IDs sharing identical 20-char prefix.
		longA := "developer-tenant-workspace-alpha"
		longB := "developer-tenant-workspace-beta"
		wsA := DeriveWorkspaceName(longA)
		wsB := DeriveWorkspaceName(longB)
		if wsA == wsB {
			t.Fatalf("collision between %q and %q: both mapped to %q", longA, longB, wsA)
		}
		if !strings.HasPrefix(wsA, "g-") || !strings.HasPrefix(wsB, "g-") {
			t.Fatalf("expected g- hash prefix, got %q and %q", wsA, wsB)
		}
		if len(wsA) > MaxWorkspaceNameLen || len(wsB) > MaxWorkspaceNameLen {
			t.Fatalf("exceeded 19-char cap: %q (%d), %q (%d)", wsA, len(wsA), wsB, len(wsB))
		}
	})

	t.Run("invalid short characters hash deterministically to g-<12-hex>", func(t *testing.T) {
		invalids := []string{
			"",
			"Alice",
			"alice_bob",
			"-alice",
			"alice-",
			"alice.bob",
			"human:0123456789abcdef",
			"foo/bar",
		}
		seen := make(map[string]string, len(invalids))
		for _, id := range invalids {
			got := DeriveWorkspaceName(id)
			if !strings.HasPrefix(got, "g-") || len(got) != 14 {
				t.Errorf("DeriveWorkspaceName(%q) = %q, want 14-char g-<12-hex>", id, got)
			}
			if prev, dup := seen[got]; dup {
				t.Errorf("unexpected collision between %q and %q -> %q", prev, id, got)
			}
			seen[got] = id
		}
	})
}

func TestNormalizeAndValidateLimits(t *testing.T) {
	t.Parallel()

	t.Run("zero values default to safe v1 baseline", func(t *testing.T) {
		got, err := NormalizeAndValidateLimits(ResourceLimits{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.CPUs != DefaultCPUs || got.MemoryBytes != DefaultMemoryBytes || got.SwapBytes != 0 || got.PidsLimit != DefaultPidsLimit {
			t.Fatalf("unexpected normalized limits: %+v", got)
		}
	})

	t.Run("below-ceiling custom values accepted", func(t *testing.T) {
		got, err := NormalizeAndValidateLimits(ResourceLimits{
			CPUs:        1,
			MemoryBytes: 2 << 30,
			SwapBytes:   0,
			PidsLimit:   128,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.CPUs != 1 || got.MemoryBytes != 2<<30 || got.PidsLimit != 128 {
			t.Fatalf("unexpected limits: %+v", got)
		}
	})

	cases := []struct {
		name    string
		limits  ResourceLimits
		wantErr error
	}{
		{
			name:    "cpu exceeds ceiling",
			limits:  ResourceLimits{CPUs: 3, MemoryBytes: MaxMemoryBytes, PidsLimit: MaxPidsLimit},
			wantErr: ErrInvalidSpec,
		},
		{
			name:    "negative cpu",
			limits:  ResourceLimits{CPUs: -1, MemoryBytes: MaxMemoryBytes, PidsLimit: MaxPidsLimit},
			wantErr: ErrInvalidSpec,
		},
		{
			name:    "memory exceeds 4 GiB ceiling",
			limits:  ResourceLimits{CPUs: 2, MemoryBytes: MaxMemoryBytes + 1, PidsLimit: MaxPidsLimit},
			wantErr: ErrInvalidSpec,
		},
		{
			name:    "negative memory",
			limits:  ResourceLimits{CPUs: 2, MemoryBytes: -1024, PidsLimit: MaxPidsLimit},
			wantErr: ErrInvalidSpec,
		},
		{
			name:    "positive swap forbidden",
			limits:  ResourceLimits{CPUs: 2, MemoryBytes: MaxMemoryBytes, SwapBytes: 1 << 20, PidsLimit: MaxPidsLimit},
			wantErr: ErrInvalidSpec,
		},
		{
			name:    "unlimited negative swap forbidden",
			limits:  ResourceLimits{CPUs: 2, MemoryBytes: MaxMemoryBytes, SwapBytes: -1, PidsLimit: MaxPidsLimit},
			wantErr: ErrInvalidSpec,
		},
		{
			name:    "pids exceed 256 ceiling",
			limits:  ResourceLimits{CPUs: 2, MemoryBytes: MaxMemoryBytes, PidsLimit: 257},
			wantErr: ErrInvalidSpec,
		},
		{
			name:    "negative pids forbidden",
			limits:  ResourceLimits{CPUs: 2, MemoryBytes: MaxMemoryBytes, PidsLimit: -1},
			wantErr: ErrInvalidSpec,
		},
		{
			name:    "GPUs non-empty rejected",
			limits:  ResourceLimits{GPUs: []string{"all"}},
			wantErr: ErrForbiddenDevice,
		},
		{
			name: "DeviceRequests non-empty rejected",
			limits: ResourceLimits{
				DeviceRequests: []DeviceRequest{{
					Driver:       "nvidia",
					Count:        1,
					Capabilities: [][]string{{"gpu"}},
				}},
			},
			wantErr: ErrForbiddenDevice,
		},
		{
			name: "host device mapping rejected",
			limits: ResourceLimits{
				Devices: []DeviceMapping{{PathOnHost: "/dev/nvidia0", PathInContainer: "/dev/nvidia0"}},
			},
			wantErr: ErrForbiddenDevice,
		},
		{
			name:    "privileged mode rejected",
			limits:  ResourceLimits{Privileged: true},
			wantErr: ErrForbiddenDevice,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NormalizeAndValidateLimits(tc.limits)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}
}

func TestValidateMountAndContainerInspect(t *testing.T) {
	t.Parallel()

	t.Run("allowed mounts pass", func(t *testing.T) {
		allowed := []MountSpec{
			{Type: MountTypeBind, Source: "/.openshell/runtime", Destination: "/.openshell/runtime", ReadOnly: true},
			{Type: MountTypeBind, Source: "/run/user/1000/openshell/gw.sock", Destination: "/.openshell/gw.sock"},
			{Type: MountTypeBind, Source: "/run/openshell/proxy", Destination: "/.openshell/proxy"},
			{Type: MountTypeBind, Source: "/var/lib/openshell/meta", Destination: "/.openshell/meta"},
			{Type: MountTypeVolume, Name: "bench-vol-alice", Source: "bench-vol-alice", Destination: DataMountDestination, Subpath: "data"},
			{Type: MountTypeTmpfs, Destination: "/tmp", NoExec: true},
		}
		for _, m := range allowed {
			if err := ValidateMount(m); err != nil {
				t.Errorf("ValidateMount(%+v) unexpected error: %v", m, err)
			}
		}
	})

	t.Run("forbidden host bind mounts and traversal fail closed", func(t *testing.T) {
		forbidden := []struct {
			name  string
			mount MountSpec
		}{
			{"home bind mount", MountSpec{Type: MountTypeBind, Source: "/home/operator", Destination: "/home/operator"}},
			{"docker socket bind mount", MountSpec{Type: MountTypeBind, Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock"}},
			{"anvil-bench secrets bind mount", MountSpec{Type: MountTypeBind, Source: "/etc/anvil-bench", Destination: "/etc/anvil-bench"}},
			{"root bind mount", MountSpec{Type: MountTypeBind, Source: "/", Destination: "/host"}},
			{"openshell prefix confusion", MountSpec{Type: MountTypeBind, Source: "/.openshell-evil", Destination: "/.openshell-evil"}},
			{"destination traversal out of openshell", MountSpec{Type: MountTypeBind, Source: "/.openshell/x", Destination: "/.openshell/../etc/passwd"}},
			{"source traversal out of openshell", MountSpec{Type: MountTypeBind, Source: "/.openshell/../../etc/shadow", Destination: "/.openshell/x"}},
			{"smuggled docker socket into openshell dest", MountSpec{Type: MountTypeBind, Source: "/var/run/docker.sock", Destination: "/.openshell/docker.sock"}},
			{"smuggled anvil-bench config into openshell dest", MountSpec{Type: MountTypeBind, Source: "/etc/anvil-bench/proxy/ed25519.key", Destination: "/.openshell/key"}},
			{"smuggled home into openshell dest", MountSpec{Type: MountTypeBind, Source: "/home/alice", Destination: "/.openshell/home"}},
			{"volume shadowing immutable /etc/pi", MountSpec{Type: MountTypeVolume, Name: "evil-vol", Destination: "/etc/pi"}},
			{"empty mount type fails closed", MountSpec{Type: "", Source: "/etc", Destination: "/mnt/etc"}},
			{"unknown mount type fails closed", MountSpec{Type: "npipe", Source: "/pipe", Destination: "/mnt/pipe"}},
		}
		for _, tc := range forbidden {
			t.Run(tc.name, func(t *testing.T) {
				err := ValidateMount(tc.mount)
				if !errors.Is(err, ErrForbiddenMount) {
					t.Fatalf("ValidateMount(%+v) = %v, want ErrForbiddenMount", tc.mount, err)
				}
			})
		}
	})

	t.Run("container inspect fails closed on GPU, bind mount, ceilings, and weak provider", func(t *testing.T) {
		base := compliantInspect("guest-alice", "anvil-bench/guest:v1", "bench-vol-alice", StateRunning)
		if err := VerifyContainerInspect(base); err != nil {
			t.Fatalf("compliant fixture unexpectedly failed: %v", err)
		}

		cases := []struct {
			name    string
			mutate  func(*ContainerInspect)
			wantErr error
		}{
			{
				name: "GPU DeviceRequests",
				mutate: func(c *ContainerInspect) {
					c.DeviceRequests = []DeviceRequest{{Driver: "nvidia", Count: -1, Capabilities: [][]string{{"gpu"}}}}
				},
				wantErr: ErrForbiddenDevice,
			},
			{
				name:    "GPUs list",
				mutate:  func(c *ContainerInspect) { c.GPUs = []string{"device=0"} },
				wantErr: ErrForbiddenDevice,
			},
			{
				name: "host bind mount outside /.openshell/",
				mutate: func(c *ContainerInspect) {
					c.Mounts = append(c.Mounts, MountSpec{Type: MountTypeBind, Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock"})
				},
				wantErr: ErrForbiddenMount,
			},
			{
				name:    "unlimited CPU (0)",
				mutate:  func(c *ContainerInspect) { c.CPUs = 0; c.NanoCPUs = 0 },
				wantErr: ErrInvalidSpec,
			},
			{
				name:    "CPU above ceiling",
				mutate:  func(c *ContainerInspect) { c.CPUs = 4; c.NanoCPUs = 4_000_000_000 },
				wantErr: ErrInvalidSpec,
			},
			{
				name:    "unlimited memory (0)",
				mutate:  func(c *ContainerInspect) { c.MemoryBytes = 0 },
				wantErr: ErrInvalidSpec,
			},
			{
				name:    "memory above 4 GiB",
				mutate:  func(c *ContainerInspect) { c.MemoryBytes = MaxMemoryBytes + 4096 },
				wantErr: ErrInvalidSpec,
			},
			{
				name:    "non-zero swap",
				mutate:  func(c *ContainerInspect) { c.SwapBytes = 64 << 20 },
				wantErr: ErrInvalidSpec,
			},
			{
				name:    "unlimited PIDs (0)",
				mutate:  func(c *ContainerInspect) { c.PidsLimit = 0 },
				wantErr: ErrInvalidSpec,
			},
			{
				name:    "PIDs above 256",
				mutate:  func(c *ContainerInspect) { c.PidsLimit = 512 },
				wantErr: ErrInvalidSpec,
			},
			{
				name: "weak L7 provider enforcement",
				mutate: func(c *ContainerInspect) {
					c.Providers = []ProviderStatus{{Name: "anvil_router", Protocol: "rest", Enforcement: "audit", Attached: true}}
				},
				wantErr: ErrInvalidProvider,
			},
			{
				name: "workspace name exceeds 19 chars",
				mutate: func(c *ContainerInspect) {
					c.WorkspaceName = "guest-way-too-long-workspace"
				},
				wantErr: ErrInvalidSpec,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rec := base
				rec.Mounts = append([]MountSpec(nil), base.Mounts...)
				rec.Providers = append([]ProviderStatus(nil), base.Providers...)
				tc.mutate(&rec)
				err := VerifyContainerInspect(rec)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("VerifyContainerInspect() = %v, want %v", err, tc.wantErr)
				}
			})
		}
	})
}

func TestParseContainerInspectJSON_DockerFixtures(t *testing.T) {
	t.Parallel()

	t.Run("compliant docker inspect JSON passes", func(t *testing.T) {
		raw := `[{
			"Id": "abc123",
			"Name": "/guest-alice",
			"Image": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
			"State": {"Status": "running", "Running": true},
			"Config": {"Image": "anvil-bench/guest:v1"},
			"HostConfig": {
				"NanoCpus": 2000000000,
				"Memory": 4294967296,
				"MemorySwap": 4294967296,
				"PidsLimit": 256,
				"Privileged": false,
				"DeviceRequests": []
			},
			"Mounts": [
				{"Type": "volume", "Name": "bench-vol-alice", "Source": "/var/lib/docker/volumes/bench-vol-alice/_data", "Destination": "/sandbox/data", "RW": true},
				{"Type": "bind", "Source": "/.openshell/runtime", "Destination": "/.openshell/runtime", "RW": false}
			]
		}]`
		rec, err := ParseContainerInspectJSON([]byte(raw))
		if err != nil {
			t.Fatalf("ParseContainerInspectJSON failed: %v", err)
		}
		if err := VerifyContainerInspect(rec); err != nil {
			t.Fatalf("VerifyContainerInspect failed: %v", err)
		}
		if rec.SwapBytes != 0 {
			t.Fatalf("expected 0 swap when MemorySwap==Memory, got %d", rec.SwapBytes)
		}
	})

	t.Run("docker inspect with GPU DeviceRequests fails closed", func(t *testing.T) {
		raw := `[{
			"Id": "gpu123",
			"Name": "/guest-bob",
			"State": {"Status": "running", "Running": true},
			"Config": {"Image": "anvil-bench/guest:v1"},
			"HostConfig": {
				"NanoCpus": 2000000000,
				"Memory": 4294967296,
				"MemorySwap": 4294967296,
				"PidsLimit": 256,
				"DeviceRequests": [{"Driver": "nvidia", "Count": 1, "Capabilities": [["gpu"]]}]
			},
			"Mounts": []
		}]`
		rec, err := ParseContainerInspectJSON([]byte(raw))
		if err != nil {
			t.Fatalf("ParseContainerInspectJSON failed: %v", err)
		}
		if err := VerifyContainerInspect(rec); !errors.Is(err, ErrForbiddenDevice) {
			t.Fatalf("got %v, want ErrForbiddenDevice", err)
		}
	})

	t.Run("docker inspect with MemorySwap -1 or 0 fails closed", func(t *testing.T) {
		for _, swap := range []int64{-1, 0, 8589934592} {
			raw := fmt.Sprintf(`[{
				"Id": "swap123",
				"Name": "/guest-bob",
				"State": {"Status": "running", "Running": true},
				"Config": {"Image": "anvil-bench/guest:v1"},
				"HostConfig": {
					"NanoCpus": 2000000000,
					"Memory": 4294967296,
					"MemorySwap": %d,
					"PidsLimit": 256
				},
				"Mounts": []
			}]`, swap)
			rec, err := ParseContainerInspectJSON([]byte(raw))
			if err != nil {
				t.Fatalf("ParseContainerInspectJSON(%d) failed: %v", swap, err)
			}
			if err := VerifyContainerInspect(rec); !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("MemorySwap=%d: got %v, want ErrInvalidSpec", swap, err)
			}
		}
	})
}

func TestValidateProviderSpec(t *testing.T) {
	t.Parallel()

	if err := ValidateProviderSpec(validRouterProvider()); err != nil {
		t.Fatalf("valid provider rejected: %v", err)
	}

	rawSecret := "sk-live-supersecret1234567890"
	cases := []struct {
		name      string
		mutate    func(*ProviderSpec)
		noLeakStr string
	}{
		{
			name:   "missing protocol",
			mutate: func(p *ProviderSpec) { p.Protocol = "" },
		},
		{
			name:   "weak protocol tcp",
			mutate: func(p *ProviderSpec) { p.Protocol = "tcp" },
		},
		{
			name:   "missing enforcement",
			mutate: func(p *ProviderSpec) { p.Enforcement = "" },
		},
		{
			name:   "weak enforcement audit",
			mutate: func(p *ProviderSpec) { p.Enforcement = "audit" },
		},
		{
			name:   "weak enforcement permissive",
			mutate: func(p *ProviderSpec) { p.Enforcement = "permissive" },
		},
		{
			name:      "literal key in credential_env",
			mutate:    func(p *ProviderSpec) { p.CredentialEnv = rawSecret },
			noLeakStr: rawSecret,
		},
		{
			name:      "KEY=VALUE in credential_env",
			mutate:    func(p *ProviderSpec) { p.CredentialEnv = "ANVIL_ROUTER_KEY=" + rawSecret },
			noLeakStr: rawSecret,
		},
		{
			name:      "literal bearer token in Authorization header",
			mutate:    func(p *ProviderSpec) { p.Headers["Authorization"] = "Bearer " + rawSecret },
			noLeakStr: rawSecret,
		},
		{
			name:   "literal API key in X-API-Key header",
			mutate: func(p *ProviderSpec) { p.Headers["X-API-Key"] = "literal-raw-api-key" },
		},
		{
			name:      "literal secret smuggled in non-auth header",
			mutate:    func(p *ProviderSpec) { p.Headers["X-Custom"] = rawSecret },
			noLeakStr: rawSecret,
		},
		{
			name:   "userinfo embedded in endpoint URL",
			mutate: func(p *ProviderSpec) { p.Endpoint = "https://user:secret@router.example.test/v1" },
		},
		{
			name:   "query string in endpoint URL",
			mutate: func(p *ProviderSpec) { p.Endpoint = "https://router.example.test/v1?api_key=raw" },
		},
		{
			name:   "invalid credential digest",
			mutate: func(p *ProviderSpec) { p.CredentialDigest = "not-a-sha256" },
		},
		{
			name:   "path traversal in allowed_paths",
			mutate: func(p *ProviderSpec) { p.AllowedPaths = []string{"/v1/../admin"} },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := validRouterProvider()
			p.Headers = map[string]string{"Authorization": "Bearer $ANVIL_ROUTER_KEY"}
			tc.mutate(&p)
			err := ValidateProviderSpec(p)
			if !errors.Is(err, ErrInvalidProvider) {
				t.Fatalf("got %v, want ErrInvalidProvider", err)
			}
			if tc.noLeakStr != "" && strings.Contains(err.Error(), tc.noLeakStr) {
				t.Fatalf("error message leaked raw credential: %v", err)
			}
		})
	}
}

func TestOpenShellDriver_Lifecycle(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)

	t.Run("Ensure creates, verifies, attaches providers, and is idempotent", func(t *testing.T) {
		insp := newFakeInspector()
		runner := &fakeRunner{}
		runner.handler = func(_ context.Context, req CommandRequest) (CommandResult, error) {
			if len(req.Args) >= 2 && req.Args[0] == "sandbox" && req.Args[1] == "create" {
				ws := argValue(req.Args, "--workspace")
				img := argValue(req.Args, "--image")
				insp.Set(ws, compliantInspect(ws, img, "bench-vol-alice", StateRunning))
			}
			return CommandResult{ExitCode: 0}, nil
		}

		drv, err := NewOpenShellDriver(OpenShellConfig{
			Gateway:   "127.0.0.1:17671",
			Runner:    runner,
			Inspector: insp,
			Now:       func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("NewOpenShellDriver: %v", err)
		}

		spec := SandboxSpec{
			SandboxID:  "alice",
			Image:      "anvil-bench/guest:v1",
			PolicyPath: "/etc/anvil-bench/policy.yaml",
			DataVolume: DataVolumeSpec{
				VolumeName: "bench-vol-alice",
				Subpath:    "data",
			},
			ExtraMounts: []MountSpec{
				{Type: MountTypeBind, Source: "/.openshell/runtime", Destination: "/.openshell/runtime", ReadOnly: true},
			},
			Providers: []ProviderSpec{validRouterProvider()},
			Labels: map[string]string{
				"fakoli.anvil.sandbox-layer-sha256": strings.Repeat("b", 64),
			},
			Env: map[string]string{
				"HOME": "/sandbox/data/h",
			},
		}

		res, err := drv.Ensure(ctx, spec)
		if err != nil {
			t.Fatalf("Ensure create failed: %v", err)
		}
		if !res.Created {
			t.Fatalf("expected Created=true on first Ensure")
		}
		if res.WorkspaceName != "guest-alice" {
			t.Fatalf("WorkspaceName = %q, want guest-alice", res.WorkspaceName)
		}
		if !res.Status.Verified || res.Status.State != StateRunning || !res.Status.InspectedAt.Equal(fixedNow) {
			t.Fatalf("unexpected status: %+v", res.Status)
		}

		calls := runner.Calls()
		if len(calls) != 2 {
			t.Fatalf("expected 2 CLI calls (create + provider attach), got %d", len(calls))
		}
		createArgs := strings.Join(calls[0].Req.Args, " ")
		for _, want := range []string{
			"sandbox create --gateway 127.0.0.1:17671",
			"--workspace guest-alice",
			"--cpus 2",
			"--memory-bytes 4294967296",
			"--swap-bytes 0",
			"--pids-limit 256",
			"--no-gpu",
			"--volume bench-vol-alice:/sandbox/data:rw,nosuid,nodev,subpath=data",
		} {
			if !strings.Contains(createArgs, want) {
				t.Errorf("create args %q missing %q", createArgs, want)
			}
		}

		attachArgs := strings.Join(calls[1].Req.Args, " ")
		for _, want := range []string{
			"provider attach --gateway 127.0.0.1:17671",
			"--workspace guest-alice",
			"--protocol rest",
			"--enforcement enforce",
			"--credential-env ANVIL_ROUTER_KEY",
		} {
			if !strings.Contains(attachArgs, want) {
				t.Errorf("attach args %q missing %q", attachArgs, want)
			}
		}

		// Second Ensure is idempotent (Created == false, no second sandbox create).
		res2, err := drv.Ensure(ctx, spec)
		if err != nil {
			t.Fatalf("second Ensure failed: %v", err)
		}
		if res2.Created {
			t.Fatalf("expected Created=false on idempotent Ensure")
		}
		if len(runner.Calls()) != 3 {
			t.Fatalf("expected only provider reconcile on second Ensure (total 3 calls), got %d", len(runner.Calls()))
		}
	})

	t.Run("Ensure rejects secret env injection and post-create GPU violation", func(t *testing.T) {
		insp := newFakeInspector()
		runner := &fakeRunner{}
		drv, _ := NewOpenShellDriver(OpenShellConfig{Runner: runner, Inspector: insp})

		badEnvSpec := SandboxSpec{
			SandboxID:  "bob",
			Image:      "anvil-bench/guest:v1",
			DataVolume: DataVolumeSpec{VolumeName: "bench-vol-bob"},
			Env:        map[string]string{"ANVIL_ROUTER_KEY": "not-allowed"},
		}
		if _, err := drv.Ensure(ctx, badEnvSpec); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for secret env var, got %v", err)
		}
		if len(runner.Calls()) != 0 {
			t.Fatalf("expected zero CLI calls on rejected spec")
		}

		// Simulate runtime returning a GPU DeviceRequest after create -> must fail closed!
		runner.handler = func(_ context.Context, req CommandRequest) (CommandResult, error) {
			ws := argValue(req.Args, "--workspace")
			bad := compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-bob", StateRunning)
			bad.DeviceRequests = []DeviceRequest{{Driver: "nvidia", Count: 1}}
			insp.Set(ws, bad)
			return CommandResult{ExitCode: 0}, nil
		}
		_, err := drv.Ensure(ctx, SandboxSpec{
			SandboxID:  "bob",
			Image:      "anvil-bench/guest:v1",
			DataVolume: DataVolumeSpec{VolumeName: "bench-vol-bob"},
		})
		if !errors.Is(err, ErrForbiddenDevice) {
			t.Fatalf("expected ErrForbiddenDevice on post-create GPU violation, got %v", err)
		}
	})

	t.Run("Start and Stop happy, idempotent, not-found, and incident-response paths", func(t *testing.T) {
		insp := newFakeInspector()
		runner := &fakeRunner{}
		runner.handler = func(_ context.Context, req CommandRequest) (CommandResult, error) {
			ws := argValue(req.Args, "--workspace")
			rec := insp.records[ws]
			if len(req.Args) >= 2 && req.Args[1] == "start" {
				rec.State = StateRunning
				rec.Running = true
				insp.Set(ws, rec)
			}
			if len(req.Args) >= 2 && req.Args[1] == "stop" {
				rec.State = StateStopped
				rec.Running = false
				insp.Set(ws, rec)
			}
			return CommandResult{ExitCode: 0}, nil
		}
		drv, _ := NewOpenShellDriver(OpenShellConfig{Runner: runner, Inspector: insp})

		// Not found.
		if err := drv.Start(ctx, "missing"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Start missing: got %v, want ErrNotFound", err)
		}
		if err := drv.Stop(ctx, "missing"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Stop missing: got %v, want ErrNotFound", err)
		}

		ws := DeriveWorkspaceName("alice")
		insp.Set(ws, compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateStopped))

		if err := drv.Start(ctx, "alice"); err != nil {
			t.Fatalf("Start failed: %v", err)
		}
		// Idempotent start when already running.
		beforeCalls := len(runner.Calls())
		if err := drv.Start(ctx, "alice"); err != nil {
			t.Fatalf("idempotent Start failed: %v", err)
		}
		if len(runner.Calls()) != beforeCalls {
			t.Fatalf("expected no CLI call when already running")
		}

		if err := drv.Stop(ctx, "alice"); err != nil {
			t.Fatalf("Stop failed: %v", err)
		}
		// Idempotent stop when already stopped.
		beforeCalls = len(runner.Calls())
		if err := drv.Stop(ctx, "alice"); err != nil {
			t.Fatalf("idempotent Stop failed: %v", err)
		}
		if len(runner.Calls()) != beforeCalls {
			t.Fatalf("expected no CLI call when already stopped")
		}

		// Tampered container cannot be started, but MUST still be stoppable!
		tampered := compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateStopped)
		tampered.Mounts = append(tampered.Mounts, MountSpec{Type: MountTypeBind, Source: "/home/operator", Destination: "/mnt/host"})
		insp.Set(ws, tampered)
		if err := drv.Start(ctx, "alice"); !errors.Is(err, ErrForbiddenMount) {
			t.Fatalf("Start tampered container: got %v, want ErrForbiddenMount", err)
		}

		tampered.State = StateRunning
		tampered.Running = true
		insp.Set(ws, tampered)
		if err := drv.Stop(ctx, "alice"); err != nil {
			t.Fatalf("Stop tampered running container must succeed for incident response, got: %v", err)
		}
	})

	t.Run("Upgrade strictly preserves /sandbox/data and fails closed if dropped or swapped", func(t *testing.T) {
		insp := newFakeInspector()
		runner := &fakeRunner{}
		ws := DeriveWorkspaceName("very-long-sandbox-identifier-001")
		if len(ws) != 14 || !strings.HasPrefix(ws, "g-") {
			t.Fatalf("unexpected hashed workspace: %q", ws)
		}

		insp.Set(ws, compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-long001", StateRunning))
		runner.handler = func(_ context.Context, req CommandRequest) (CommandResult, error) {
			if len(req.Args) >= 2 && req.Args[0] == "sandbox" && req.Args[1] == "upgrade" {
				img := argValue(req.Args, "--image")
				insp.Set(ws, compliantInspect(ws, img, "bench-vol-long001", StateRunning))
			}
			return CommandResult{ExitCode: 0}, nil
		}

		drv, _ := NewOpenShellDriver(OpenShellConfig{Runner: runner, Inspector: insp})
		res, err := drv.Upgrade(ctx, UpgradeSpec{
			SandboxID:  "very-long-sandbox-identifier-001",
			Image:      "anvil-bench/guest:v2",
			DataVolume: DataVolumeSpec{VolumeName: "bench-vol-long001", Subpath: "data"},
			Providers:  []ProviderSpec{validRouterProvider()},
		})
		if err != nil {
			t.Fatalf("Upgrade failed: %v", err)
		}
		if res.PreviousImage != "anvil-bench/guest:v1" || res.CurrentImage != "anvil-bench/guest:v2" {
			t.Fatalf("unexpected upgrade images: %+v", res)
		}
		if !res.DataVolumePreserved || !res.Status.Verified {
			t.Fatalf("expected DataVolumePreserved && Verified, got %+v", res)
		}
		upgradeArgs := strings.Join(runner.Calls()[0].Req.Args, " ")
		if !strings.Contains(upgradeArgs, "--preserve-data-mount") {
			t.Errorf("upgrade args %q missing --preserve-data-mount", upgradeArgs)
		}

		// Pre-upgrade volume mismatch must fail closed without invoking upgrade CLI.
		callsBefore := len(runner.Calls())
		_, err = drv.Upgrade(ctx, UpgradeSpec{
			SandboxID:  "very-long-sandbox-identifier-001",
			Image:      "anvil-bench/guest:v3",
			DataVolume: DataVolumeSpec{VolumeName: "different-volume"},
		})
		if !errors.Is(err, ErrForbiddenMount) {
			t.Fatalf("mismatched pre-upgrade volume: got %v, want ErrForbiddenMount", err)
		}
		if len(runner.Calls()) != callsBefore {
			t.Fatalf("upgrade CLI should not have run on pre-upgrade volume mismatch")
		}

		// Post-upgrade dropped /sandbox/data mount must fail closed!
		runner.handler = func(_ context.Context, req CommandRequest) (CommandResult, error) {
			if len(req.Args) >= 2 && req.Args[0] == "sandbox" && req.Args[1] == "upgrade" {
				dropped := compliantInspect(ws, "anvil-bench/guest:v3", "bench-vol-long001", StateRunning)
				dropped.Mounts = []MountSpec{{Type: MountTypeTmpfs, Destination: "/tmp"}}
				insp.Set(ws, dropped)
			}
			return CommandResult{ExitCode: 0}, nil
		}
		_, err = drv.Upgrade(ctx, UpgradeSpec{
			SandboxID:  "very-long-sandbox-identifier-001",
			Image:      "anvil-bench/guest:v3",
			DataVolume: DataVolumeSpec{VolumeName: "bench-vol-long001", Subpath: "data"},
		})
		if !errors.Is(err, ErrForbiddenMount) {
			t.Fatalf("post-upgrade dropped /sandbox/data: got %v, want ErrForbiddenMount", err)
		}
	})

	t.Run("Inspect, AttachProvider, and Exec happy and error paths", func(t *testing.T) {
		insp := newFakeInspector()
		runner := &fakeRunner{}
		ws := DeriveWorkspaceName("alice")
		insp.Set(ws, compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateRunning))

		runner.handler = func(_ context.Context, req CommandRequest) (CommandResult, error) {
			if len(req.Args) >= 2 && req.Args[0] == "sandbox" && req.Args[1] == "exec" {
				if strings.Join(req.Args[len(req.Args)-2:], " ") == "sh -c" || req.Args[len(req.Args)-1] == "fail" {
					return CommandResult{Stdout: []byte("partial"), Stderr: []byte("boom"), ExitCode: 2}, errors.New("exit status 2")
				}
				return CommandResult{Stdout: []byte("ok\n"), ExitCode: 0}, nil
			}
			return CommandResult{ExitCode: 0}, nil
		}

		drv, _ := NewOpenShellDriver(OpenShellConfig{Runner: runner, Inspector: insp})

		status, err := drv.Inspect(ctx, "alice")
		if err != nil || !status.Verified || status.WorkspaceName != "guest-alice" {
			t.Fatalf("Inspect failed: status=%+v err=%v", status, err)
		}
		if _, err := drv.Inspect(ctx, "unknown-user"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Inspect missing: got %v, want ErrNotFound", err)
		}

		if err := drv.AttachProvider(ctx, "alice", validRouterProvider()); err != nil {
			t.Fatalf("AttachProvider failed: %v", err)
		}
		if err := drv.AttachProvider(ctx, "unknown-user", validRouterProvider()); !errors.Is(err, ErrNotFound) {
			t.Fatalf("AttachProvider missing: got %v, want ErrNotFound", err)
		}
		weak := validRouterProvider()
		weak.Enforcement = "audit"
		if err := drv.AttachProvider(ctx, "alice", weak); !errors.Is(err, ErrInvalidProvider) {
			t.Fatalf("AttachProvider weak: got %v, want ErrInvalidProvider", err)
		}

		execRes, err := drv.Exec(ctx, "alice", ExecSpec{
			Command: []string{"rustc", "--version"},
			WorkDir: "/sandbox/data/workspace",
			Env:     map[string]string{"CARGO_HOME": "/sandbox/data/h/.cargo"},
			Stdin:   []byte("input"),
			Timeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("Exec failed: %v", err)
		}
		if string(execRes.Stdout) != "ok\n" || execRes.ExitCode != 0 {
			t.Fatalf("unexpected ExecResult: %+v", execRes)
		}

		// Non-zero exit preserves output + exit code alongside error.
		failRes, err := drv.Exec(ctx, "alice", ExecSpec{Command: []string{"fail"}})
		if err == nil || failRes.ExitCode != 2 || string(failRes.Stderr) != "boom" {
			t.Fatalf("unexpected failing ExecResult: %+v err=%v", failRes, err)
		}

		// Empty command rejected.
		if _, err := drv.Exec(ctx, "alice", ExecSpec{}); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("empty Exec command: got %v, want ErrInvalidSpec", err)
		}

		// Stopped sandbox rejects Exec.
		insp.Set(ws, compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateStopped))
		if _, err := drv.Exec(ctx, "alice", ExecSpec{Command: []string{"echo", "hi"}}); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("Exec on stopped sandbox: got %v, want ErrInvalidSpec", err)
		}
	})

	t.Run("default CLI inspector parses JSON and maps not-found", func(t *testing.T) {
		payload, err := json.Marshal(compliantInspect("guest-alice", "anvil-bench/guest:v1", "bench-vol-alice", StateRunning))
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		runner := &fakeRunner{
			handler: func(_ context.Context, req CommandRequest) (CommandResult, error) {
				ws := argValue(req.Args, "--workspace")
				if ws == "guest-alice" {
					return CommandResult{Stdout: payload, ExitCode: 0}, nil
				}
				return CommandResult{Stderr: []byte("sandbox not found"), ExitCode: 1}, errors.New("exit status 1")
			},
		}
		drv, err := NewOpenShellDriver(OpenShellConfig{Runner: runner})
		if err != nil {
			t.Fatalf("NewOpenShellDriver: %v", err)
		}
		st, err := drv.Inspect(ctx, "alice")
		if err != nil || !st.Verified {
			t.Fatalf("CLI Inspect alice failed: %+v err=%v", st, err)
		}
		if _, err := drv.Inspect(ctx, "bob"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("CLI Inspect bob: got %v, want ErrNotFound", err)
		}
	})

	t.Run("NewOpenShellDriver rejects sensitive bind source allowlist", func(t *testing.T) {
		for _, bad := range []string{"/etc/anvil-bench", "/home", "/var/run/docker.sock", "/"} {
			if _, err := NewOpenShellDriver(OpenShellConfig{AllowedBindSourcePrefixes: []string{bad}}); !errors.Is(err, ErrForbiddenMount) {
				t.Fatalf("allowlist %q: got %v, want ErrForbiddenMount", bad, err)
			}
		}
	})

	t.Run("concurrent Inspect and DeriveWorkspaceName are race-free", func(t *testing.T) {
		insp := newFakeInspector()
		ws := DeriveWorkspaceName("alice")
		insp.Set(ws, compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateRunning))
		drv, _ := NewOpenShellDriver(OpenShellConfig{Runner: &fakeRunner{}, Inspector: insp})

		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func(n int) {
				defer wg.Done()
				_ = DeriveWorkspaceName(fmt.Sprintf("long-tenant-sandbox-id-%02d", n))
				if _, err := drv.Inspect(ctx, "alice"); err != nil {
					t.Errorf("concurrent Inspect failed: %v", err)
				}
			}(i)
		}
		wg.Wait()
	})
}

func TestReviewRegressions_F1ToF8(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("F1 and F3 mount option injection, invalid fields, and /etc/pi ancestor shadowing fail closed", func(t *testing.T) {
		badMounts := []struct {
			name  string
			mount MountSpec
		}{
			{"comma in bind destination", MountSpec{Type: MountTypeBind, Source: "/.openshell/a", Destination: "/.openshell/a,dst=/etc"}},
			{"equals in bind source", MountSpec{Type: MountTypeBind, Source: "/.openshell/a=b", Destination: "/.openshell/a"}},
			{"colon in bind destination", MountSpec{Type: MountTypeBind, Source: "/.openshell/a", Destination: "/.openshell/a:rw"}},
			{"whitespace in bind source", MountSpec{Type: MountTypeBind, Source: "/.openshell/a b", Destination: "/.openshell/a"}},
			{"comma in volume source", MountSpec{Type: MountTypeVolume, Source: "vol,type=bind,src=/etc", Destination: "/sandbox/extra"}},
			{"equals in volume subpath", MountSpec{Type: MountTypeVolume, Name: "vol-1", Destination: "/sandbox/extra", Subpath: "sub,dst=/etc"}},
			{"colon in volume subpath", MountSpec{Type: MountTypeVolume, Name: "vol-1", Destination: "/sandbox/extra", Subpath: "sub:rw"}},
			{"whitespace in volume subpath", MountSpec{Type: MountTypeVolume, Name: "vol-1", Destination: "/sandbox/extra", Subpath: "sub dir"}},
			{"tmpfs with Name rejected", MountSpec{Type: MountTypeTmpfs, Name: "x,type=bind,src=/etc", Destination: "/var/cache/test"}},
			{"tmpfs with Subpath rejected", MountSpec{Type: MountTypeTmpfs, Destination: "/var/cache/test", Subpath: "sub"}},
			{"bind with Name rejected", MountSpec{Type: MountTypeBind, Name: "vol", Source: "/.openshell/a", Destination: "/.openshell/a"}},
			{"bind with Subpath rejected", MountSpec{Type: MountTypeBind, Source: "/.openshell/a", Destination: "/.openshell/a", Subpath: "sub"}},
			{"volume shadowing /etc ancestor of /etc/pi", MountSpec{Type: MountTypeVolume, Name: "vol-1", Destination: "/etc"}},
			{"tmpfs shadowing /etc ancestor of /etc/pi", MountSpec{Type: MountTypeTmpfs, Destination: "/etc"}},
			{"volume shadowing root ancestor of /etc/pi", MountSpec{Type: MountTypeVolume, Name: "vol-1", Destination: "/"}},
			{"tmpfs shadowing root ancestor of /etc/pi", MountSpec{Type: MountTypeTmpfs, Destination: "/"}},
		}
		for _, tc := range badMounts {
			t.Run(tc.name, func(t *testing.T) {
				if err := ValidateMount(tc.mount); !errors.Is(err, ErrForbiddenMount) {
					t.Fatalf("ValidateMount(%+v) = %v, want ErrForbiddenMount", tc.mount, err)
				}
			})
		}

		// formatMountFlag serializes only valid fields per MountType.
		if got := formatMountFlag(MountSpec{Type: MountTypeTmpfs, Name: "ignored", Source: "/ignored", Destination: "/var/cache/x", Subpath: "ignored", NoExec: true}); got != "type=tmpfs,dst=/var/cache/x,noexec" {
			t.Fatalf("tmpfs formatMountFlag = %q", got)
		}
		if got := formatMountFlag(MountSpec{Type: MountTypeBind, Name: "ignored", Source: "/.openshell/rt", Destination: "/.openshell/rt", Subpath: "ignored", ReadOnly: true}); got != "type=bind,src=/.openshell/rt,dst=/.openshell/rt,readonly" {
			t.Fatalf("bind formatMountFlag = %q", got)
		}
	})

	t.Run("F2 AttachProvider verifies security before and after attachment", func(t *testing.T) {
		insp := newFakeInspector()
		runner := &fakeRunner{}
		ws := DeriveWorkspaceName("alice")

		// Pre-attach tampered container (GPU) must fail BEFORE running CLI.
		bad := compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateRunning)
		bad.DeviceRequests = []DeviceRequest{{Driver: "nvidia", Count: 1}}
		insp.Set(ws, bad)
		drv, _ := NewOpenShellDriver(OpenShellConfig{Runner: runner, Inspector: insp})

		if err := drv.AttachProvider(ctx, "alice", validRouterProvider()); !errors.Is(err, ErrForbiddenDevice) {
			t.Fatalf("AttachProvider pre-verify: got %v, want ErrForbiddenDevice", err)
		}
		if len(runner.Calls()) != 0 {
			t.Fatalf("AttachProvider must not invoke CLI on tampered container, got %d calls", len(runner.Calls()))
		}

		// Post-attach unattached provider (F7) must fail closed after attach.
		insp.Set(ws, compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateRunning))
		runner.handler = func(_ context.Context, _ CommandRequest) (CommandResult, error) {
			post := compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateRunning)
			post.Providers = []ProviderStatus{{Name: "anvil_router", Protocol: ProviderProtocolREST, Enforcement: ProviderEnforcementEnforce, Attached: false}}
			insp.Set(ws, post)
			return CommandResult{ExitCode: 0}, nil
		}
		if err := drv.AttachProvider(ctx, "alice", validRouterProvider()); !errors.Is(err, ErrInvalidProvider) {
			t.Fatalf("AttachProvider post-verify Attached=false: got %v, want ErrInvalidProvider", err)
		}
	})

	t.Run("F4 Ensure and Upgrade verify container security before attaching providers", func(t *testing.T) {
		// Ensure create path: tampered post-create container must NOT receive provider attach.
		insp := newFakeInspector()
		runner := &fakeRunner{}
		runner.handler = func(_ context.Context, req CommandRequest) (CommandResult, error) {
			if len(req.Args) >= 2 && req.Args[0] == "sandbox" && req.Args[1] == "create" {
				ws := argValue(req.Args, "--workspace")
				bad := compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-bob", StateRunning)
				bad.DeviceRequests = []DeviceRequest{{Driver: "nvidia", Count: 1}}
				insp.Set(ws, bad)
			}
			return CommandResult{ExitCode: 0}, nil
		}
		drv, _ := NewOpenShellDriver(OpenShellConfig{Runner: runner, Inspector: insp})

		_, err := drv.Ensure(ctx, SandboxSpec{
			SandboxID:  "bob",
			Image:      "anvil-bench/guest:v1",
			DataVolume: DataVolumeSpec{VolumeName: "bench-vol-bob"},
			Providers:  []ProviderSpec{validRouterProvider()},
		})
		if !errors.Is(err, ErrForbiddenDevice) {
			t.Fatalf("Ensure tampered create: got %v, want ErrForbiddenDevice", err)
		}
		for _, c := range runner.Calls() {
			if len(c.Req.Args) > 0 && c.Req.Args[0] == "provider" {
				t.Fatalf("Ensure attached provider before verifying container security: %v", c.Req.Args)
			}
		}

		// Upgrade path: tampered post-upgrade container must NOT receive provider attach.
		insp2 := newFakeInspector()
		runner2 := &fakeRunner{}
		ws := DeriveWorkspaceName("alice")
		insp2.Set(ws, compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateRunning))
		runner2.handler = func(_ context.Context, req CommandRequest) (CommandResult, error) {
			if len(req.Args) >= 2 && req.Args[0] == "sandbox" && req.Args[1] == "upgrade" {
				bad := compliantInspect(ws, "anvil-bench/guest:v2", "bench-vol-alice", StateRunning)
				bad.Mounts = append(bad.Mounts, MountSpec{Type: MountTypeBind, Source: "/home/operator", Destination: "/mnt/host"})
				insp2.Set(ws, bad)
			}
			return CommandResult{ExitCode: 0}, nil
		}
		drv2, _ := NewOpenShellDriver(OpenShellConfig{Runner: runner2, Inspector: insp2})

		_, err = drv2.Upgrade(ctx, UpgradeSpec{
			SandboxID:  "alice",
			Image:      "anvil-bench/guest:v2",
			DataVolume: DataVolumeSpec{VolumeName: "bench-vol-alice", Subpath: "data"},
			Providers:  []ProviderSpec{validRouterProvider()},
		})
		if !errors.Is(err, ErrForbiddenMount) {
			t.Fatalf("Upgrade tampered container: got %v, want ErrForbiddenMount", err)
		}
		for _, c := range runner2.Calls() {
			if len(c.Req.Args) > 0 && c.Req.Args[0] == "provider" {
				t.Fatalf("Upgrade attached provider before verifying container security: %v", c.Req.Args)
			}
		}
	})

	t.Run("F5 ExtraMounts cannot override /tmp", func(t *testing.T) {
		drv, _ := NewOpenShellDriver(OpenShellConfig{Runner: &fakeRunner{}, Inspector: newFakeInspector()})
		_, err := drv.Ensure(ctx, SandboxSpec{
			SandboxID:   "alice",
			Image:       "anvil-bench/guest:v1",
			DataVolume:  DataVolumeSpec{VolumeName: "bench-vol-alice"},
			ExtraMounts: []MountSpec{{Type: MountTypeTmpfs, Destination: "/tmp"}},
		})
		if !errors.Is(err, ErrForbiddenMount) {
			t.Fatalf("Ensure /tmp override: got %v, want ErrForbiddenMount", err)
		}
	})

	t.Run("F6 ValidateProviderSpec scans Name, CredentialEnv, Binaries, and header keys without secret leakage", func(t *testing.T) {
		secret := "sk-live-secret9876543210"
		cases := []struct {
			name   string
			mutate func(*ProviderSpec)
		}{
			{"secret in Name", func(p *ProviderSpec) { p.Name = secret }},
			{"secret in CredentialEnv", func(p *ProviderSpec) { p.CredentialEnv = "ghp_1234567890abcdef1234567890" }},
			{"secret in Binaries", func(p *ProviderSpec) { p.Binaries = []string{"/opt/bin/" + secret} }},
			{"secret in header key", func(p *ProviderSpec) { p.Headers[secret] = "ok" }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := validRouterProvider()
				p.Headers = map[string]string{"Authorization": "Bearer $ANVIL_ROUTER_KEY"}
				tc.mutate(&p)
				err := ValidateProviderSpec(p)
				if !errors.Is(err, ErrInvalidProvider) {
					t.Fatalf("got %v, want ErrInvalidProvider", err)
				}
				if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "ghp_") {
					t.Fatalf("error leaked secret: %v", err)
				}
			})
		}
	})

	t.Run("F7 VerifyContainerInspect rejects Attached=false provider", func(t *testing.T) {
		rec := compliantInspect("guest-alice", "anvil-bench/guest:v1", "bench-vol-alice", StateRunning)
		rec.Providers = []ProviderStatus{{
			Name:        "anvil_router",
			Protocol:    ProviderProtocolREST,
			Enforcement: ProviderEnforcementEnforce,
			Attached:    false,
		}}
		if err := VerifyContainerInspect(rec); !errors.Is(err, ErrInvalidProvider) {
			t.Fatalf("got %v, want ErrInvalidProvider", err)
		}
	})

	t.Run("F8 Start fails when post-start state is not running", func(t *testing.T) {
		insp := newFakeInspector()
		ws := DeriveWorkspaceName("alice")
		insp.Set(ws, compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateStopped))
		// Runner succeeds but container stays stopped.
		drv, _ := NewOpenShellDriver(OpenShellConfig{Runner: &fakeRunner{}, Inspector: insp})

		err := drv.Start(ctx, "alice")
		if err == nil || !strings.Contains(err.Error(), "expected state") {
			t.Fatalf("Start with non-running post-state: got %v, want non-running error", err)
		}
	})

	t.Run("F10 auth header rejects literal credential in scheme position without leaking secret", func(t *testing.T) {
		badSchemes := []string{
			"sk-live-secret1234567890",
			strings.Repeat("a", 40),
			"raw-secret-token",
		}
		for _, scheme := range badSchemes {
			p := validRouterProvider()
			p.Headers = map[string]string{
				"Authorization": scheme + " $ANVIL_ROUTER_KEY",
			}
			err := ValidateProviderSpec(p)
			if !errors.Is(err, ErrInvalidProvider) {
				t.Fatalf("scheme %q: got %v, want ErrInvalidProvider", scheme, err)
			}
			if strings.Contains(err.Error(), scheme) {
				t.Fatalf("error leaked scheme secret: %v", err)
			}
		}

		// Explicit allowed auth schemes still pass.
		for _, okVal := range []string{"Bearer $ANVIL_ROUTER_KEY", "Basic ${ANVIL_ROUTER_KEY}", "Token $ANVIL_ROUTER_KEY", "$ANVIL_ROUTER_KEY", "${ANVIL_ROUTER_KEY}"} {
			p := validRouterProvider()
			p.Headers = map[string]string{"Authorization": okVal}
			if err := ValidateProviderSpec(p); err != nil {
				t.Fatalf("valid auth header %q rejected: %v", okVal, err)
			}
		}
	})

	t.Run("F11 ExtraMounts uses symmetric prefix checks for /sandbox/data and /tmp while allowing siblings", func(t *testing.T) {
		drv, _ := NewOpenShellDriver(OpenShellConfig{Runner: &fakeRunner{}, Inspector: newFakeInspector()})
		blocked := []MountSpec{
			{Type: MountTypeVolume, Name: "vol-1", Destination: "/sandbox"},
			{Type: MountTypeVolume, Name: "vol-1", Destination: "/sandbox/data"},
			{Type: MountTypeVolume, Name: "vol-1", Destination: "/sandbox/data/sub"},
			{Type: MountTypeTmpfs, Destination: "/tmp"},
			{Type: MountTypeTmpfs, Destination: "/tmp/exec"},
		}
		for _, m := range blocked {
			if err := drv.validateExtraMounts([]MountSpec{m}); !errors.Is(err, ErrForbiddenMount) {
				t.Fatalf("ExtraMount %q: got %v, want ErrForbiddenMount", m.Destination, err)
			}
		}

		// Sibling paths outside /sandbox/data and /tmp remain allowed.
		if err := drv.validateExtraMounts([]MountSpec{
			{Type: MountTypeVolume, Name: "vol-extra", Destination: "/sandbox/extra"},
			{Type: MountTypeTmpfs, Destination: "/var/cache/anvil"},
		}); err != nil {
			t.Fatalf("sibling ExtraMounts unexpectedly rejected: %v", err)
		}
	})

	t.Run("F12 isSensitiveHostPath rejects ancestor prefixes like /run, /var/run, /var while allowing openshell subpaths", func(t *testing.T) {
		for _, ancestor := range []string{"/", "/run", "/var/run", "/var", "/etc", "/home"} {
			if _, err := NewOpenShellDriver(OpenShellConfig{AllowedBindSourcePrefixes: []string{ancestor}}); !errors.Is(err, ErrForbiddenMount) {
				t.Fatalf("ancestor allowlist %q: got %v, want ErrForbiddenMount", ancestor, err)
			}
		}

		// Standard OpenShell runtime subpaths under /run and /var/lib remain permitted.
		for _, okMount := range []MountSpec{
			{Type: MountTypeBind, Source: "/.openshell/runtime", Destination: "/.openshell/runtime"},
			{Type: MountTypeBind, Source: "/run/openshell/gw.sock", Destination: "/.openshell/gw.sock"},
			{Type: MountTypeBind, Source: "/var/lib/openshell/state", Destination: "/.openshell/state"},
			{Type: MountTypeBind, Source: "/run/user/1000/openshell/gw.sock", Destination: "/.openshell/gw.sock"},
		} {
			if err := ValidateMount(okMount); err != nil {
				t.Fatalf("expected OpenShell mount %+v allowed, got %v", okMount, err)
			}
		}
	})
}

func argValue(args []string, flag string) string {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	return ""
}

func TestT704_Hardening(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("egress.sock and owner-matched sandboxes run dir mounts succeed while peers and control sockets fail closed", func(t *testing.T) {
		insp := newFakeInspector()
		runner := &fakeRunner{}
		runner.handler = func(_ context.Context, req CommandRequest) (CommandResult, error) {
			if len(req.Args) >= 2 && req.Args[0] == "sandbox" && (req.Args[1] == "create" || req.Args[1] == "upgrade") {
				ws := argValue(req.Args, "--workspace")
				img := argValue(req.Args, "--image")
				vol := strings.SplitN(argValue(req.Args, "--volume"), ":", 2)[0]
				rec := compliantInspect(ws, img, vol, StateRunning)
				rec.Mounts = append(rec.Mounts,
					MountSpec{Type: MountTypeBind, Source: EgressSocketHostPath, Destination: EgressSocketContainerPath},
					MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes/alice", Destination: SandboxRunContainerPath},
				)
				insp.Set(ws, rec)
			}
			return CommandResult{ExitCode: 0}, nil
		}

		drv, err := NewOpenShellDriver(OpenShellConfig{Runner: runner, Inspector: insp})
		if err != nil {
			t.Fatalf("NewOpenShellDriver: %v", err)
		}

		spec := SandboxSpec{
			SandboxID:  "alice",
			Image:      "anvil-bench/guest:v1",
			DataVolume: DataVolumeSpec{VolumeName: "bench-vol-alice", Subpath: "data"},
			ExtraMounts: []MountSpec{
				{Type: MountTypeBind, Source: EgressSocketHostPath, Destination: EgressSocketContainerPath},
				{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes/alice", Destination: SandboxRunContainerPath},
			},
			Providers: []ProviderSpec{validRouterProvider()},
		}
		res, err := drv.Ensure(ctx, spec)
		if err != nil {
			t.Fatalf("Ensure with egress.sock + owner sandboxes/<id> failed: %v", err)
		}
		if !res.Created || !res.Status.Verified {
			t.Fatalf("unexpected Ensure result: %+v", res)
		}
		if _, err := drv.Inspect(ctx, "alice"); err != nil {
			t.Fatalf("Inspect with authorized UDS mounts failed: %v", err)
		}

		// Upgrade with owner-matched workspace name (/run/anvil-bench/sandboxes/guest-alice) also succeeds.
		runner.handler = func(_ context.Context, req CommandRequest) (CommandResult, error) {
			if len(req.Args) >= 2 && req.Args[0] == "sandbox" && req.Args[1] == "upgrade" {
				ws := argValue(req.Args, "--workspace")
				img := argValue(req.Args, "--image")
				rec := compliantInspect(ws, img, "bench-vol-alice", StateRunning)
				rec.Mounts = append(rec.Mounts,
					MountSpec{Type: MountTypeBind, Source: EgressSocketHostPath, Destination: EgressSocketContainerPath},
					MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes/" + ws, Destination: SandboxRunContainerPath},
				)
				insp.Set(ws, rec)
			}
			return CommandResult{ExitCode: 0}, nil
		}
		if _, err := drv.Upgrade(ctx, UpgradeSpec{
			SandboxID:  "alice",
			Image:      "anvil-bench/guest:v2",
			DataVolume: DataVolumeSpec{VolumeName: "bench-vol-alice", Subpath: "data"},
			ExtraMounts: []MountSpec{
				{Type: MountTypeBind, Source: EgressSocketHostPath, Destination: EgressSocketContainerPath},
				{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes/guest-alice", Destination: SandboxRunContainerPath},
			},
			Providers: []ProviderSpec{validRouterProvider()},
		}); err != nil {
			t.Fatalf("Upgrade with egress.sock + owner sandboxes/<ws> failed: %v", err)
		}

		// ValidateMount standalone permits exact egress.sock, but blocks sandboxes/<id> without owner context.
		if err := ValidateMount(MountSpec{Type: MountTypeBind, Source: EgressSocketHostPath, Destination: EgressSocketContainerPath}); err != nil {
			t.Fatalf("ValidateMount exact egress.sock failed: %v", err)
		}
		if err := ValidateMount(MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes/alice", Destination: SandboxRunContainerPath}); !errors.Is(err, ErrForbiddenMount) {
			t.Fatalf("ValidateMount sandboxes/alice without owner context: got %v, want ErrForbiddenMount", err)
		}
		if err := ValidateMountForSandbox(MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes/alice", Destination: SandboxRunContainerPath}, "alice"); err != nil {
			t.Fatalf("ValidateMountForSandbox owner match failed: %v", err)
		}
		if err := ValidateMountForSandbox(MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes/bob", Destination: SandboxRunContainerPath}, "alice"); !errors.Is(err, ErrForbiddenMount) {
			t.Fatalf("ValidateMountForSandbox peer mismatch: got %v, want ErrForbiddenMount", err)
		}

		// Every peer dir, control-plane socket, wrong destination, or host $HOME must fail closed.
		forbidden := []struct {
			name  string
			mount MountSpec
		}{
			{"peer sandbox id", MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes/bob", Destination: SandboxRunContainerPath}},
			{"peer sandbox ws", MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes/guest-bob", Destination: SandboxRunContainerPath}},
			{"sandboxes parent dir", MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes", Destination: SandboxRunContainerPath}},
			{"nested file under own sandbox dir", MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes/alice/state.sock", Destination: SandboxRunContainerPath}},
			{"own sandbox dir wrong dest", MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes/alice", Destination: "/.openshell/other"}},
			{"own sandbox dir outside openshell", MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes/alice", Destination: "/run/anvil"}},
			{"egress parent dir", MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/egress", Destination: EgressSocketContainerPath}},
			{"egress sock wrong dest", MountSpec{Type: MountTypeBind, Source: EgressSocketHostPath, Destination: "/.openshell/other.sock"}},
			{"var run egress sock", MountSpec{Type: MountTypeBind, Source: "/var/run/anvil-bench/egress/egress.sock", Destination: EgressSocketContainerPath}},
			{"proxy control sock", MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/proxy/control.sock", Destination: "/.openshell/control.sock"}},
			{"api-bridge admin sock", MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/api-bridge/admin.sock", Destination: "/.openshell/admin.sock"}},
			{"provisioner sock", MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/provisioner/provision.sock", Destination: "/.openshell/provision.sock"}},
			{"operator dir", MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/operator", Destination: SandboxRunContainerPath}},
			{"host home", MountSpec{Type: MountTypeBind, Source: "/home/operator", Destination: "/.openshell/home"}},
			{"traversal to peer sandbox", MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes/alice/../bob", Destination: SandboxRunContainerPath}},
		}
		for _, tc := range forbidden {
			t.Run(tc.name, func(t *testing.T) {
				callsBefore := len(runner.Calls())
				_, err := drv.Ensure(ctx, SandboxSpec{
					SandboxID:   "alice",
					Image:       "anvil-bench/guest:v1",
					DataVolume:  DataVolumeSpec{VolumeName: "bench-vol-alice"},
					ExtraMounts: []MountSpec{tc.mount},
				})
				if !errors.Is(err, ErrForbiddenMount) {
					t.Fatalf("Ensure(%s): got %v, want ErrForbiddenMount", tc.name, err)
				}
				if len(runner.Calls()) != callsBefore {
					t.Fatalf("Ensure(%s) should not invoke CLI on forbidden mount", tc.name)
				}
			})
		}

		// VerifyContainerInspect standalone verifies owner-matched mount from WorkspaceName and blocks peer.
		rec := compliantInspect("guest-alice", "anvil-bench/guest:v1", "bench-vol-alice", StateRunning)
		rec.Mounts = append(rec.Mounts,
			MountSpec{Type: MountTypeBind, Source: EgressSocketHostPath, Destination: EgressSocketContainerPath},
			MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes/alice", Destination: SandboxRunContainerPath},
		)
		if err := VerifyContainerInspect(rec); err != nil {
			t.Fatalf("VerifyContainerInspect owner-matched failed: %v", err)
		}
		peerRec := compliantInspect("guest-alice", "anvil-bench/guest:v1", "bench-vol-alice", StateRunning)
		peerRec.Mounts = append(peerRec.Mounts, MountSpec{Type: MountTypeBind, Source: "/run/anvil-bench/sandboxes/bob", Destination: SandboxRunContainerPath})
		if err := VerifyContainerInspect(peerRec); !errors.Is(err, ErrForbiddenMount) {
			t.Fatalf("VerifyContainerInspect peer sandbox: got %v, want ErrForbiddenMount", err)
		}
	})

	t.Run("Remove stops running container, removes stopped or tampered container, and is idempotent when missing", func(t *testing.T) {
		insp := newFakeInspector()
		runner := &fakeRunner{}
		runner.handler = func(_ context.Context, req CommandRequest) (CommandResult, error) {
			ws := argValue(req.Args, "--workspace")
			if len(req.Args) >= 2 && req.Args[0] == "sandbox" && req.Args[1] == "stop" {
				if rec, ok := insp.records[ws]; ok {
					rec.State = StateStopped
					rec.Running = false
					insp.Set(ws, rec)
				}
			}
			if len(req.Args) >= 2 && req.Args[0] == "sandbox" && req.Args[1] == "rm" {
				insp.mu.Lock()
				delete(insp.records, ws)
				insp.mu.Unlock()
			}
			return CommandResult{ExitCode: 0}, nil
		}
		drv, _ := NewOpenShellDriver(OpenShellConfig{Runner: runner, Inspector: insp})

		// Missing sandbox -> idempotent nil with zero CLI calls.
		if err := drv.Remove(ctx, "missing"); err != nil {
			t.Fatalf("Remove missing: got %v, want nil", err)
		}
		if len(runner.Calls()) != 0 {
			t.Fatalf("Remove missing issued unexpected CLI calls: %d", len(runner.Calls()))
		}

		// Running tampered sandbox -> stop + rm both invoked without failing on GPU/bind violation.
		ws := DeriveWorkspaceName("alice")
		tampered := compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateRunning)
		tampered.DeviceRequests = []DeviceRequest{{Driver: "nvidia", Count: 1}}
		insp.Set(ws, tampered)

		if err := drv.Remove(ctx, "alice"); err != nil {
			t.Fatalf("Remove running tampered sandbox failed: %v", err)
		}
		calls := runner.Calls()
		if len(calls) != 2 || calls[0].Req.Args[1] != "stop" || calls[1].Req.Args[1] != "rm" {
			t.Fatalf("expected [stop, rm] calls, got %+v", calls)
		}

		// Stopped sandbox -> rm only (no stop).
		insp.Set(ws, compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateStopped))
		before := len(runner.Calls())
		if err := drv.Remove(ctx, "alice"); err != nil {
			t.Fatalf("Remove stopped sandbox failed: %v", err)
		}
		afterCalls := runner.Calls()[before:]
		if len(afterCalls) != 1 || afterCalls[0].Req.Args[1] != "rm" {
			t.Fatalf("expected only [rm] for stopped sandbox, got %+v", afterCalls)
		}
	})

	t.Run("post-create and post-upgrade inspection failures trigger best-effort stop+rm via context.WithoutCancel", func(t *testing.T) {
		// 1. Post-create inspection failure with cancelled caller context still runs stop + rm with live ctx.
		insp := newFakeInspector()
		runner := &fakeRunner{}
		parentCtx, cancel := context.WithCancel(context.Background())

		var cleanupSubcmds []string
		var cleanupCtxErrs []error
		runner.handler = func(callCtx context.Context, req CommandRequest) (CommandResult, error) {
			if len(req.Args) >= 2 && req.Args[0] == "sandbox" {
				switch req.Args[1] {
				case "create":
					// Cancel parent context right as create returns; inspect will see bad GPU or err.
					ws := argValue(req.Args, "--workspace")
					bad := compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateRunning)
					bad.DeviceRequests = []DeviceRequest{{Driver: "nvidia", Count: 1}}
					insp.Set(ws, bad)
					cancel()
					return CommandResult{ExitCode: 0}, nil
				case "stop":
					cleanupSubcmds = append(cleanupSubcmds, "stop")
					cleanupCtxErrs = append(cleanupCtxErrs, callCtx.Err())
					return CommandResult{ExitCode: 1}, errors.New("already stopped")
				case "rm":
					cleanupSubcmds = append(cleanupSubcmds, "rm")
					cleanupCtxErrs = append(cleanupCtxErrs, callCtx.Err())
					return CommandResult{ExitCode: 0}, nil
				}
			}
			return CommandResult{ExitCode: 0}, nil
		}

		drv, _ := NewOpenShellDriver(OpenShellConfig{Runner: runner, Inspector: insp})
		_, err := drv.Ensure(parentCtx, SandboxSpec{
			SandboxID:  "alice",
			Image:      "anvil-bench/guest:v1",
			DataVolume: DataVolumeSpec{VolumeName: "bench-vol-alice", Subpath: "data"},
		})
		if !errors.Is(err, ErrForbiddenDevice) {
			t.Fatalf("Ensure post-create GPU violation: got %v, want ErrForbiddenDevice", err)
		}
		if len(cleanupSubcmds) != 2 || cleanupSubcmds[0] != "stop" || cleanupSubcmds[1] != "rm" {
			t.Fatalf("expected best-effort [stop rm] cleanup even when stop fails, got %v", cleanupSubcmds)
		}
		for i, cerr := range cleanupCtxErrs {
			if cerr != nil {
				t.Fatalf("cleanup call %d (%s) received cancelled context: %v", i, cleanupSubcmds[i], cerr)
			}
		}

		// 2. Post-upgrade missing expected provider triggers stop + rm cleanup.
		insp2 := newFakeInspector()
		runner2 := &fakeRunner{}
		ws := DeriveWorkspaceName("bob")
		insp2.Set(ws, compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-bob", StateRunning))
		var upCleanup []string
		runner2.handler = func(_ context.Context, req CommandRequest) (CommandResult, error) {
			if len(req.Args) >= 2 && req.Args[0] == "sandbox" {
				switch req.Args[1] {
				case "upgrade":
					// Only router provider present; memory provider is missing after upgrade.
					insp2.Set(ws, compliantInspect(ws, "anvil-bench/guest:v2", "bench-vol-bob", StateRunning))
				case "stop", "rm":
					upCleanup = append(upCleanup, req.Args[1])
				}
			}
			return CommandResult{ExitCode: 0}, nil
		}
		drv2, _ := NewOpenShellDriver(OpenShellConfig{Runner: runner2, Inspector: insp2})
		memProvider := validRouterProvider()
		memProvider.Name = "anvil_memory"
		memProvider.CredentialEnv = "ANVIL_MEMORY_KEY"
		memProvider.Headers = map[string]string{"Authorization": "Bearer $ANVIL_MEMORY_KEY"}

		_, err = drv2.Upgrade(ctx, UpgradeSpec{
			SandboxID:  "bob",
			Image:      "anvil-bench/guest:v2",
			DataVolume: DataVolumeSpec{VolumeName: "bench-vol-bob", Subpath: "data"},
			Providers:  []ProviderSpec{validRouterProvider(), memProvider},
		})
		if !errors.Is(err, ErrInvalidProvider) {
			t.Fatalf("Upgrade missing expected provider: got %v, want ErrInvalidProvider", err)
		}
		if len(upCleanup) != 2 || upCleanup[0] != "stop" || upCleanup[1] != "rm" {
			t.Fatalf("expected upgrade failure cleanup [stop rm], got %v", upCleanup)
		}
	})

	t.Run("post-create verifies /tmp tmpfs flags+size, /sandbox/data volume source, and expected providers", func(t *testing.T) {
		cases := []struct {
			name    string
			mutate  func(*ContainerInspect)
			wantErr error
		}{
			{
				name: "missing /tmp tmpfs mount",
				mutate: func(c *ContainerInspect) {
					c.Mounts = []MountSpec{c.Mounts[0]}
				},
				wantErr: ErrForbiddenMount,
			},
			{
				name: "/tmp missing noexec",
				mutate: func(c *ContainerInspect) {
					c.Mounts[1].NoExec = false
				},
				wantErr: ErrForbiddenMount,
			},
			{
				name: "/tmp missing nosuid",
				mutate: func(c *ContainerInspect) {
					c.Mounts[1].NoSUID = false
				},
				wantErr: ErrForbiddenMount,
			},
			{
				name: "/tmp missing nodev",
				mutate: func(c *ContainerInspect) {
					c.Mounts[1].NoDev = false
				},
				wantErr: ErrForbiddenMount,
			},
			{
				name: "/tmp unbounded size_bytes=0",
				mutate: func(c *ContainerInspect) {
					c.Mounts[1].SizeBytes = 0
				},
				wantErr: ErrForbiddenMount,
			},
			{
				name: "/tmp oversized size_bytes",
				mutate: func(c *ContainerInspect) {
					c.Mounts[1].SizeBytes = DefaultTmpfsBytes + 1
				},
				wantErr: ErrForbiddenMount,
			},
			{
				name: "/sandbox/data mismatched volume source pointing to peer volume",
				mutate: func(c *ContainerInspect) {
					c.Mounts[0].Name = "bench-vol-alice"
					c.Mounts[0].Source = "/var/lib/docker/volumes/bench-vol-bob/_data"
				},
				wantErr: ErrForbiddenMount,
			},
			{
				name: "/sandbox/data volume source pointing to sensitive host path",
				mutate: func(c *ContainerInspect) {
					c.Mounts[0].Name = "bench-vol-alice"
					c.Mounts[0].Source = "/home/operator"
				},
				wantErr: ErrForbiddenMount,
			},
			{
				name: "/sandbox/data empty volume source",
				mutate: func(c *ContainerInspect) {
					c.Mounts[0].Name = "bench-vol-alice"
					c.Mounts[0].Source = ""
				},
				wantErr: ErrForbiddenMount,
			},
			{
				name: "expected provider missing from inspect",
				mutate: func(c *ContainerInspect) {
					c.Providers = nil
				},
				wantErr: ErrInvalidProvider,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				insp := newFakeInspector()
				runner := &fakeRunner{}
				var cleaned []string
				runner.handler = func(_ context.Context, req CommandRequest) (CommandResult, error) {
					if len(req.Args) >= 2 && req.Args[0] == "sandbox" {
						switch req.Args[1] {
						case "create":
							ws := argValue(req.Args, "--workspace")
							rec := compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateRunning)
							tc.mutate(&rec)
							insp.Set(ws, rec)
						case "stop", "rm":
							cleaned = append(cleaned, req.Args[1])
						}
					}
					return CommandResult{ExitCode: 0}, nil
				}
				drv, _ := NewOpenShellDriver(OpenShellConfig{Runner: runner, Inspector: insp})
				_, err := drv.Ensure(ctx, SandboxSpec{
					SandboxID:  "alice",
					Image:      "anvil-bench/guest:v1",
					DataVolume: DataVolumeSpec{VolumeName: "bench-vol-alice", Subpath: "data"},
					Providers:  []ProviderSpec{validRouterProvider()},
				})
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("got %v, want %v", err, tc.wantErr)
				}
				if len(cleaned) != 2 || cleaned[0] != "stop" || cleaned[1] != "rm" {
					t.Fatalf("expected cleanup [stop rm], got %v", cleaned)
				}
			})
		}

		// Standard Docker volume source path passes verification.
		inspOK := newFakeInspector()
		runnerOK := &fakeRunner{
			handler: func(_ context.Context, req CommandRequest) (CommandResult, error) {
				if len(req.Args) >= 2 && req.Args[0] == "sandbox" && req.Args[1] == "create" {
					ws := argValue(req.Args, "--workspace")
					rec := compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateRunning)
					rec.Mounts[0].Source = "/var/lib/docker/volumes/bench-vol-alice/_data"
					inspOK.Set(ws, rec)
				}
				return CommandResult{ExitCode: 0}, nil
			},
		}
		drvOK, _ := NewOpenShellDriver(OpenShellConfig{Runner: runnerOK, Inspector: inspOK})
		if _, err := drvOK.Ensure(ctx, SandboxSpec{
			SandboxID:  "alice",
			Image:      "anvil-bench/guest:v1",
			DataVolume: DataVolumeSpec{VolumeName: "bench-vol-alice", Subpath: "data"},
			Providers:  []ProviderSpec{validRouterProvider()},
		}); err != nil {
			t.Fatalf("standard Docker volume source rejected: %v", err)
		}
	})

	t.Run("ParseContainerInspectJSON parses Docker HostConfig.Tmpfs and HostConfig.Mounts options", func(t *testing.T) {
		raw := `[{
			"Id": "tmpfs123",
			"Name": "/guest-alice",
			"State": {"Status": "running", "Running": true},
			"Config": {"Image": "anvil-bench/guest:v1"},
			"HostConfig": {
				"NanoCpus": 2000000000,
				"Memory": 4294967296,
				"MemorySwap": 4294967296,
				"PidsLimit": 256,
				"Tmpfs": {
					"/tmp": "rw,noexec,nosuid,nodev,size=256m"
				}
			},
			"Mounts": [
				{"Type": "volume", "Name": "bench-vol-alice", "Source": "/var/lib/docker/volumes/bench-vol-alice/_data", "Destination": "/sandbox/data", "RW": true}
			]
		}]`
		rec, err := ParseContainerInspectJSON([]byte(raw))
		if err != nil {
			t.Fatalf("ParseContainerInspectJSON: %v", err)
		}
		if err := VerifyContainerInspect(rec); err != nil {
			t.Fatalf("VerifyContainerInspect: %v", err)
		}
		if err := verifyTmpfsMount(rec.Mounts, DefaultTmpfsBytes); err != nil {
			t.Fatalf("verifyTmpfsMount on parsed Docker tmpfs: %v", err)
		}

		// F2: Overriding exec/suid/dev or size=0 / malformed size= must reset flags/size and fail closed.
		overrideCases := []struct {
			name string
			opts string
		}{
			{"exec overrides noexec", "rw,noexec,nosuid,nodev,size=256m,exec"},
			{"suid overrides nosuid", "rw,noexec,nosuid,nodev,size=256m,suid"},
			{"dev overrides nodev", "rw,noexec,nosuid,nodev,size=256m,dev"},
			{"size=0 overrides prior size", "rw,noexec,nosuid,nodev,size=256m,size=0"},
			{"malformed size overrides prior size", "rw,noexec,nosuid,nodev,size=256m,size=invalid"},
		}
		for _, tc := range overrideCases {
			t.Run(tc.name, func(t *testing.T) {
				payload := fmt.Sprintf(`[{
					"Id": "tmpfs-override",
					"Name": "/guest-alice",
					"State": {"Status": "running", "Running": true},
					"Config": {"Image": "anvil-bench/guest:v1"},
					"HostConfig": {
						"NanoCpus": 2000000000,
						"Memory": 4294967296,
						"MemorySwap": 4294967296,
						"PidsLimit": 256,
						"Tmpfs": {"/tmp": %q}
					},
					"Mounts": []
				}]`, tc.opts)
				parsed, err := ParseContainerInspectJSON([]byte(payload))
				if err != nil {
					t.Fatalf("ParseContainerInspectJSON: %v", err)
				}
				if err := VerifyContainerInspect(parsed); !errors.Is(err, ErrForbiddenMount) {
					t.Fatalf("VerifyContainerInspect(%s): got %v, want ErrForbiddenMount", tc.name, err)
				}
			})
		}

		// F2: HostConfig.Mounts[].TmpfsOptions parsing (valid + exec override).
		mountsValid := `[{
			"Id": "hc-mounts-ok",
			"Name": "/guest-alice",
			"State": {"Status": "running", "Running": true},
			"Config": {"Image": "anvil-bench/guest:v1"},
			"HostConfig": {
				"NanoCpus": 2000000000,
				"Memory": 4294967296,
				"MemorySwap": 4294967296,
				"PidsLimit": 256,
				"Mounts": [{
					"Type": "tmpfs",
					"Target": "/tmp",
					"TmpfsOptions": {
						"SizeBytes": 134217728,
						"Options": [["noexec"], ["nosuid"], ["nodev"]]
					}
				}]
			},
			"Mounts": []
		}]`
		parsedHC, err := ParseContainerInspectJSON([]byte(mountsValid))
		if err != nil {
			t.Fatalf("ParseContainerInspectJSON HostConfig.Mounts: %v", err)
		}
		if err := VerifyContainerInspect(parsedHC); err != nil {
			t.Fatalf("VerifyContainerInspect HostConfig.Mounts valid: %v", err)
		}
		if err := verifyTmpfsMount(parsedHC.Mounts, DefaultTmpfsBytes); err != nil {
			t.Fatalf("verifyTmpfsMount HostConfig.Mounts valid: %v", err)
		}

		mountsBad := `[{
			"Id": "hc-mounts-bad",
			"Name": "/guest-alice",
			"State": {"Status": "running", "Running": true},
			"Config": {"Image": "anvil-bench/guest:v1"},
			"HostConfig": {
				"NanoCpus": 2000000000,
				"Memory": 4294967296,
				"MemorySwap": 4294967296,
				"PidsLimit": 256,
				"Mounts": [{
					"Type": "tmpfs",
					"Target": "/tmp",
					"TmpfsOptions": {
						"SizeBytes": 134217728,
						"Options": [["noexec"], ["nosuid"], ["nodev"], ["size", "0"]]
					}
				}]
			},
			"Mounts": []
		}]`
		parsedHCBad, err := ParseContainerInspectJSON([]byte(mountsBad))
		if err != nil {
			t.Fatalf("ParseContainerInspectJSON HostConfig.Mounts bad: %v", err)
		}
		if err := VerifyContainerInspect(parsedHCBad); !errors.Is(err, ErrForbiddenMount) {
			t.Fatalf("VerifyContainerInspect HostConfig.Mounts size=0 override: got %v, want ErrForbiddenMount", err)
		}
	})

	t.Run("F1 and F3 default tmpfs clamps to small MemoryBytes and VerifyContainerInspect enforces /tmp size bounds", func(t *testing.T) {
		smallMem := int64(128 << 20) // 128 MiB < DefaultTmpfsBytes (256 MiB)
		gotTmpfs, err := normalizeAndValidateTmpfsBytes(0, smallMem)
		if err != nil {
			t.Fatalf("normalizeAndValidateTmpfsBytes(0, 128MiB): %v", err)
		}
		if gotTmpfs != smallMem {
			t.Fatalf("normalizeAndValidateTmpfsBytes(0, 128MiB) = %d, want %d", gotTmpfs, smallMem)
		}

		insp := newFakeInspector()
		runner := &fakeRunner{
			handler: func(_ context.Context, req CommandRequest) (CommandResult, error) {
				if len(req.Args) >= 2 && req.Args[0] == "sandbox" && req.Args[1] == "create" {
					ws := argValue(req.Args, "--workspace")
					rec := compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-small", StateRunning)
					rec.MemoryBytes = smallMem
					rec.Mounts[1].SizeBytes = smallMem
					insp.Set(ws, rec)
				}
				return CommandResult{ExitCode: 0}, nil
			},
		}
		drv, _ := NewOpenShellDriver(OpenShellConfig{Runner: runner, Inspector: insp})
		if _, err := drv.Ensure(ctx, SandboxSpec{
			SandboxID:  "small",
			Image:      "anvil-bench/guest:v1",
			DataVolume: DataVolumeSpec{VolumeName: "bench-vol-small", Subpath: "data"},
			Limits:     ResourceLimits{CPUs: 1, MemoryBytes: smallMem, PidsLimit: 64},
		}); err != nil {
			t.Fatalf("Ensure with MemoryBytes < DefaultTmpfsBytes failed: %v", err)
		}
		createArgs := strings.Join(runner.Calls()[0].Req.Args, " ")
		wantTmpfsFlag := fmt.Sprintf("--tmpfs /tmp:rw,noexec,nosuid,nodev,size=%d", smallMem)
		if !strings.Contains(createArgs, wantTmpfsFlag) {
			t.Fatalf("create args %q missing clamped tmpfs flag %q", createArgs, wantTmpfsFlag)
		}

		// F3: VerifyContainerInspect fails closed when /tmp is present with SizeBytes==0 or SizeBytes > inspect.MemoryBytes.
		zeroTmp := compliantInspect("guest-small", "anvil-bench/guest:v1", "bench-vol-small", StateRunning)
		zeroTmp.MemoryBytes = smallMem
		zeroTmp.Mounts[1].SizeBytes = 0
		if err := VerifyContainerInspect(zeroTmp); !errors.Is(err, ErrForbiddenMount) {
			t.Fatalf("VerifyContainerInspect /tmp SizeBytes=0: got %v, want ErrForbiddenMount", err)
		}

		overMemTmp := compliantInspect("guest-small", "anvil-bench/guest:v1", "bench-vol-small", StateRunning)
		overMemTmp.MemoryBytes = smallMem
		overMemTmp.Mounts[1].SizeBytes = smallMem + 1
		if err := VerifyContainerInspect(overMemTmp); !errors.Is(err, ErrForbiddenMount) {
			t.Fatalf("VerifyContainerInspect /tmp SizeBytes > MemoryBytes: got %v, want ErrForbiddenMount", err)
		}
	})

	t.Run("UpgradeSpec.Env preserves benign hex env vars and bans ANVIL_*_API_KEY and sensitive hex tokens", func(t *testing.T) {
		insp := newFakeInspector()
		runner := &fakeRunner{}
		ws := DeriveWorkspaceName("alice")
		insp.Set(ws, compliantInspect(ws, "anvil-bench/guest:v1", "bench-vol-alice", StateRunning))
		runner.handler = func(_ context.Context, req CommandRequest) (CommandResult, error) {
			if len(req.Args) >= 2 && req.Args[0] == "sandbox" && req.Args[1] == "upgrade" {
				img := argValue(req.Args, "--image")
				insp.Set(ws, compliantInspect(ws, img, "bench-vol-alice", StateRunning))
			}
			return CommandResult{ExitCode: 0}, nil
		}
		drv, _ := NewOpenShellDriver(OpenShellConfig{Runner: runner, Inspector: insp})

		gitSHA := "0123456789abcdef0123456789abcdef01234567"
		principal := "human:" + strings.Repeat("a", 64)

		_, err := drv.Upgrade(ctx, UpgradeSpec{
			SandboxID:  "alice",
			Image:      "anvil-bench/guest:v2",
			DataVolume: DataVolumeSpec{VolumeName: "bench-vol-alice", Subpath: "data"},
			Env: map[string]string{
				"GIT_SHA":         gitSHA,
				"ANVIL_PRINCIPAL": principal,
				"HOME":            "/sandbox/data/h",
			},
		})
		if err != nil {
			t.Fatalf("Upgrade with benign hex env vars failed: %v", err)
		}
		upArgs := strings.Join(runner.Calls()[0].Req.Args, " ")
		for _, want := range []string{
			"--env ANVIL_PRINCIPAL=" + principal,
			"--env GIT_SHA=" + gitSHA,
			"--env HOME=/sandbox/data/h",
		} {
			if !strings.Contains(upArgs, want) {
				t.Errorf("upgrade args %q missing %q", upArgs, want)
			}
		}

		// Banned env names and sensitive-key hex values fail closed on Ensure, Upgrade, and Exec.
		badEnvs := []struct {
			name string
			env  map[string]string
		}{
			{"ANVIL_ROUTER_API_KEY", map[string]string{"ANVIL_ROUTER_API_KEY": "placeholder"}},
			{"ANVIL_MEMORY_API_KEY", map[string]string{"ANVIL_MEMORY_API_KEY": "placeholder"}},
			{"ANVIL_CUSTOM_API_KEY", map[string]string{"ANVIL_CUSTOM_API_KEY": "placeholder"}},
			{"ANVIL_API_KEY", map[string]string{"ANVIL_API_KEY": "placeholder"}},
			{"CUSTOM_TOKEN with 32-hex", map[string]string{"CUSTOM_TOKEN": "0123456789abcdef0123456789abcdef"}},
			{"MY_API_KEY with 32-hex", map[string]string{"MY_API_KEY": "0123456789abcdef0123456789abcdef"}},
			{"WEBHOOK_SECRET with 64-hex", map[string]string{"WEBHOOK_SECRET": strings.Repeat("f", 64)}},
			{"DB_PASSWORD with 32-hex", map[string]string{"DB_PASSWORD": "0123456789abcdef0123456789abcdef"}},
			{"GITHUB_PAT with 40-hex", map[string]string{"GITHUB_PAT": gitSHA}},
			{"benign key with explicit sk- token", map[string]string{"GIT_SHA": "sk-live-supersecret1234567890"}},
			{"benign key with explicit ghp_ token", map[string]string{"ANVIL_PRINCIPAL": "ghp_1234567890abcdef1234567890"}},
		}
		for _, tc := range badEnvs {
			t.Run(tc.name, func(t *testing.T) {
				callsBefore := len(runner.Calls())
				if _, err := drv.Ensure(ctx, SandboxSpec{
					SandboxID:  "bob",
					Image:      "anvil-bench/guest:v1",
					DataVolume: DataVolumeSpec{VolumeName: "bench-vol-bob"},
					Env:        tc.env,
				}); !errors.Is(err, ErrInvalidSpec) {
					t.Fatalf("Ensure(%s): got %v, want ErrInvalidSpec", tc.name, err)
				}
				if _, err := drv.Upgrade(ctx, UpgradeSpec{
					SandboxID:  "alice",
					Image:      "anvil-bench/guest:v3",
					DataVolume: DataVolumeSpec{VolumeName: "bench-vol-alice"},
					Env:        tc.env,
				}); !errors.Is(err, ErrInvalidSpec) {
					t.Fatalf("Upgrade(%s): got %v, want ErrInvalidSpec", tc.name, err)
				}
				if _, err := drv.Exec(ctx, "alice", ExecSpec{
					Command: []string{"env"},
					Env:     tc.env,
				}); !errors.Is(err, ErrInvalidSpec) {
					t.Fatalf("Exec(%s): got %v, want ErrInvalidSpec", tc.name, err)
				}
				if len(runner.Calls()) != callsBefore {
					t.Fatalf("%s should not invoke CLI", tc.name)
				}
			})
		}
	})
}
