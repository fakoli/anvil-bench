package provisioner

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestGuestUnitIdentityIsImmutable(t *testing.T) {
	u := GuestUnits{DataRoot: t.TempDir()}
	ctx := context.Background()
	spec := IdentityLayerSpec{OwnerUsername: "alice", OwnerPrincipal: "human:" + strings.Repeat("a", 64), SandboxID: "alice", PublicOrigin: "https://bench.example.test"}
	for i := 0; i < 2; i++ {
		if _, err := u.EnsureIdentityLayer(ctx, spec); err != nil {
			t.Fatal(err)
		}
	}
	spec.OwnerPrincipal = "human:" + strings.Repeat("b", 64)
	if _, err := u.EnsureIdentityLayer(ctx, spec); !errors.Is(err, ErrOwnershipConflict) {
		t.Fatalf("replacement owner: %v", err)
	}
	if err := u.Start(ctx, "../other"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal(err)
	}
}

func TestGuestUnitLifecycleWithoutForwarder(t *testing.T) {
	h := newTestHarness(t, func(c *Config) {
		c.DataRoot = ""
		c.GuestUnits = true
		c.AutoEnrollMemory = false
		c.RouterKeys = nil
		c.ForwardUnits = nil
	})
	if units := h.prov.cfg.IdentityLayers.(GuestUnits); units.DataRoot != "/data/anvil-bench" {
		t.Fatalf("incorrect guest root %q", units.DataRoot)
	}
	// Keep the real lifecycle and admin handlers, replacing only host I/O.
	h.prov.cfg.Sandbox = h.backend
	h.prov.cfg.IdentityLayers = h.identity
	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})
	ctx := context.Background()
	if _, err := h.prov.EnsureNow(ctx, principalAlice); err != nil {
		t.Fatal(err)
	}
	admin := AdminSocketServer{provisioner: h.prov}
	req := AdminRequest{SandboxID: "alice"}
	if res := admin.handleRestartBench(ctx, req); !res.OK {
		t.Fatal(res.Message)
	}
	if res := admin.handleUpgradeBench(ctx, req); res.Error != "forbidden" {
		t.Fatal("unit upgrade accepted")
	}
	if res := admin.handleStopBench(ctx, req); !res.OK {
		t.Fatal(res.Message)
	}
}
