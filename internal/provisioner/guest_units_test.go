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
