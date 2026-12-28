package provisioner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/sandbox"
)

// GuestUnits selects a host-installed unit with fixed mounts, limits, image
// and local model relay. Tenant input may select only a durable sandbox ID.
// PID 1 waits for both the board and desktop before marking the unit active.
type GuestUnits struct{ DataRoot string }

func (u GuestUnits) EnsureIdentityLayer(_ context.Context, spec IdentityLayerSpec) (IdentityLayerResult, error) {
	if !reSafeSandboxID.MatchString(spec.SandboxID) || spec.AdminOnly || !db.IsValidPrincipalID(spec.OwnerPrincipal) || spec.OwnerUsername == "" || !filepath.IsAbs(u.DataRoot) {
		return IdentityLayerResult{}, ErrInvalidConfig
	}
	// This directory is never mounted writable in either container.
	dir := filepath.Join(u.DataRoot, "provisioner", "guests")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return IdentityLayerResult{}, err
	}
	path := filepath.Join(dir, spec.SandboxID+".json")
	data, err := json.Marshal(map[string]any{"sandbox_id": spec.SandboxID, "owner_principal": spec.OwnerPrincipal, "owner_username": spec.OwnerUsername, "public_origin": spec.PublicOrigin, "admin_only": false})
	if err != nil {
		return IdentityLayerResult{}, err
	}
	if previous, err := os.ReadFile(path); err == nil {
		if string(previous) != string(data) {
			return IdentityLayerResult{}, ErrOwnershipConflict
		}
		return IdentityLayerResult{}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return IdentityLayerResult{}, err
	}
	f, err := os.CreateTemp(dir, ".identity-")
	if err != nil {
		return IdentityLayerResult{}, err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(0644)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err = errors.Join(err, closeErr); err != nil {
		return IdentityLayerResult{}, err
	}
	return IdentityLayerResult{}, os.Link(f.Name(), path)
}

func guestUnit(ctx context.Context, id string, args ...string) (string, error) {
	if !reSafeSandboxID.MatchString(id) {
		return "", ErrInvalidConfig
	}
	args = append(args, "--", "anvil-bench-guest@"+id+".service")
	output, err := exec.CommandContext(ctx, "/usr/bin/systemctl", args...).Output()
	if err != nil {
		return "", fmt.Errorf("guest unit %s: %w", args[0], err)
	}
	return strings.TrimSpace(string(output)), nil
}
func (u GuestUnits) Ensure(ctx context.Context, spec sandbox.SandboxSpec) (sandbox.EnsureResult, error) {
	if len(spec.Providers) > 0 || spec.DataVolume.VolumeName != "bench-"+spec.SandboxID {
		return sandbox.EnsureResult{}, ErrInvalidConfig
	}
	if err := u.Start(ctx, spec.SandboxID); err != nil {
		return sandbox.EnsureResult{}, err
	}
	status, err := u.Inspect(ctx, spec.SandboxID)
	return sandbox.EnsureResult{SandboxID: spec.SandboxID, Status: status, WorkspaceName: status.WorkspaceName}, err
}
func (u GuestUnits) Start(ctx context.Context, id string) error {
	_, err := guestUnit(ctx, id, "start")
	if err != nil {
		return err
	}
	status, err := u.Inspect(ctx, id)
	if err == nil && status.State != sandbox.StateRunning {
		return errors.New("guest unit did not become ready")
	}
	return err
}
func (GuestUnits) Inspect(ctx context.Context, id string) (sandbox.SandboxStatus, error) {
	active, err := guestUnit(ctx, id, "show", "--value", "--property=ActiveState")
	status := sandbox.SandboxStatus{SandboxID: id, WorkspaceName: sandbox.DeriveWorkspaceName(id), State: sandbox.StateStopped}
	if active == "active" && err == nil {
		status.State = sandbox.StateRunning
	}
	return status, err
}
func (GuestUnits) Stop(ctx context.Context, id string) error {
	_, err := guestUnit(ctx, id, "stop")
	return err
}
func (u GuestUnits) Remove(ctx context.Context, id string) error { return u.Stop(ctx, id) }
func (GuestUnits) Upgrade(context.Context, sandbox.UpgradeSpec) (sandbox.UpgradeResult, error) {
	return sandbox.UpgradeResult{}, errors.ErrUnsupported
}
func (GuestUnits) AttachProvider(context.Context, string, sandbox.ProviderSpec) error {
	return errors.ErrUnsupported
}
func (GuestUnits) Exec(context.Context, string, sandbox.ExecSpec) (sandbox.ExecResult, error) {
	return sandbox.ExecResult{}, errors.ErrUnsupported
}
