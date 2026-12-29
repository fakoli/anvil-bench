package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	testAlicePrincipal = "human:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testBobPrincipal   = "human:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testOpPrincipal    = "human:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func openTestStore(t *testing.T, opts ...Option) (*Store, string) {
	t.Helper()
	stateDir := filepath.Join(t.TempDir(), "state")
	dbPath := filepath.Join(stateDir, "control.db")
	st, err := Open(dbPath, opts...)
	if err != nil {
		t.Fatalf("Open(%q) unexpected error: %v", dbPath, err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, dbPath
}

func TestOpenInitializesSchemaPragmasAndPermissions(t *testing.T) {
	st, dbPath := openTestStore(t)
	ctx := context.Background()

	// Verify state directory is 0700 and DB file is 0600.
	dirInfo, err := os.Stat(filepath.Dir(dbPath))
	if err != nil {
		t.Fatalf("stat state dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("state dir mode = %#o, want 0700", perm)
	}

	fileInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat db file: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("db file mode = %#o, want 0600", perm)
	}

	// Verify PRAGMAs.
	var fk int
	if err := st.DB().QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
		t.Fatalf("query PRAGMA foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d, want 1", fk)
	}

	var journalMode string
	if err := st.DB().QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("query PRAGMA journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("PRAGMA journal_mode = %q, want wal", journalMode)
	}

	var busyTimeout int
	if err := st.DB().QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		t.Fatalf("query PRAGMA busy_timeout: %v", err)
	}
	if busyTimeout != DefaultBusyTimeoutMillis {
		t.Fatalf("PRAGMA busy_timeout = %d, want %d", busyTimeout, DefaultBusyTimeoutMillis)
	}

	var synchronous int
	if err := st.DB().QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous); err != nil {
		t.Fatalf("query PRAGMA synchronous: %v", err)
	}
	// NORMAL is 1 in SQLite.
	if synchronous != 1 {
		t.Fatalf("PRAGMA synchronous = %d, want 1 (NORMAL)", synchronous)
	}

	var userVersion int
	if err := st.DB().QueryRowContext(ctx, "PRAGMA user_version").Scan(&userVersion); err != nil {
		t.Fatalf("query PRAGMA user_version: %v", err)
	}
	if userVersion != SchemaVersion {
		t.Fatalf("PRAGMA user_version = %d, want %d", userVersion, SchemaVersion)
	}

	// Verify all 13 canonical Schema v2 tables exist.
	rows, err := st.DB().QueryContext(ctx, `
		SELECT name FROM sqlite_master
		WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
		ORDER BY name ASC
	`)
	if err != nil {
		t.Fatalf("query tables: %v", err)
	}
	defer func() { _ = rows.Close() }()

	gotTables := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table name: %v", err)
		}
		gotTables[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate tables: %v", err)
	}

	wantTables := []string{
		"principals",
		"principal_aliases",
		"benches",
		"volume_receipts",
		"backup_snapshots",
		"revocations",
		"audit_events",
		"grants",
		"invites",
		"bench_collaborators",
		"channel_invites",
		"router_keys",
		"router_approvals",
		"memory_drafts",
	}
	if len(gotTables) != len(wantTables) {
		t.Fatalf("table count = %d (%v), want %d (%v)", len(gotTables), gotTables, len(wantTables), wantTables)
	}
	for _, tbl := range wantTables {
		if !gotTables[tbl] {
			t.Fatalf("missing required table %q", tbl)
		}
	}

	// Re-opening an existing DB must be idempotent.
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-open store: %v", err)
	}
	_ = st2.Close()
}

func TestPrincipalAliasesAndForeignKeys(t *testing.T) {
	fixedNow := time.Date(2026, 12, 26, 3, 10, 0, 0, time.UTC)
	st, _ := openTestStore(t, WithClock(func() time.Time { return fixedNow }))
	ctx := context.Background()

	// Invalid principal_id formats are rejected.
	for _, badID := range []string{
		"",
		"alice",
		"human:short",
		"human:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // uppercase rejected
		"human:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", // non-hex rejected
	} {
		if _, err := st.EnsurePrincipal(ctx, badID, "alice"); !errors.Is(err, ErrInvalidPrincipal) {
			t.Fatalf("EnsurePrincipal(%q) err = %v, want ErrInvalidPrincipal", badID, err)
		}
	}

	// FK enforcement: binding alias for unknown principal must fail closed.
	if err := st.BindAlias(ctx, "https://auth.example.test", "legacy-alice-sub", testAlicePrincipal); err == nil {
		t.Fatal("BindAlias for missing principal succeeded, want FK error")
	}

	alice, err := st.EnsurePrincipal(ctx, testAlicePrincipal, "alice")
	if err != nil {
		t.Fatalf("EnsurePrincipal alice: %v", err)
	}
	if alice.PrincipalID != testAlicePrincipal || alice.Username != "alice" || alice.Disabled {
		t.Fatalf("unexpected principal: %+v", alice)
	}

	// EnsurePrincipal is idempotent and does not mutate existing row.
	alice2, err := st.EnsurePrincipal(ctx, testAlicePrincipal, "alice-renamed")
	if err != nil {
		t.Fatalf("EnsurePrincipal idempotent: %v", err)
	}
	if alice2.Username != "alice" {
		t.Fatalf("EnsurePrincipal mutated existing username to %q, want %q", alice2.Username, "alice")
	}

	if _, err := st.EnsurePrincipal(ctx, testBobPrincipal, "bob"); err != nil {
		t.Fatalf("EnsurePrincipal bob: %v", err)
	}

	// Bind two different IdP issuers (Authelia legacy + future Pocket ID) to one immutable principal_id.
	if err := st.BindAlias(ctx, "https://auth.example.test", "authelia-sub-alice", testAlicePrincipal); err != nil {
		t.Fatalf("BindAlias authelia: %v", err)
	}
	if err := st.BindAlias(ctx, "https://id.example.test", "pocketid-sub-alice", testAlicePrincipal); err != nil {
		t.Fatalf("BindAlias pocketid: %v", err)
	}

	got1, err := st.ResolveAlias(ctx, "https://auth.example.test", "authelia-sub-alice")
	if err != nil || got1 != testAlicePrincipal {
		t.Fatalf("ResolveAlias authelia = (%q, %v), want (%q, nil)", got1, err, testAlicePrincipal)
	}
	got2, err := st.ResolveAlias(ctx, "https://id.example.test", "pocketid-sub-alice")
	if err != nil || got2 != testAlicePrincipal {
		t.Fatalf("ResolveAlias pocketid = (%q, %v), want (%q, nil)", got2, err, testAlicePrincipal)
	}

	// Rebinding an existing alias to a different principal must fail closed without mutating the row.
	if err := st.BindAlias(ctx, "https://auth.example.test", "authelia-sub-alice", testBobPrincipal); !errors.Is(err, ErrImmutableBinding) {
		t.Fatalf("rebind alias err = %v, want ErrImmutableBinding", err)
	}
	gotAfter, err := st.ResolveAlias(ctx, "https://auth.example.test", "authelia-sub-alice")
	if err != nil || gotAfter != testAlicePrincipal {
		t.Fatalf("alias mutated after rejected rebind: got (%q, %v), want %q", gotAfter, err, testAlicePrincipal)
	}

	// Raw SQL UPDATE trying to rebind alias or principal_id must fail via triggers.
	if _, err := st.DB().ExecContext(ctx,
		`UPDATE principal_aliases SET principal_id = ? WHERE issuer = ? AND subject = ?`,
		testBobPrincipal, "https://auth.example.test", "authelia-sub-alice",
	); err == nil {
		t.Fatal("raw SQL rebinding principal_aliases.principal_id succeeded, want trigger error")
	}
	if _, err := st.DB().ExecContext(ctx,
		`UPDATE principals SET principal_id = ? WHERE principal_id = ?`,
		testOpPrincipal, testAlicePrincipal,
	); err == nil {
		t.Fatal("raw SQL mutating principals.principal_id succeeded, want trigger error")
	}

	// Deactivated aliases must not resolve.
	if _, err := st.DB().ExecContext(ctx,
		`UPDATE principal_aliases SET active = 0 WHERE issuer = ? AND subject = ?`,
		"https://id.example.test", "pocketid-sub-alice",
	); err != nil {
		t.Fatalf("deactivate alias: %v", err)
	}
	if _, err := st.ResolveAlias(ctx, "https://id.example.test", "pocketid-sub-alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ResolveAlias inactive err = %v, want ErrNotFound", err)
	}
}

func TestBenchesDuplicateOwnerAndImmutableBindings(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()

	if _, err := st.EnsurePrincipal(ctx, testAlicePrincipal, "alice"); err != nil {
		t.Fatalf("EnsurePrincipal alice: %v", err)
	}
	if _, err := st.EnsurePrincipal(ctx, testBobPrincipal, "bob"); err != nil {
		t.Fatalf("EnsurePrincipal bob: %v", err)
	}
	if _, err := st.EnsurePrincipal(ctx, testOpPrincipal, "operator"); err != nil {
		t.Fatalf("EnsurePrincipal operator: %v", err)
	}

	// Reject workspace_name > 19 chars and invalid track.
	if err := st.CreateBench(ctx, Bench{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		Track:          "guest",
		WorkspaceName:  "this-workspace-is-20",
		Port:           18473,
		Phase:          "Ready",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("workspace_name > 19 err = %v, want ErrInvalidInput", err)
	}
	if err := st.CreateBench(ctx, Bench{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		Track:          "admin",
		WorkspaceName:  "guest-alice",
		Port:           18473,
		Phase:          "Ready",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid track err = %v, want ErrInvalidInput", err)
	}

	// Also verify SQLite CHECK constraints directly via raw SQL.
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO benches (sandbox_id, owner_principal, track, workspace_name, port, phase, image_digest, memory_attached, updated_at)
		VALUES ('bad-ws', ?, 'guest', 'twenty-characters-xx', 18473, 'Ready', 'sha256:abc', 0, '2026-12-26T03:00:00Z')
	`, testAlicePrincipal); err == nil {
		t.Fatal("raw SQL workspace_name > 19 succeeded, want CHECK failure")
	}

	// Create valid guest bench for alice and operator bench for operator.
	aliceBench := Bench{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		Track:          "guest",
		WorkspaceName:  "guest-alice",
		Port:           18473,
		Phase:          "Ready",
		ImageDigest:    "sha256:1111111111111111",
		MemoryAttached: true,
	}
	if err := st.CreateBench(ctx, aliceBench); err != nil {
		t.Fatalf("CreateBench alice: %v", err)
	}

	opBench := Bench{
		SandboxID:      "operator-host",
		OwnerPrincipal: testOpPrincipal,
		Track:          "operator",
		WorkspaceName:  "op-host",
		Port:           8799,
		Phase:          "Ready",
		ImageDigest:    "host-native",
	}
	if err := st.CreateBench(ctx, opBench); err != nil {
		t.Fatalf("CreateBench operator: %v", err)
	}

	// Reject duplicate owner_principal cleanly without mutating existing row.
	err := st.CreateBench(ctx, Bench{
		SandboxID:      "alice-second",
		OwnerPrincipal: testAlicePrincipal,
		Track:          "guest",
		WorkspaceName:  "g-0123456789ab",
		Port:           18474,
		Phase:          "Provisioning",
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate owner_principal err = %v, want ErrConflict", err)
	}

	// Reject duplicate sandbox_id for another owner cleanly without mutating existing row.
	err = st.CreateBench(ctx, Bench{
		SandboxID:      "alice",
		OwnerPrincipal: testBobPrincipal,
		Track:          "guest",
		WorkspaceName:  "guest-bob",
		Port:           18475,
		Phase:          "Ready",
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate sandbox_id err = %v, want ErrConflict", err)
	}

	// Reject immutable owner_principal reassignment via SQL trigger.
	if _, err := st.DB().ExecContext(ctx,
		`UPDATE benches SET owner_principal = ? WHERE sandbox_id = ?`,
		testBobPrincipal, "alice",
	); err == nil {
		t.Fatal("UPDATE benches.owner_principal succeeded, want trigger error")
	}

	// Reject immutable sandbox_id reassignment via SQL trigger.
	if _, err := st.DB().ExecContext(ctx,
		`UPDATE benches SET sandbox_id = ? WHERE sandbox_id = ?`,
		"alice-renamed", "alice",
	); err == nil {
		t.Fatal("UPDATE benches.sandbox_id succeeded, want trigger error")
	}

	// Verify alice's bench row remained completely untouched.
	got, err := st.GetBench(ctx, "alice")
	if err != nil {
		t.Fatalf("GetBench alice: %v", err)
	}
	if got.OwnerPrincipal != testAlicePrincipal || got.Port != 18473 || got.WorkspaceName != "guest-alice" || !got.MemoryAttached {
		t.Fatalf("alice bench unexpectedly mutated: %+v", got)
	}
	if _, err := st.GetBench(ctx, "alice-second"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unexpected row alice-second after rejected insert: err=%v", err)
	}

	// Updating mutable fields (e.g. phase) is still allowed.
	if _, err := st.DB().ExecContext(ctx,
		`UPDATE benches SET phase = 'Upgrading' WHERE sandbox_id = ?`,
		"alice",
	); err != nil {
		t.Fatalf("UPDATE benches.phase failed: %v", err)
	}
}

func TestVolumeReceiptsBackupSnapshotsAndRevocations(t *testing.T) {
	baseTime := time.Date(2026, 12, 26, 4, 0, 0, 0, time.UTC)
	st, _ := openTestStore(t, WithClock(func() time.Time { return baseTime }))
	ctx := context.Background()

	if _, err := st.EnsurePrincipal(ctx, testAlicePrincipal, "alice"); err != nil {
		t.Fatalf("EnsurePrincipal alice: %v", err)
	}
	if _, err := st.EnsurePrincipal(ctx, testBobPrincipal, "bob"); err != nil {
		t.Fatalf("EnsurePrincipal bob: %v", err)
	}
	if err := st.CreateBench(ctx, Bench{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		Track:          "guest",
		WorkspaceName:  "guest-alice",
		Port:           18473,
		Phase:          "Ready",
	}); err != nil {
		t.Fatalf("CreateBench alice: %v", err)
	}
	if err := st.CreateBench(ctx, Bench{
		SandboxID:      "bob",
		OwnerPrincipal: testBobPrincipal,
		Track:          "guest",
		WorkspaceName:  "guest-bob",
		Port:           18474,
		Phase:          "Ready",
	}); err != nil {
		t.Fatalf("CreateBench bob: %v", err)
	}

	// Mismatched owner_principal vs benches.owner_principal must fail closed.
	if err := st.RecordVolumeReceipt(ctx, VolumeReceipt{
		SandboxID:      "alice",
		VolumeName:     "vol-alice",
		FSUUID:         "11111111-2222-3333-4444-555555555555",
		ImagePath:      "/var/lib/anvil-bench/volumes/alice.ext4",
		MountTarget:    "/sandbox/data",
		OwnerPrincipal: testBobPrincipal,
	}); !errors.Is(err, ErrImmutableBinding) {
		t.Fatalf("mismatched volume receipt owner err = %v, want ErrImmutableBinding", err)
	}

	// Record valid volume receipt with default size/inode limits.
	if err := st.RecordVolumeReceipt(ctx, VolumeReceipt{
		SandboxID:      "alice",
		VolumeName:     "vol-alice",
		FSUUID:         "11111111-2222-3333-4444-555555555555",
		ImagePath:      "/var/lib/anvil-bench/volumes/alice.ext4",
		MountTarget:    "/sandbox/data",
		OwnerPrincipal: testAlicePrincipal,
	}); err != nil {
		t.Fatalf("RecordVolumeReceipt alice: %v", err)
	}

	rec, err := st.GetVolumeReceipt(ctx, "alice")
	if err != nil {
		t.Fatalf("GetVolumeReceipt alice: %v", err)
	}
	if rec.SizeBytes != DefaultVolumeSizeBytes || rec.InodeLimit != DefaultVolumeInodeLimit {
		t.Fatalf("volume receipt defaults = (%d, %d), want (%d, %d)",
			rec.SizeBytes, rec.InodeLimit, DefaultVolumeSizeBytes, DefaultVolumeInodeLimit)
	}

	// Duplicate fs_uuid on another bench must fail closed.
	if err := st.RecordVolumeReceipt(ctx, VolumeReceipt{
		SandboxID:      "bob",
		VolumeName:     "vol-bob",
		FSUUID:         "11111111-2222-3333-4444-555555555555",
		ImagePath:      "/var/lib/anvil-bench/volumes/bob.ext4",
		MountTarget:    "/sandbox/data",
		OwnerPrincipal: testBobPrincipal,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate fs_uuid err = %v, want ErrConflict", err)
	}

	// Backup snapshots: reject unsafe raw-copy method, accept xfs-reflink, restic, borg.
	if err := st.RecordBackupSnapshot(ctx, BackupSnapshot{
		SnapshotID: "snap-bad",
		SandboxID:  "alice",
		Method:     "raw-ext4-copy",
		SizeBytes:  1024,
		Checksum:   "sha256:deadbeef",
		Status:     "completed",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid backup method err = %v, want ErrInvalidInput", err)
	}
	// Verify SQL CHECK also rejects invalid method directly.
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO backup_snapshots (snapshot_id, sandbox_id, method, created_at, size_bytes, checksum, status)
		VALUES ('snap-sql-bad', 'alice', 'cp', '2026-12-26T04:00:00Z', 100, 'sha256:abc', 'ok')
	`); err == nil {
		t.Fatal("raw SQL invalid backup method succeeded, want CHECK error")
	}

	verifiedAt := baseTime.Add(30 * time.Second)
	for i, method := range []string{"xfs-reflink", "restic", "borg"} {
		snap := BackupSnapshot{
			SnapshotID: "snap-" + method,
			SandboxID:  "alice",
			Method:     method,
			CreatedAt:  baseTime.Add(time.Duration(i) * time.Minute),
			SizeBytes:  int64(4096 * (i + 1)),
			Checksum:   "sha256:000000000000000000000000000000000000000000000000000000000000000" + string(rune('1'+i)),
			Status:     "verified",
		}
		if i == 0 {
			snap.VerifiedAt = &verifiedAt
		}
		if err := st.RecordBackupSnapshot(ctx, snap); err != nil {
			t.Fatalf("RecordBackupSnapshot(%s): %v", method, err)
		}
	}
	snaps, err := st.ListBackupSnapshots(ctx, "alice")
	if err != nil {
		t.Fatalf("ListBackupSnapshots: %v", err)
	}
	if len(snaps) != 3 {
		t.Fatalf("ListBackupSnapshots len = %d, want 3", len(snaps))
	}
	if snaps[0].VerifiedAt == nil || !snaps[0].VerifiedAt.Equal(verifiedAt) {
		t.Fatalf("snap[0].VerifiedAt = %v, want %v", snaps[0].VerifiedAt, verifiedAt)
	}
	if snaps[1].VerifiedAt != nil {
		t.Fatalf("snap[1].VerifiedAt = %v, want nil", snaps[1].VerifiedAt)
	}

	// Revocations: expired vs active, with and without sandbox_id.
	if err := st.AddRevocation(ctx, Revocation{
		ID:        "rev-expired",
		Sub:       testAlicePrincipal,
		SandboxID: "alice",
		ExpiresAt: baseTime.Add(-1 * time.Second),
		Reason:    "old revocation",
	}); err != nil {
		t.Fatalf("AddRevocation expired: %v", err)
	}
	if err := st.AddRevocation(ctx, Revocation{
		ID:        "rev-active-sandbox",
		Sub:       testAlicePrincipal,
		SandboxID: "alice",
		ExpiresAt: baseTime.Add(5 * time.Minute),
		Reason:    "grant removed",
	}); err != nil {
		t.Fatalf("AddRevocation active sandbox: %v", err)
	}
	if err := st.AddRevocation(ctx, Revocation{
		ID:        "rev-active-principal",
		Sub:       testBobPrincipal,
		ExpiresAt: baseTime.Add(10 * time.Minute),
		Reason:    "account disabled",
	}); err != nil {
		t.Fatalf("AddRevocation active principal: %v", err)
	}

	active, err := st.ListActiveRevocations(ctx, baseTime)
	if err != nil {
		t.Fatalf("ListActiveRevocations: %v", err)
	}
	if len(active) != 2 {
		t.Fatalf("active revocations len = %d, want 2 (%+v)", len(active), active)
	}
	if active[0].ID != "rev-active-sandbox" || active[1].ID != "rev-active-principal" {
		t.Fatalf("unexpected active revocations order/content: %+v", active)
	}
}

func TestAuditEventsAppendOnlyAndSecretScrubbing(t *testing.T) {
	fixedNow := time.Date(2026, 12, 26, 5, 15, 30, 0, time.UTC)
	st, _ := openTestStore(t, WithClock(func() time.Time { return fixedNow }))
	ctx := context.Background()

	if _, err := st.EnsurePrincipal(ctx, testAlicePrincipal, "alice"); err != nil {
		t.Fatalf("EnsurePrincipal alice: %v", err)
	}
	if err := st.CreateBench(ctx, Bench{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		Track:          "guest",
		WorkspaceName:  "guest-alice",
		Port:           18473,
		Phase:          "Ready",
	}); err != nil {
		t.Fatalf("CreateBench alice: %v", err)
	}

	secrets := []string{
		"super-secret-hmac-value",
		"router-secret-999",
		"memory-secret-888",
		"bearer-secret-token-xyz",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.signature123456",
		"acai1-payload.acai1-hmac-sig",
		"ari1-payload.ari1-ed25519-sig",
		"hrt1-payload.hrt1-cookie-sig",
		"PRIVATE-KEY-BODY-12345",
	}

	seq, err := st.AppendAuditEvent(ctx, AuditEvent{
		Actor:     testAlicePrincipal,
		Action:    "bench.sso.verify",
		SandboxID: "alice",
		Outcome:   "denied",
		Detail: map[string]any{
			"principal_id":             testAlicePrincipal,
			"hmac_key":                 secrets[0],
			"router_key":               secrets[1],
			"memory_key":               secrets[2],
			"authorization":            "Bearer " + secrets[3],
			"x-anvil-connect-identity": "acai1." + secrets[5],
			"nested": map[string]any{
				"token":  secrets[4],
				"cookie": "__Host-roam-target=hrt1." + secrets[7],
				"pem":    "-----BEGIN PRIVATE KEY-----\n" + secrets[8] + "\n-----END PRIVATE KEY-----",
			},
			"message": "rejected Bearer " + secrets[3] +
				" acai1." + secrets[5] +
				" ari1." + secrets[6] +
				" hrt1." + secrets[7] +
				" jwt=" + secrets[4],
		},
	})
	if err != nil {
		t.Fatalf("AppendAuditEvent: %v", err)
	}
	if seq != 1 {
		t.Fatalf("audit seq = %d, want 1", seq)
	}

	// Verify stored timestamp ends with Z and detail_json has zero raw secrets while preserving principal_id.
	var storedAt, storedDetail string
	if err := st.DB().QueryRowContext(ctx,
		`SELECT at, detail_json FROM audit_events WHERE seq = ?`, seq,
	).Scan(&storedAt, &storedDetail); err != nil {
		t.Fatalf("select audit event: %v", err)
	}
	if !strings.HasSuffix(storedAt, "Z") {
		t.Fatalf("stored audit timestamp %q does not end with Z", storedAt)
	}
	if !strings.Contains(storedDetail, testAlicePrincipal) {
		t.Fatalf("canonical principal_id was unexpectedly scrubbed from %s", storedDetail)
	}
	for _, secret := range secrets {
		if strings.Contains(storedDetail, secret) {
			t.Fatalf("secret %q leaked into audit detail_json: %s", secret, storedDetail)
		}
	}
	if !strings.Contains(storedDetail, redactedValue) {
		t.Fatalf("expected %q placeholder in scrubbed detail_json: %s", redactedValue, storedDetail)
	}

	// Verify append-only enforcement: UPDATE and DELETE must both fail closed without mutating rows.
	if _, err := st.DB().ExecContext(ctx, `UPDATE audit_events SET outcome = 'tampered' WHERE seq = ?`, seq); err == nil {
		t.Fatal("UPDATE on audit_events succeeded, want append-only trigger error")
	}
	if _, err := st.DB().ExecContext(ctx, `DELETE FROM audit_events WHERE seq = ?`, seq); err == nil {
		t.Fatal("DELETE on audit_events succeeded, want append-only trigger error")
	}

	events, err := st.ListAuditEvents(ctx, 10)
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	if len(events) != 1 || events[0].Outcome != "denied" || events[0].Actor != testAlicePrincipal {
		t.Fatalf("audit_events mutated or corrupted after rejected UPDATE/DELETE: %+v", events)
	}
}

func TestOwnersMirrorAtomicAndSymlinkSafe(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()

	if _, err := st.EnsurePrincipal(ctx, testAlicePrincipal, "alice"); err != nil {
		t.Fatalf("EnsurePrincipal alice: %v", err)
	}
	if _, err := st.EnsurePrincipal(ctx, testBobPrincipal, "bob"); err != nil {
		t.Fatalf("EnsurePrincipal bob: %v", err)
	}
	if err := st.CreateBench(ctx, Bench{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		Track:          "guest",
		WorkspaceName:  "guest-alice",
		Port:           18473,
		Phase:          "Ready",
	}); err != nil {
		t.Fatalf("CreateBench alice: %v", err)
	}
	if err := st.CreateBench(ctx, Bench{
		SandboxID:      "bob",
		OwnerPrincipal: testBobPrincipal,
		Track:          "guest",
		WorkspaceName:  "guest-bob",
		Port:           18474,
		Phase:          "Ready",
	}); err != nil {
		t.Fatalf("CreateBench bob: %v", err)
	}

	mirrorDir := filepath.Join(t.TempDir(), "owners-state")
	mirrorPath := filepath.Join(mirrorDir, "owners.json")
	if err := st.SyncOwnersMirror(ctx, mirrorPath); err != nil {
		t.Fatalf("SyncOwnersMirror: %v", err)
	}

	info, err := os.Lstat(mirrorPath)
	if err != nil {
		t.Fatalf("lstat owners.json: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("owners.json mode = %#o, want 0600", perm)
	}

	// Ensure no stray temp files remain in mirrorDir (only owners.json and its 0600 flock sidecar).
	entries, err := os.ReadDir(mirrorDir)
	if err != nil {
		t.Fatalf("readdir mirrorDir: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 2 || names[0] != ".owners.json.lock" || names[1] != "owners.json" {
		t.Fatalf("unexpected files in mirrorDir: %v", names)
	}
	lockInfo, err := os.Lstat(filepath.Join(mirrorDir, ".owners.json.lock"))
	if err != nil {
		t.Fatalf("lstat owners lock: %v", err)
	}
	if perm := lockInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("owners lock mode = %#o, want 0600", perm)
	}

	mirror, err := ReadOwnersMirror(mirrorPath)
	if err != nil {
		t.Fatalf("ReadOwnersMirror: %v", err)
	}
	if mirror.Schema != OwnersMirrorSchema {
		t.Fatalf("owners mirror schema = %q, want %q", mirror.Schema, OwnersMirrorSchema)
	}
	if mirror.Owners["alice"] != testAlicePrincipal || mirror.Owners["bob"] != testBobPrincipal {
		t.Fatalf("unexpected owners map: %+v", mirror.Owners)
	}

	// Symlink target must be rejected without touching the symlink target file.
	victimPath := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(victimPath, []byte("untouched"), 0o600); err != nil {
		t.Fatalf("write victim file: %v", err)
	}
	symlinkMirror := filepath.Join(t.TempDir(), "owners-link.json")
	if err := os.Symlink(victimPath, symlinkMirror); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if err := WriteOwnersMirror(symlinkMirror, mirror.Owners); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("WriteOwnersMirror on symlink err = %v, want ErrSymlinkPath", err)
	}
	victimData, err := os.ReadFile(victimPath)
	if err != nil {
		t.Fatalf("read victim file: %v", err)
	}
	if string(victimData) != "untouched" {
		t.Fatalf("symlink victim was modified: %q", string(victimData))
	}

	// Symlinked parent directory must also be rejected.
	realDir := t.TempDir()
	symlinkDir := filepath.Join(t.TempDir(), "dir-link")
	if err := os.Symlink(realDir, symlinkDir); err != nil {
		t.Fatalf("create dir symlink: %v", err)
	}
	if err := WriteOwnersMirror(filepath.Join(symlinkDir, "owners.json"), mirror.Owners); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("WriteOwnersMirror in symlink dir err = %v, want ErrSymlinkPath", err)
	}
}

func TestOpenRejectsSymlinks(t *testing.T) {
	// Case 1: Symlinked DB directory.
	realDir := t.TempDir()
	linkDir := filepath.Join(t.TempDir(), "state-link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if st, err := Open(filepath.Join(linkDir, "control.db")); !errors.Is(err, ErrSymlinkPath) {
		if st != nil {
			_ = st.Close()
		}
		t.Fatalf("Open in symlinked dir err = %v, want ErrSymlinkPath", err)
	}

	// Case 2: Nested path beneath a symlinked ancestor directory.
	nestedReal := filepath.Join(realDir, "nested")
	if err := os.MkdirAll(nestedReal, 0o700); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}
	if st, err := Open(filepath.Join(linkDir, "nested", "control.db")); !errors.Is(err, ErrSymlinkPath) {
		if st != nil {
			_ = st.Close()
		}
		t.Fatalf("Open under symlinked ancestor err = %v, want ErrSymlinkPath", err)
	}

	// Case 3: Symlinked DB file.
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.db")
	if err := os.WriteFile(realFile, nil, 0o600); err != nil {
		t.Fatalf("create real file: %v", err)
	}
	linkFile := filepath.Join(dir, "control.db")
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	if st, err := Open(linkFile); !errors.Is(err, ErrSymlinkPath) {
		if st != nil {
			_ = st.Close()
		}
		t.Fatalf("Open on symlinked db file err = %v, want ErrSymlinkPath", err)
	}

	// Case 4: Symlinked WAL sidecar.
	walDir := filepath.Join(t.TempDir(), "wal-sidecar")
	if err := os.MkdirAll(walDir, 0o700); err != nil {
		t.Fatalf("mkdir walDir: %v", err)
	}
	walDB := filepath.Join(walDir, "control.db")
	walVictim := filepath.Join(t.TempDir(), "wal-victim")
	if err := os.WriteFile(walVictim, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write walVictim: %v", err)
	}
	if err := os.Symlink(walVictim, walDB+"-wal"); err != nil {
		t.Fatalf("symlink wal sidecar: %v", err)
	}
	if st, err := Open(walDB); !errors.Is(err, ErrSymlinkPath) {
		if st != nil {
			_ = st.Close()
		}
		t.Fatalf("Open with symlinked -wal err = %v, want ErrSymlinkPath", err)
	}
}

func TestOpenRejectsUnsafeWALMountsFailClosed(t *testing.T) {
	unsafeTypes := []string{"virtiofs", "nfs", "nfs4", "cifs", "smb3", "9p", "9p2000"}
	for _, fsType := range unsafeTypes {
		t.Run(fsType, func(t *testing.T) {
			parent := t.TempDir()
			newStateDir := filepath.Join(parent, "never-created")
			dbPath := filepath.Join(newStateDir, "control.db")

			st, err := Open(dbPath, WithMountDetector(func(string) (string, error) {
				return fsType, nil
			}))
			if st != nil {
				_ = st.Close()
			}
			if !errors.Is(err, ErrUnsafeWALMount) {
				t.Fatalf("Open on %q err = %v, want ErrUnsafeWALMount", fsType, err)
			}
			// Must fail closed BEFORE creating the state dir or DB file.
			if _, statErr := os.Lstat(newStateDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("state dir %q was created despite unsafe mount %q (statErr=%v)", newStateDir, fsType, statErr)
			}
		})
	}

	// Detector errors must also fail closed.
	t.Run("detector-error", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "fail-closed", "control.db")
		st, err := Open(dbPath, WithMountDetector(func(string) (string, error) {
			return "", errors.New("mountinfo unreadable")
		}))
		if st != nil {
			_ = st.Close()
		}
		if !errors.Is(err, ErrUnsafeWALMount) {
			t.Fatalf("Open with failing mount detector err = %v, want ErrUnsafeWALMount", err)
		}
	})

	// Attempting to open an existing DB on an unsafe mount must fail closed without mutating existing rows.
	t.Run("existing-db-unmodified", func(t *testing.T) {
		st, dbPath := openTestStore(t)
		ctx := context.Background()
		if _, err := st.EnsurePrincipal(ctx, testAlicePrincipal, "alice"); err != nil {
			t.Fatalf("EnsurePrincipal: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		if stBad, err := Open(dbPath, WithMountDetector(func(string) (string, error) {
			return "nfs4", nil
		})); !errors.Is(err, ErrUnsafeWALMount) {
			if stBad != nil {
				_ = stBad.Close()
			}
			t.Fatalf("re-open on nfs4 err = %v, want ErrUnsafeWALMount", err)
		}

		// Verify existing row is still intact when reopened on a safe local filesystem.
		stGood, err := Open(dbPath)
		if err != nil {
			t.Fatalf("re-open on local fs: %v", err)
		}
		defer func() { _ = stGood.Close() }()
		p, err := stGood.GetPrincipal(ctx, testAlicePrincipal)
		if err != nil || p.Username != "alice" {
			t.Fatalf("existing principal missing or mutated after rejected unsafe-mount open: (%+v, %v)", p, err)
		}
	})
}

func TestMountinfoParserAndStatfsMagic(t *testing.T) {
	sample := strings.Join([]string{
		`22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw`,
		`45 22 0:40 / /var/lib/anvil-bench rw,relatime shared:2 - nfs4 100.64.0.10:/exports/bench rw`,
		`46 45 8:2 / /var/lib/anvil-bench/state rw,relatime shared:3 - xfs /dev/sdb1 rw`,
		`47 22 0:41 / /mnt/shared\040vm rw,relatime shared:4 - virtiofs hostshare rw`,
		`48 22 0:42 / /mnt/overmount rw,relatime shared:5 - ext4 /dev/sdc1 rw`,
		`49 48 0:43 / /mnt/overmount rw,relatime shared:6 - cifs //100.64.0.10/share rw`,
	}, "\n")

	tests := []struct {
		target string
		want   string
	}{
		{target: "/etc/anvil-bench", want: "ext4"},
		{target: "/var/lib/anvil-bench/other", want: "nfs4"},
		{target: "/var/lib/anvil-bench/state/control.db", want: "xfs"},
		{target: "/mnt/shared vm/control.db", want: "virtiofs"},
		{target: "/mnt/overmount/control.db", want: "cifs"},
	}

	for _, tc := range tests {
		got, found, err := findMountTypeInMountinfo(strings.NewReader(sample), tc.target)
		if err != nil || !found {
			t.Fatalf("findMountTypeInMountinfo(%q) = (%q, %v, %v), want found", tc.target, got, found, err)
		}
		if got != tc.want {
			t.Fatalf("findMountTypeInMountinfo(%q) = %q, want %q", tc.target, got, tc.want)
		}
	}

	for _, tc := range []struct {
		magic int64
		want  string
	}{
		{fsMagicNFS, "nfs"},
		{fsMagicCIFS, "cifs"},
		{fsMagicSMB2, "smb3"},
		{fsMagic9P, "9p"},
	} {
		got, unsafe := unsafeStatfsMagicType(tc.magic)
		if !unsafe || got != tc.want {
			t.Fatalf("unsafeStatfsMagicType(%#x) = (%q, %v), want (%q, true)", tc.magic, got, unsafe, tc.want)
		}
	}

	// Verify real DetectMountType works on t.TempDir() and returns a non-empty local fs type.
	fsType, err := DetectMountType(t.TempDir())
	if err != nil {
		t.Fatalf("DetectMountType(t.TempDir()): %v", err)
	}
	if fsType == "" || IsUnsafeWALMountType(fsType) {
		t.Fatalf("unexpected local temp mount type %q", fsType)
	}
}

func TestForeignKeyEnforcementAndEdgeCases(t *testing.T) {
	ctx := context.Background()

	// Open works cleanly when path contains spaces (proper file: URI escaping).
	spaceDir := filepath.Join(t.TempDir(), "state dir with spaces")
	spaceDB := filepath.Join(spaceDir, "control.db")
	st, err := Open(spaceDB)
	if err != nil {
		t.Fatalf("Open(%q): %v", spaceDB, err)
	}
	defer func() { _ = st.Close() }()

	// FK rejections across all child tables.
	if err := st.CreateBench(ctx, Bench{
		SandboxID:      "orphan-bench",
		OwnerPrincipal: testAlicePrincipal,
		Track:          "guest",
		WorkspaceName:  "guest-orphan",
		Port:           18473,
		Phase:          "Ready",
	}); err == nil {
		t.Fatal("CreateBench with unknown owner_principal succeeded, want FK error")
	}

	if err := st.RecordVolumeReceipt(ctx, VolumeReceipt{
		SandboxID:      "missing-bench",
		VolumeName:     "vol-missing",
		FSUUID:         "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		ImagePath:      "/var/lib/anvil-bench/volumes/missing.ext4",
		MountTarget:    "/sandbox/data",
		OwnerPrincipal: testAlicePrincipal,
	}); err == nil {
		t.Fatal("RecordVolumeReceipt with missing bench succeeded, want FK error")
	}

	if err := st.RecordBackupSnapshot(ctx, BackupSnapshot{
		SnapshotID: "snap-missing",
		SandboxID:  "missing-bench",
		Method:     "restic",
		SizeBytes:  100,
		Checksum:   "sha256:abc",
		Status:     "ok",
	}); err == nil {
		t.Fatal("RecordBackupSnapshot with missing bench succeeded, want FK error")
	}

	if err := st.AddRevocation(ctx, Revocation{
		ID:        "rev-missing-sub",
		Sub:       testAlicePrincipal,
		ExpiresAt: time.Now().UTC().Add(time.Minute),
		Reason:    "unknown principal",
	}); err == nil {
		t.Fatal("AddRevocation with missing sub succeeded, want FK error")
	}

	// Schema v2: audit_events.sandbox_id has no foreign key, so events targeting
	// nonexistent sandboxes must persist.
	if _, err := st.AppendAuditEvent(ctx, AuditEvent{
		Actor:     "operator",
		Action:    "bench.check",
		SandboxID: "missing-bench",
		Outcome:   "ok",
	}); err != nil {
		t.Fatalf("AppendAuditEvent with missing sandbox_id: %v, want success (no FK)", err)
	}

	// Setup valid principal + bench + volume receipt to verify ON DELETE RESTRICT and volume immutability.
	if _, err := st.EnsurePrincipal(ctx, testAlicePrincipal, "alice"); err != nil {
		t.Fatalf("EnsurePrincipal alice: %v", err)
	}
	if _, err := st.EnsurePrincipal(ctx, testBobPrincipal, "bob"); err != nil {
		t.Fatalf("EnsurePrincipal bob: %v", err)
	}
	if err := st.CreateBench(ctx, Bench{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		Track:          "guest",
		WorkspaceName:  "guest-alice",
		Port:           18473,
		Phase:          "Ready",
	}); err != nil {
		t.Fatalf("CreateBench alice: %v", err)
	}
	if err := st.RecordVolumeReceipt(ctx, VolumeReceipt{
		SandboxID:      "alice",
		VolumeName:     "vol-alice",
		FSUUID:         "12345678-1234-1234-1234-1234567890ab",
		ImagePath:      "/var/lib/anvil-bench/volumes/alice.ext4",
		MountTarget:    "/sandbox/data",
		OwnerPrincipal: testAlicePrincipal,
	}); err != nil {
		t.Fatalf("RecordVolumeReceipt alice: %v", err)
	}

	// ON DELETE RESTRICT protects referenced principals and benches.
	if _, err := st.DB().ExecContext(ctx, `DELETE FROM principals WHERE principal_id = ?`, testAlicePrincipal); err == nil {
		t.Fatal("DELETE referenced principal succeeded, want FK RESTRICT error")
	}
	if _, err := st.DB().ExecContext(ctx, `DELETE FROM benches WHERE sandbox_id = ?`, "alice"); err == nil {
		t.Fatal("DELETE referenced bench succeeded, want FK RESTRICT error")
	}

	// volume_receipts ownership and fs_uuid are immutable.
	if _, err := st.DB().ExecContext(ctx, `UPDATE volume_receipts SET owner_principal = ? WHERE sandbox_id = ?`, testBobPrincipal, "alice"); err == nil {
		t.Fatal("UPDATE volume_receipts.owner_principal succeeded, want trigger error")
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE volume_receipts SET fs_uuid = 'other-uuid' WHERE sandbox_id = ?`, "alice"); err == nil {
		t.Fatal("UPDATE volume_receipts.fs_uuid succeeded, want trigger error")
	}

	// Raw DetailJSON scrubbing and invalid JSON rejection.
	if _, err := st.AppendAuditEvent(ctx, AuditEvent{
		Actor:      "operator",
		Action:     "raw.detail",
		Outcome:    "ok",
		DetailJSON: `{not valid json`,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid DetailJSON err = %v, want ErrInvalidInput", err)
	}
	seq, err := st.AppendAuditEvent(ctx, AuditEvent{
		Actor:      "operator",
		Action:     "raw.detail",
		Outcome:    "ok",
		DetailJSON: `{"api_key":"secret-raw-1","note":"saw acai1.rawpayload.rawsig and key=inline-secret-2"}`,
	})
	if err != nil {
		t.Fatalf("AppendAuditEvent raw DetailJSON: %v", err)
	}
	var detail string
	if err := st.DB().QueryRowContext(ctx, `SELECT detail_json FROM audit_events WHERE seq = ?`, seq).Scan(&detail); err != nil {
		t.Fatalf("select raw detail_json: %v", err)
	}
	for _, leak := range []string{"secret-raw-1", "rawpayload", "rawsig", "inline-secret-2"} {
		if strings.Contains(detail, leak) {
			t.Fatalf("raw DetailJSON leaked %q: %s", leak, detail)
		}
	}

	// Atomic update of existing owners.json preserves 0600 and updates content cleanly.
	mirrorPath := filepath.Join(t.TempDir(), "owners.json")
	if err := WriteOwnersMirror(mirrorPath, map[string]string{"alice": testAlicePrincipal}); err != nil {
		t.Fatalf("initial WriteOwnersMirror: %v", err)
	}
	if err := WriteOwnersMirror(mirrorPath, map[string]string{
		"alice": testAlicePrincipal,
		"bob":   testBobPrincipal,
	}); err != nil {
		t.Fatalf("update WriteOwnersMirror: %v", err)
	}
	mirror, err := ReadOwnersMirror(mirrorPath)
	if err != nil {
		t.Fatalf("ReadOwnersMirror after update: %v", err)
	}
	if len(mirror.Owners) != 2 || mirror.Owners["bob"] != testBobPrincipal {
		t.Fatalf("unexpected updated owners mirror: %+v", mirror)
	}
	info, err := os.Lstat(mirrorPath)
	if err != nil {
		t.Fatalf("lstat updated owners.json: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("updated owners.json mode = %#o, want 0600", perm)
	}
}

func TestReviewRegressionF1ThroughF6AndF11(t *testing.T) {
	ctx := context.Background()

	// F1: user_version downgrade guard fails closed if DB version > SchemaVersion without mutating user_version.
	t.Run("F1-schema-downgrade-guard", func(t *testing.T) {
		st, dbPath := openTestStore(t)
		if _, err := st.DB().ExecContext(ctx, "PRAGMA user_version = 99"); err != nil {
			t.Fatalf("set user_version=99: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}

		if stBad, err := Open(dbPath); err == nil {
			_ = stBad.Close()
			t.Fatal("Open on newer user_version=99 succeeded, want downgrade error")
		} else if !strings.Contains(err.Error(), "refusing downgrade") {
			t.Fatalf("Open on user_version=99 err = %v, want downgrade message", err)
		}

		// Verify user_version was not overwritten back to SchemaVersion.
		// Reset back to SchemaVersion using a raw check on a new file? Better: verify via sqlite directly.
		// We can re-open via sql.Open("sqlite", ...) or verify another Open still sees 99.
		if stBad2, err := Open(dbPath); err == nil || !strings.Contains(err.Error(), "version 99") {
			if stBad2 != nil {
				_ = stBad2.Close()
			}
			t.Fatalf("expected persisted user_version 99 after failed open, got err=%v", err)
		}
	})

	// F2 & F11: quoted inline secrets, embedded JSON, multi-cookie, non-Bearer Auth, map keys, and Action scrubbing.
	t.Run("F2-F11-extended-secret-scrubbing", func(t *testing.T) {
		st, _ := openTestStore(t)
		leaks := []string{
			"quoted-tok-1",
			"single-quoted-sec-2",
			"embedded-json-key-3",
			"digest-resp-deadbeef",
			"sid-cookie-4",
			"second-cookie-5",
			"set-cookie-val-6",
			"map-key-secret-7",
			"action-secret-8",
		}

		seq, err := st.AppendAuditEvent(ctx, AuditEvent{
			Actor:   testAlicePrincipal,
			Action:  "auth.verify token=" + leaks[8],
			Outcome: "denied",
			Detail: map[string]any{
				"token=" + leaks[7]: "value",
				"quoted":            `token="` + leaks[0] + `" secret='` + leaks[1] + `'`,
				"embedded_json":     `{"api_key":"` + leaks[2] + `","ok":true}`,
				"digest_header":     `Authorization: Digest username="alice", response="` + leaks[3] + `"`,
				"req_header_log":    `Cookie: sid=` + leaks[4] + `; prefs=` + leaks[5],
				"resp_header_log":   `Set-Cookie: session=` + leaks[6] + `; HttpOnly; Secure`,
			},
		})
		if err != nil {
			t.Fatalf("AppendAuditEvent: %v", err)
		}

		var storedAction, storedDetail string
		if err := st.DB().QueryRowContext(ctx, `SELECT action, detail_json FROM audit_events WHERE seq = ?`, seq).Scan(&storedAction, &storedDetail); err != nil {
			t.Fatalf("select audit event: %v", err)
		}
		if strings.Contains(storedAction, leaks[8]) {
			t.Fatalf("action leaked secret: %q", storedAction)
		}
		for _, leak := range leaks {
			if strings.Contains(storedDetail, leak) {
				t.Fatalf("detail_json leaked %q: %s", leak, storedDetail)
			}
		}
		events, err := st.ListAuditEvents(ctx, 10)
		if err != nil || len(events) != 1 {
			t.Fatalf("ListAuditEvents: (%+v, %v)", events, err)
		}
		if emb, ok := events[0].Detail["embedded_json"].(string); !ok || !strings.Contains(emb, `"ok":true`) {
			t.Fatalf("non-secret embedded JSON field was unexpectedly dropped: %q", emb)
		}
		if reqLog, ok := events[0].Detail["req_header_log"].(string); !ok || reqLog != "Cookie: [REDACTED]" {
			t.Fatalf("req_header_log = %q, want %q", reqLog, "Cookie: [REDACTED]")
		}
		if respLog, ok := events[0].Detail["resp_header_log"].(string); !ok || respLog != "Set-Cookie: [REDACTED]" {
			t.Fatalf("resp_header_log = %q, want %q", respLog, "Set-Cookie: [REDACTED]")
		}
	})

	// F3: 64-bit integer precision preserved via json.Number, non-object/trailing DetailJSON rejected, ListAuditEvents surfaces bad JSON.
	t.Run("F3-json-number-and-strict-object", func(t *testing.T) {
		st, _ := openTestStore(t)

		const exactInt64 int64 = 9007199254740993 // 2^53 + 1 (loses precision in float64)
		seq, err := st.AppendAuditEvent(ctx, AuditEvent{
			Actor:   "operator",
			Action:  "volume.quota",
			Outcome: "ok",
			Detail: map[string]any{
				"exact_id": exactInt64,
			},
		})
		if err != nil {
			t.Fatalf("AppendAuditEvent exact int64: %v", err)
		}

		events, err := st.ListAuditEvents(ctx, 10)
		if err != nil {
			t.Fatalf("ListAuditEvents: %v", err)
		}
		if len(events) != 1 || events[0].Seq != seq {
			t.Fatalf("unexpected events: %+v", events)
		}
		num, ok := events[0].Detail["exact_id"].(json.Number)
		if !ok || num.String() != "9007199254740993" {
			t.Fatalf("exact_id = %#v (%T), want json.Number(\"9007199254740993\")", events[0].Detail["exact_id"], events[0].Detail["exact_id"])
		}

		// Reject non-object JSON and trailing tokens.
		for _, badJSON := range []string{`[1,2,3]`, `"just-a-string"`, `null`, `{"a":1}{"b":2}`} {
			if _, err := st.AppendAuditEvent(ctx, AuditEvent{
				Actor:      "operator",
				Action:     "bad.detail",
				Outcome:    "ok",
				DetailJSON: badJSON,
			}); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("DetailJSON=%s err = %v, want ErrInvalidInput", badJSON, err)
			}
		}

		// Surface non-object detail_json already in DB on ListAuditEvents (instead of silently swallowing).
		if _, err := st.DB().ExecContext(ctx, `
			INSERT INTO audit_events (at, actor, action, outcome, detail_json)
			VALUES ('2026-12-26T05:00:00Z', 'operator', 'legacy.array', 'ok', '[1,2,3]')
		`); err != nil {
			t.Fatalf("insert raw array detail_json: %v", err)
		}
		if _, err := st.ListAuditEvents(ctx, 10); err == nil {
			t.Fatal("ListAuditEvents with non-object detail_json succeeded, want decode error")
		}
	})

	// F4: ReadOwnersMirror rejects FIFOs without hanging.
	t.Run("F4-read-owners-mirror-rejects-fifo", func(t *testing.T) {
		fifoPath := filepath.Join(t.TempDir(), "owners.fifo")
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		if _, err := ReadOwnersMirror(fifoPath); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("ReadOwnersMirror(fifo) err = %v, want ErrInvalidPath", err)
		}
		if err := WriteOwnersMirror(fifoPath, map[string]string{"alice": testAlicePrincipal}); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("WriteOwnersMirror(fifo) err = %v, want ErrInvalidPath", err)
		}
	})

	// F5: ReadOwnersMirror rejects trailing JSON tokens, untrimmed/>64-char sandbox_id with ErrInvalidInput, and invalid principal with ErrInvalidPrincipal.
	t.Run("F5-read-owners-mirror-strict-validation", func(t *testing.T) {
		dir := t.TempDir()

		trailingPath := filepath.Join(dir, "trailing.json")
		trailingContent := `{"schema":"anvil-bench-owners/v1","owners":{"alice":"` + testAlicePrincipal + `"}}{"extra":1}`
		if err := os.WriteFile(trailingPath, []byte(trailingContent), 0o600); err != nil {
			t.Fatalf("write trailing.json: %v", err)
		}
		if _, err := ReadOwnersMirror(trailingPath); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ReadOwnersMirror trailing err = %v, want ErrInvalidInput", err)
		}

		untrimmedPath := filepath.Join(dir, "untrimmed.json")
		untrimmedContent := `{"schema":"anvil-bench-owners/v1","owners":{" alice ":"` + testAlicePrincipal + `"}}`
		if err := os.WriteFile(untrimmedPath, []byte(untrimmedContent), 0o600); err != nil {
			t.Fatalf("write untrimmed.json: %v", err)
		}
		if _, err := ReadOwnersMirror(untrimmedPath); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ReadOwnersMirror untrimmed sandbox_id err = %v, want ErrInvalidInput", err)
		}

		longID := strings.Repeat("a", 65)
		longPath := filepath.Join(dir, "long.json")
		longContent := `{"schema":"anvil-bench-owners/v1","owners":{"` + longID + `":"` + testAlicePrincipal + `"}}`
		if err := os.WriteFile(longPath, []byte(longContent), 0o600); err != nil {
			t.Fatalf("write long.json: %v", err)
		}
		if _, err := ReadOwnersMirror(longPath); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ReadOwnersMirror >64 sandbox_id err = %v, want ErrInvalidInput", err)
		}

		badPrincipalPath := filepath.Join(dir, "bad-principal.json")
		badPrincipalContent := `{"schema":"anvil-bench-owners/v1","owners":{"alice":"human:bad"}}`
		if err := os.WriteFile(badPrincipalPath, []byte(badPrincipalContent), 0o600); err != nil {
			t.Fatalf("write bad-principal.json: %v", err)
		}
		if _, err := ReadOwnersMirror(badPrincipalPath); !errors.Is(err, ErrInvalidPrincipal) {
			t.Fatalf("ReadOwnersMirror invalid principal err = %v, want ErrInvalidPrincipal", err)
		}
	})

	// F6: WriteOwnersMirror rejects untrimmed keys preventing silent collision overwrites.
	t.Run("F6-write-owners-mirror-untrimmed-key-rejection", func(t *testing.T) {
		mirrorPath := filepath.Join(t.TempDir(), "owners.json")
		err := WriteOwnersMirror(mirrorPath, map[string]string{
			"alice":   testAlicePrincipal,
			" alice ": testBobPrincipal,
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("WriteOwnersMirror untrimmed key collision err = %v, want ErrInvalidInput", err)
		}
		if _, statErr := os.Lstat(mirrorPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("owners.json should not be created on rejected write, statErr=%v", statErr)
		}
	})

	// Round 2 F1 & F2: trailing headers on same line after quoted header, escaped quotes in escaped JSON,
	// and underscore-prefixed credential names without false-positive on "monkey=".
	t.Run("R2-F1-F2-trailing-headers-escaped-json-and-compound-keys", func(t *testing.T) {
		st, _ := openTestStore(t)
		leaks := []string{
			"r2-auth-val-1",
			"r2-cookie-sid-2",
			"r2-cookie-prefs-3",
			"r2-escaped-quote-partA",
			"r2-escaped-quote-partB",
			"r2-escaped-bslash-val",
			"r2-access-tok-4",
			"r2-provider-key-5",
			"r2-db-pass-6",
			"r2-custom-key-7",
		}

		seq, err := st.AppendAuditEvent(ctx, AuditEvent{
			Actor:   testAlicePrincipal,
			Action:  "audit.r2.scrub",
			Outcome: "ok",
			Detail: map[string]any{
				"same_line_headers": `authorization="Bearer ` + leaks[0] + `" Cookie: sid=` + leaks[1] + `; prefs=` + leaks[2],
				"escaped_json_q":    `{\"api_key\":\"` + leaks[3] + `\\\"` + leaks[4] + `\",\"ok\":true}`,
				"escaped_json_bs":   `{\"api_key\":\"` + leaks[5] + `\\\\\",\"ok\":true}`,
				"compound_keys": `access_token="` + leaks[6] + `" PROVIDER_API_KEY="` + leaks[7] +
					`" db_password=` + leaks[8] + ` custom_api_key=` + leaks[9] + ` monkey=banana`,
			},
		})
		if err != nil {
			t.Fatalf("AppendAuditEvent r2: %v", err)
		}

		var storedDetail string
		if err := st.DB().QueryRowContext(ctx, `SELECT detail_json FROM audit_events WHERE seq = ?`, seq).Scan(&storedDetail); err != nil {
			t.Fatalf("select detail_json: %v", err)
		}
		for _, leak := range leaks {
			if strings.Contains(storedDetail, leak) {
				t.Fatalf("r2 detail_json leaked %q: %s", leak, storedDetail)
			}
		}

		events, err := st.ListAuditEvents(ctx, 10)
		if err != nil || len(events) != 1 {
			t.Fatalf("ListAuditEvents: (%+v, %v)", events, err)
		}
		sameLine, _ := events[0].Detail["same_line_headers"].(string)
		if sameLine != `authorization="[REDACTED]" Cookie: [REDACTED]` {
			t.Fatalf("same_line_headers = %q, want %q", sameLine, `authorization="[REDACTED]" Cookie: [REDACTED]`)
		}
		escapedQ, _ := events[0].Detail["escaped_json_q"].(string)
		if escapedQ != `{\"api_key\":\"[REDACTED]\",\"ok\":true}` {
			t.Fatalf("escaped_json_q = %q, want %q", escapedQ, `{\"api_key\":\"[REDACTED]\",\"ok\":true}`)
		}
		escapedBS, _ := events[0].Detail["escaped_json_bs"].(string)
		if escapedBS != `{\"api_key\":\"[REDACTED]\",\"ok\":true}` {
			t.Fatalf("escaped_json_bs = %q, want %q", escapedBS, `{\"api_key\":\"[REDACTED]\",\"ok\":true}`)
		}
		compound, _ := events[0].Detail["compound_keys"].(string)
		if !strings.Contains(compound, "monkey=banana") {
			t.Fatalf("non-secret monkey=banana was unexpectedly scrubbed: %q", compound)
		}
	})
}

// ---------------------------------------------------------------------------
// Schema v2, RevocationStore, owners mirror locking, scrubber, and mount tests
// ---------------------------------------------------------------------------

func principalN(n int) string {
	return fmt.Sprintf("human:%064x", n)
}

func TestSandboxIDPatternGoAndSQL(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()

	valid := []string{"a", "A", "0", "alice", "alice.dev_x-1", "Bench-01", strings.Repeat("a", 48)}
	invalid := []string{
		"", ".", "..", "-alice", "_alice", ".hidden", strings.Repeat("a", 49),
		"a/b", "a b", "a\\b", "al:ce", "caf\u00e9", "a\x00b", "../etc",
	}
	for _, id := range valid {
		if !IsValidSandboxID(id) {
			t.Fatalf("IsValidSandboxID(%q) = false, want true", id)
		}
	}
	for _, id := range invalid {
		if IsValidSandboxID(id) {
			t.Fatalf("IsValidSandboxID(%q) = true, want false", id)
		}
	}

	for i, id := range valid {
		principal := principalN(1000 + i)
		if _, err := st.EnsurePrincipal(ctx, principal, fmt.Sprintf("user-%d", i)); err != nil {
			t.Fatalf("EnsurePrincipal: %v", err)
		}
		if err := st.CreateBench(ctx, Bench{
			SandboxID:      id,
			OwnerPrincipal: principal,
			Track:          "guest",
			WorkspaceName:  fmt.Sprintf("g-%d", i),
			Port:           18000 + i,
			Phase:          "Ready",
			MemoryBankID:   fmt.Sprintf("bank-%d", i),
		}); err != nil {
			t.Fatalf("CreateBench(%q): %v", id, err)
		}
		got, err := st.GetBench(ctx, id)
		if err != nil || got.MemoryBankID != fmt.Sprintf("bank-%d", i) {
			t.Fatalf("GetBench(%q) = (%+v, %v), want memory_bank_id bank-%d", id, got, err, i)
		}
	}

	if _, err := st.EnsurePrincipal(ctx, testAlicePrincipal, "alice"); err != nil {
		t.Fatalf("EnsurePrincipal alice: %v", err)
	}
	for _, id := range []string{".", "..", "-alice", strings.Repeat("b", 49), "a/b"} {
		if err := st.CreateBench(ctx, Bench{
			SandboxID:      id,
			OwnerPrincipal: testAlicePrincipal,
			Track:          "guest",
			WorkspaceName:  "guest-alice",
			Port:           18473,
			Phase:          "Ready",
		}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("CreateBench(%q) err = %v, want ErrInvalidInput", id, err)
		}
	}
	// The SQL CHECK enforces the same pattern for raw writers.
	for _, id := range []string{".", "..", "-alice", "_alice", strings.Repeat("c", 49), "a/b", "a b", "caf\u00e9"} {
		if _, err := st.DB().ExecContext(ctx, `
			INSERT INTO benches (sandbox_id, owner_principal, track, workspace_name, port, phase, updated_at)
			VALUES (?, ?, 'guest', 'guest-alice', 18473, 'Ready', '2026-12-26T03:00:00Z')
		`, id, testAlicePrincipal); err == nil {
			t.Fatalf("raw INSERT benches sandbox_id=%q succeeded, want CHECK failure", id)
		}
	}
}

func TestSchemaV2TablesAndConstraints(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	db := st.DB()

	alice, err := st.EnsurePrincipal(ctx, testAlicePrincipal, "alice")
	if err != nil {
		t.Fatalf("EnsurePrincipal alice: %v", err)
	}
	if alice.Role != "member" || alice.Email != "" || alice.Protected || alice.PasswordSetupRequested {
		t.Fatalf("unexpected v2 principal defaults: %+v", alice)
	}
	if _, err := st.EnsurePrincipal(ctx, testBobPrincipal, "bob"); err != nil {
		t.Fatalf("EnsurePrincipal bob: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`UPDATE principals SET email = 'alice@example.test', role = 'admin', protected = 1, password_setup_requested = 1 WHERE principal_id = ?`,
		testAlicePrincipal); err != nil {
		t.Fatalf("update principal v2 columns: %v", err)
	}
	alice, err = st.GetPrincipal(ctx, testAlicePrincipal)
	if err != nil || alice.Email != "alice@example.test" || alice.Role != "admin" || !alice.Protected || !alice.PasswordSetupRequested {
		t.Fatalf("GetPrincipal v2 columns = (%+v, %v)", alice, err)
	}
	for _, stmt := range []string{
		`UPDATE principals SET role = 'root' WHERE principal_id = ?`,
		`UPDATE principals SET protected = 2 WHERE principal_id = ?`,
		`UPDATE principals SET email = 'not-an-email' WHERE principal_id = ?`,
		`UPDATE principals SET email = 'ALICE@example.test' WHERE principal_id = ?`, // case-insensitive unique
	} {
		target := testAlicePrincipal
		if strings.Contains(stmt, "ALICE") {
			target = testBobPrincipal
		}
		if _, err := db.ExecContext(ctx, stmt, target); err == nil {
			t.Fatalf("%s succeeded, want constraint failure", stmt)
		}
	}

	if err := st.CreateBench(ctx, Bench{
		SandboxID: "alice", OwnerPrincipal: testAlicePrincipal, Track: "guest",
		WorkspaceName: "guest-alice", Port: 18473, Phase: "Ready",
	}); err != nil {
		t.Fatalf("CreateBench alice: %v", err)
	}

	digest := strings.Repeat("ab", 32)
	// invites store SHA-256 digests only: raw tokens and uppercase/short digests are rejected.
	for _, bad := range []string{"raw-invite-token-value", strings.Repeat("AB", 32), digest[:63]} {
		if _, err := db.ExecContext(ctx, `
			INSERT INTO invites (invite_id, sandbox_id, token_sha256, created_at, expires_at)
			VALUES ('inv-bad', 'alice', ?, '2026-12-26T03:00:00Z', '2026-12-27T03:00:00Z')
		`, bad); err == nil {
			t.Fatalf("invite with token_sha256=%q succeeded, want CHECK failure", bad)
		}
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO invites (invite_id, sandbox_id, token_sha256, label, created_at, expires_at, max_uses)
		VALUES ('inv-1', 'alice', ?, 'pairing', '2026-12-26T03:00:00Z', '2026-12-27T03:00:00Z', 2)
	`, digest); err != nil {
		t.Fatalf("insert valid invite: %v", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE invites SET uses = 3 WHERE invite_id = 'inv-1'`); err == nil {
		t.Fatal("invite uses > max_uses succeeded, want CHECK failure")
	}
	if _, err := db.ExecContext(ctx, `UPDATE invites SET token_sha256 = ? WHERE invite_id = 'inv-1'`, strings.Repeat("cd", 32)); err == nil {
		t.Fatal("invite token_sha256 rebinding succeeded, want trigger failure")
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO invites (invite_id, sandbox_id, token_sha256, created_at, expires_at)
		VALUES ('inv-ghost', 'ghost-bench', ?, '2026-12-26T03:00:00Z', '2026-12-27T03:00:00Z')
	`, strings.Repeat("ef", 32)); err == nil {
		t.Fatal("invite for nonexistent bench succeeded, want FK failure")
	}

	if _, err := db.ExecContext(ctx, `
		INSERT INTO bench_collaborators (sandbox_id, principal_id, redeemed_at)
		VALUES ('alice', ?, '2026-12-26T03:05:00Z')
	`, testBobPrincipal); err != nil {
		t.Fatalf("insert bench collaborator: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO grants (principal_id, service, role, granted_at)
		VALUES (?, 'bench', 'member', '2026-12-26T03:05:00Z')
	`, testBobPrincipal); err != nil {
		t.Fatalf("insert grant: %v", err)
	}

	if _, err := db.ExecContext(ctx, `
		INSERT INTO router_keys (key_id, owner_principal, prefix, key_sha256, allowed_models_json, created_at)
		VALUES ('rk-1', ?, 'ank_ab12', ?, '["llm.primary"]', '2026-12-26T03:00:00Z')
	`, testAlicePrincipal, digest); err != nil {
		t.Fatalf("insert router key: %v", err)
	}
	for _, tc := range []struct{ prefix, sha, models string }{
		{"ank_ab12", "sk-plaintext-router-key", `[]`},
		{"ank_cd34", strings.Repeat("12", 32), `{"model":"x"}`},
		{"a b", strings.Repeat("34", 32), `[]`},
	} {
		if _, err := db.ExecContext(ctx, `
			INSERT INTO router_keys (key_id, owner_principal, prefix, key_sha256, allowed_models_json, created_at)
			VALUES ('rk-bad', ?, ?, ?, ?, '2026-12-26T03:00:00Z')
		`, testAlicePrincipal, tc.prefix, tc.sha, tc.models); err == nil {
			t.Fatalf("router key %+v succeeded, want CHECK failure", tc)
		}
	}

	if _, err := db.ExecContext(ctx, `
		INSERT INTO router_approvals (approval_id, principal_id, requested_models_json, requested_at)
		VALUES ('ra-1', ?, '["llm.primary"]', '2026-12-26T03:00:00Z')
	`, testBobPrincipal); err != nil {
		t.Fatalf("insert router approval: %v", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE router_approvals SET status = 'approved' WHERE approval_id = 'ra-1'`); err == nil {
		t.Fatal("approved router approval without decided_by/decided_at succeeded, want CHECK failure")
	}
	if _, err := db.ExecContext(ctx,
		`UPDATE router_approvals SET status = 'approved', decided_by = ?, decided_at = '2026-12-26T03:10:00Z' WHERE approval_id = 'ra-1'`,
		testAlicePrincipal); err != nil {
		t.Fatalf("approve router approval: %v", err)
	}

	if _, err := db.ExecContext(ctx, `
		INSERT INTO memory_drafts (owner_principal, content, updated_at)
		VALUES (?, 'draft notes', '2026-12-26T03:00:00Z')
	`, testAlicePrincipal); err != nil {
		t.Fatalf("insert memory draft: %v", err)
	}
}

func TestAuditEventsPersistForNonexistentSandboxWithExpandedScrubbing(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()

	leaks := []string{
		"csrf-secret-payload-1",
		"hrt-cookie-sig-2",
		"anvil-csrf-cookie-3",
		"correct-horse-battery-4",
		"live-join-token-5",
		"userinfo-pass-6",
		"kv-csrf-7",
		"quoted-passphrase-8",
	}
	seq, err := st.AppendAuditEvent(ctx, AuditEvent{
		Actor:     "operator",
		Action:    "invite.redeem",
		SandboxID: "ghost-bench",
		Outcome:   "denied",
		Detail: map[string]any{
			"note":       "csrf1." + leaks[0] + " then hrt1." + leaks[1],
			"log_line":   "__Host-anvil-csrf=" + leaks[2] + "; __Host-roam-target=hrt1." + leaks[1],
			"passphrase": leaks[3],
			"wallet":     map[string]any{"backup_passphrase": leaks[3]},
			"join_url":   "https://bench.example.test/_anvil/join/inv-123/" + leaks[4] + "?next=/",
			"upstream":   "https://router-user:" + leaks[5] + "@router.example.ts.net/v1",
			"kv":         "csrf1=" + leaks[6] + ` passphrase="` + leaks[7] + `"`,
		},
	})
	if err != nil {
		t.Fatalf("AppendAuditEvent for nonexistent sandbox: %v", err)
	}

	var storedSandbox, storedDetail string
	if err := st.DB().QueryRowContext(ctx,
		`SELECT sandbox_id, detail_json FROM audit_events WHERE seq = ?`, seq,
	).Scan(&storedSandbox, &storedDetail); err != nil {
		t.Fatalf("select audit event: %v", err)
	}
	if storedSandbox != "ghost-bench" {
		t.Fatalf("stored sandbox_id = %q, want ghost-bench", storedSandbox)
	}
	for _, leak := range leaks {
		if strings.Contains(storedDetail, leak) {
			t.Fatalf("detail_json leaked %q: %s", leak, storedDetail)
		}
	}

	events, err := st.ListAuditEvents(ctx, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("ListAuditEvents = (%+v, %v)", events, err)
	}
	d := events[0].Detail
	for key, want := range map[string]string{
		"join_url":   "https://bench.example.test/_anvil/join/inv-123/[REDACTED]?next=/",
		"upstream":   "https://router-user:[REDACTED]@router.example.ts.net/v1",
		"note":       "csrf1.[REDACTED] then hrt1.[REDACTED]",
		"passphrase": "[REDACTED]",
	} {
		if got, _ := d[key].(string); got != want {
			t.Fatalf("detail[%q] = %q, want %q", key, got, want)
		}
	}
	if got, _ := d["log_line"].(string); got != "__Host-anvil-csrf=[REDACTED]; __Host-roam-target=[REDACTED]" {
		t.Fatalf("log_line = %q", got)
	}

	// Direct scrubber cases.
	for in, want := range map[string]string{
		"postgres://svc:pw-123@db.example.test:5432/app": "postgres://svc:[REDACTED]@db.example.test:5432/app",
		"ssh://git@code.example.test/repo.git":           "ssh://git@code.example.test/repo.git",
		"/_anvil/join/abc/tok123":                        "/_anvil/join/abc/[REDACTED]",
		"/_anvil/join/abc":                               "/_anvil/join/abc",
		"Cookie: __Host-anvil-csrf=zzz":                  "Cookie: [REDACTED]",
		"x-csrf: csrf1.aaa.bbb":                          "x-csrf: csrf1.[REDACTED]",
		"passphrase=hunter2 user=alice":                  "passphrase=[REDACTED] user=alice",
	} {
		if got := scrubSecretString(in); got != want {
			t.Fatalf("scrubSecretString(%q) = %q, want %q", in, got, want)
		}
	}
	for _, key := range []string{"passphrase", "Backup-Passphrase", "csrf", "__Host-anvil-csrf", "csrf1"} {
		if !isSensitiveAuditKey(key) {
			t.Fatalf("isSensitiveAuditKey(%q) = false, want true", key)
		}
	}
}

func TestConcurrentOpenAndBindAliasOnFreshDB(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state", "control.db")
	ctx := context.Background()

	const workers = 8
	const aliasesPerWorker = 5
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	start := make(chan struct{})
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			<-start
			record := func(err error) {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
			st, err := Open(dbPath)
			if err != nil {
				record(fmt.Errorf("worker %d Open: %w", w, err))
				return
			}
			defer func() { _ = st.Close() }()
			principal := principalN(w + 1)
			if _, err := st.EnsurePrincipal(ctx, principal, fmt.Sprintf("user-%d", w)); err != nil {
				record(fmt.Errorf("worker %d EnsurePrincipal: %w", w, err))
				return
			}
			for i := 0; i < aliasesPerWorker; i++ {
				if err := st.BindAlias(ctx, "https://auth.example.test", fmt.Sprintf("sub-%d-%d", w, i), principal); err != nil {
					record(fmt.Errorf("worker %d BindAlias %d: %w", w, i, err))
				}
				// Re-binding the shared alias concurrently must be idempotent for its owner.
				if w == 0 {
					if err := st.BindAlias(ctx, "https://auth.example.test", "shared-sub", principal); err != nil {
						record(fmt.Errorf("worker 0 rebind shared: %w", err))
					}
				}
			}
		}(w)
	}
	close(start)
	wg.Wait()
	for _, err := range errs {
		t.Errorf("concurrent Open/BindAlias error: %v", err)
	}
	if t.Failed() {
		t.FailNow()
	}

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-open: %v", err)
	}
	defer func() { _ = st.Close() }()
	var version, aliases, tables int
	if err := st.DB().QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != SchemaVersion {
		t.Fatalf("user_version = (%d, %v), want %d", version, err, SchemaVersion)
	}
	if err := st.DB().QueryRowContext(ctx, `SELECT count(*) FROM principal_aliases`).Scan(&aliases); err != nil {
		t.Fatalf("count aliases: %v", err)
	}
	if aliases != workers*aliasesPerWorker+1 {
		t.Fatalf("alias count = %d, want %d", aliases, workers*aliasesPerWorker+1)
	}
	if err := st.DB().QueryRowContext(ctx,
		`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('grants','invites','bench_collaborators','router_keys','router_approvals','memory_drafts')`,
	).Scan(&tables); err != nil || tables != 6 {
		t.Fatalf("v2 table count = (%d, %v), want 6", tables, err)
	}
}

func TestDSNUsesImmediateTxLock(t *testing.T) {
	if dsn := buildSQLiteDSN("/var/lib/anvil-bench/provisioner/control.db"); !strings.Contains(dsn, "_txlock=immediate") {
		t.Fatalf("DSN %q missing _txlock=immediate", dsn)
	}
}

// createV1Database builds a Schema v1 control.db populated with representative rows.
func createV1Database(t *testing.T, dbPath string, extraBenchSQL string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		t.Fatalf("mkdir v1 state dir: %v", err)
	}
	raw, err := sql.Open("sqlite", buildSQLiteDSN(dbPath))
	if err != nil {
		t.Fatalf("open raw v1 db: %v", err)
	}
	defer func() { _ = raw.Close() }()
	ctx := context.Background()
	stmts := []string{
		schemaV1SQL,
		`INSERT INTO principals (principal_id, username, disabled, created_at) VALUES
			('` + testAlicePrincipal + `', 'alice', 0, '2026-12-01T00:00:00Z'),
			('` + testBobPrincipal + `', 'bob', 1, '2026-12-02T00:00:00Z')`,
		`INSERT INTO principal_aliases (issuer, subject, principal_id, active) VALUES
			('https://auth.example.test', 'alice-sub', '` + testAlicePrincipal + `', 1)`,
		`INSERT INTO benches (sandbox_id, owner_principal, track, workspace_name, port, phase, image_digest, memory_attached, updated_at) VALUES
			('alice', '` + testAlicePrincipal + `', 'guest', 'guest-alice', 18473, 'Ready', 'sha256:1111', 1, '2026-12-03T00:00:00Z')`,
		`INSERT INTO volume_receipts (sandbox_id, volume_name, fs_uuid, image_path, mount_target, owner_principal) VALUES
			('alice', 'vol-alice', '11111111-2222-3333-4444-555555555555', '/var/lib/anvil-bench/volumes/alice.ext4', '/sandbox/data', '` + testAlicePrincipal + `')`,
		`INSERT INTO backup_snapshots (snapshot_id, sandbox_id, method, created_at, size_bytes, checksum, status) VALUES
			('snap-1', 'alice', 'restic', '2026-12-04T00:00:00Z', 4096, 'sha256:abc', 'verified')`,
		`INSERT INTO revocations (id, sub, sandbox_id, expires_at, reason) VALUES
			('rev-1', '` + testBobPrincipal + `', 'alice', '2099-01-01T00:00:00Z', 'collaborator removed')`,
		`INSERT INTO audit_events (at, actor, action, sandbox_id, outcome, detail_json) VALUES
			('2026-12-05T00:00:00Z', 'operator', 'bench.create', 'alice', 'ok', '{}'),
			('2026-12-05T00:01:00Z', 'operator', 'bench.check', NULL, 'ok', '{"n":1}'),
			('2026-12-05T00:02:00Z', 'operator', 'bench.check', 'alice', 'ok', '{"n":2}')`,
	}
	if extraBenchSQL != "" {
		stmts = append(stmts, extraBenchSQL)
	}
	stmts = append(stmts, "PRAGMA user_version = 1")
	for _, stmt := range stmts {
		if _, err := raw.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("seed v1 db: %v\n%s", err, stmt)
		}
	}
}

func normalizedSchemaObjects(t *testing.T, sqlDB *sql.DB) map[string]string {
	t.Helper()
	rows, err := sqlDB.Query(`
		SELECT type, name, sql FROM sqlite_master
		WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'
	`)
	if err != nil {
		t.Fatalf("query sqlite_master: %v", err)
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]string)
	for rows.Next() {
		var typ, name, ddl string
		if err := rows.Scan(&typ, &name, &ddl); err != nil {
			t.Fatalf("scan sqlite_master: %v", err)
		}
		out[typ+":"+name] = strings.Join(strings.Fields(strings.ReplaceAll(ddl, `"`, "")), " ")
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate sqlite_master: %v", err)
	}
	return out
}

func TestMigrateV1ToV2PreservesDataAndMatchesFreshSchema(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state", "control.db")
	createV1Database(t, dbPath, "")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open v1 database: %v", err)
	}
	defer func() { _ = st.Close() }()

	var version, fk int
	if err := st.DB().QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != SchemaVersion {
		t.Fatalf("user_version after upgrade = (%d, %v), want %d", version, err, SchemaVersion)
	}
	if err := st.DB().QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys after upgrade = (%d, %v), want 1", fk, err)
	}

	// Data preserved, new columns defaulted.
	alice, err := st.GetPrincipal(ctx, testAlicePrincipal)
	if err != nil || alice.Username != "alice" || alice.Role != "member" || alice.Email != "" {
		t.Fatalf("migrated alice = (%+v, %v)", alice, err)
	}
	bob, err := st.GetPrincipal(ctx, testBobPrincipal)
	if err != nil || !bob.Disabled {
		t.Fatalf("migrated bob = (%+v, %v), want disabled", bob, err)
	}
	if got, err := st.ResolveAlias(ctx, "https://auth.example.test", "alice-sub"); err != nil || got != testAlicePrincipal {
		t.Fatalf("migrated alias = (%q, %v)", got, err)
	}
	bench, err := st.GetBench(ctx, "alice")
	if err != nil || bench.Port != 18473 || !bench.MemoryAttached || bench.MemoryBankID != "" {
		t.Fatalf("migrated bench = (%+v, %v)", bench, err)
	}
	if rec, err := st.GetVolumeReceipt(ctx, "alice"); err != nil || rec.VolumeName != "vol-alice" {
		t.Fatalf("migrated volume receipt = (%+v, %v)", rec, err)
	}
	if snaps, err := st.ListBackupSnapshots(ctx, "alice"); err != nil || len(snaps) != 1 {
		t.Fatalf("migrated snapshots = (%+v, %v)", snaps, err)
	}
	if revs, err := st.ListActiveRevocations(ctx, time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)); err != nil || len(revs) != 1 {
		t.Fatalf("migrated revocations = (%+v, %v)", revs, err)
	}
	events, err := st.ListAuditEvents(ctx, 0)
	if err != nil || len(events) != 3 || events[2].Seq != 3 || events[0].SandboxID != "alice" {
		t.Fatalf("migrated audit events = (%+v, %v)", events, err)
	}

	// AUTOINCREMENT continues past migrated rows and the FK is gone.
	seq, err := st.AppendAuditEvent(ctx, AuditEvent{Actor: "operator", Action: "bench.check", SandboxID: "ghost-bench", Outcome: "ok"})
	if err != nil || seq != 4 {
		t.Fatalf("post-migration audit seq = (%d, %v), want 4", seq, err)
	}
	// Append-only triggers are recreated on the rebuilt table.
	if _, err := st.DB().ExecContext(ctx, `DELETE FROM audit_events WHERE seq = 1`); err == nil {
		t.Fatal("DELETE on migrated audit_events succeeded, want append-only trigger error")
	}
	// Immutable binding triggers are recreated on rebuilt benches and principals.
	if _, err := st.DB().ExecContext(ctx, `UPDATE benches SET owner_principal = ? WHERE sandbox_id = 'alice'`, testBobPrincipal); err == nil {
		t.Fatal("UPDATE migrated benches.owner_principal succeeded, want trigger error")
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE principals SET principal_id = ? WHERE principal_id = ?`, testOpPrincipal, testBobPrincipal); err == nil {
		t.Fatal("UPDATE migrated principals.principal_id succeeded, want trigger error")
	}
	// The dropped-and-recreated cross-table volume trigger still enforces owner matching.
	if _, err := st.EnsurePrincipal(ctx, testOpPrincipal, "operator"); err != nil {
		t.Fatalf("EnsurePrincipal operator: %v", err)
	}
	if err := st.CreateBench(ctx, Bench{SandboxID: "op", OwnerPrincipal: testOpPrincipal, Track: "operator", WorkspaceName: "op", Port: 8799, Phase: "Ready"}); err != nil {
		t.Fatalf("CreateBench op: %v", err)
	}
	if err := st.RecordVolumeReceipt(ctx, VolumeReceipt{
		SandboxID: "op", VolumeName: "vol-op", FSUUID: "22222222-2222-3333-4444-555555555555",
		ImagePath: "/var/lib/anvil-bench/volumes/op.ext4", MountTarget: "/sandbox/data", OwnerPrincipal: testAlicePrincipal,
	}); !errors.Is(err, ErrImmutableBinding) {
		t.Fatalf("mismatched volume owner after migration err = %v, want ErrImmutableBinding", err)
	}
	// FKs still reference the rebuilt parents.
	if _, err := st.DB().ExecContext(ctx, `DELETE FROM benches WHERE sandbox_id = 'alice'`); err == nil {
		t.Fatal("DELETE referenced migrated bench succeeded, want FK RESTRICT error")
	}
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO benches (sandbox_id, owner_principal, track, workspace_name, port, phase, updated_at)
		VALUES ('..', ?, 'guest', 'x', 1, 'Ready', '2026-12-26T03:00:00Z')`, testOpPrincipal); err == nil {
		t.Fatal("migrated benches accepted sandbox_id '..', want CHECK failure")
	}

	// The upgraded schema is structurally identical to a fresh v2 schema.
	fresh, _ := openTestStore(t)
	upgradedObjs := normalizedSchemaObjects(t, st.DB())
	freshObjs := normalizedSchemaObjects(t, fresh.DB())
	if len(upgradedObjs) != len(freshObjs) {
		t.Fatalf("schema object count upgraded=%d fresh=%d", len(upgradedObjs), len(freshObjs))
	}
	for name, ddl := range freshObjs {
		if upgradedObjs[name] != ddl {
			t.Fatalf("schema object %s differs after upgrade:\nupgraded: %s\nfresh:    %s", name, upgradedObjs[name], ddl)
		}
	}

	// Re-opening is idempotent.
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-open upgraded db: %v", err)
	}
	_ = st2.Close()
}

func TestMigrateV1ToV2FailsClosedOnNonconformingSandboxID(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state", "control.db")
	createV1Database(t, dbPath, `INSERT INTO benches (sandbox_id, owner_principal, track, workspace_name, port, phase, updated_at)
		VALUES ('-legacy', '`+testBobPrincipal+`', 'guest', 'guest-bob', 18474, 'Ready', '2026-12-03T00:00:00Z')`)

	if st, err := Open(dbPath); err == nil {
		_ = st.Close()
		t.Fatal("Open succeeded on v1 database with nonconforming sandbox_id, want migration failure")
	} else if !strings.Contains(err.Error(), "v1 -> v2") {
		t.Fatalf("migration error = %v, want v1 -> v2 context", err)
	}

	raw, err := sql.Open("sqlite", buildSQLiteDSN(dbPath))
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	defer func() { _ = raw.Close() }()
	var version, benches, audits int
	if err := raw.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != 1 {
		t.Fatalf("user_version after failed migration = (%d, %v), want 1", version, err)
	}
	if err := raw.QueryRowContext(ctx, "SELECT count(*) FROM benches").Scan(&benches); err != nil || benches != 2 {
		t.Fatalf("benches after failed migration = (%d, %v), want 2", benches, err)
	}
	if err := raw.QueryRowContext(ctx, "SELECT count(*) FROM audit_events").Scan(&audits); err != nil || audits != 3 {
		t.Fatalf("audit_events after failed migration = (%d, %v), want 3", audits, err)
	}
	var leftovers int
	if err := raw.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE name LIKE '%__v2_rebuild'`).Scan(&leftovers); err != nil || leftovers != 0 {
		t.Fatalf("rebuild leftovers = (%d, %v), want 0", leftovers, err)
	}
}

func TestOpenRefusesUnversionedExistingTables(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state", "control.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	raw, err := sql.Open("sqlite", buildSQLiteDSN(dbPath))
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE unknown_data (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	_ = raw.Close()
	if st, err := Open(dbPath); err == nil {
		_ = st.Close()
		t.Fatal("Open succeeded on unversioned database with tables, want refusal")
	}
}

func TestRevocationStoreNullableFKFreeAndPrune(t *testing.T) {
	base := time.Date(2026, 12, 26, 6, 0, 0, 500_000_000, time.UTC)
	stateDir := filepath.Join(t.TempDir(), "proxy")
	dbPath := filepath.Join(stateDir, "revocations.db")
	rs, err := OpenRevocationStore(dbPath, WithClock(func() time.Time { return base }))
	if err != nil {
		t.Fatalf("OpenRevocationStore: %v", err)
	}
	defer func() { _ = rs.Close() }()
	ctx := context.Background()

	if info, err := os.Stat(stateDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("revocation state dir mode = (%v, %v), want 0700", info, err)
	}
	// Force WAL/SHM creation, then verify 0600 on the database and sidecars after reopen.
	if err := rs.AddRevocation(ctx, Revocation{ID: "rev-sub", Sub: testAlicePrincipal, ExpiresAt: base.Add(time.Hour), Reason: "account disabled"}); err != nil {
		t.Fatalf("AddRevocation sub-only: %v", err)
	}
	if err := rs.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	rs, err = OpenRevocationStore(dbPath, WithClock(func() time.Time { return base }))
	if err != nil {
		t.Fatalf("re-open revocation store: %v", err)
	}
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		info, err := os.Stat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = (%v, %v), want 0600", p, info, err)
		}
	}

	// FK-free: sub/sandbox_id need no local principals or benches.
	var fkCount int
	if err := rs.DB().QueryRowContext(ctx, `SELECT count(*) FROM pragma_foreign_key_list('revocations')`).Scan(&fkCount); err != nil || fkCount != 0 {
		t.Fatalf("revocations foreign keys = (%d, %v), want 0", fkCount, err)
	}

	for _, rev := range []Revocation{
		{ID: "rev-sandbox", SandboxID: "ghost-bench", ExpiresAt: base.Add(30 * time.Minute), Reason: "bench revoked"},
		{ID: "rev-both", Sub: testBobPrincipal, SandboxID: "alice", ExpiresAt: base.Add(10 * time.Minute), Reason: "collaborator removed"},
		{ID: "rev-subsecond-active", Sub: testOpPrincipal, ExpiresAt: base.Add(200 * time.Millisecond), Reason: "expires later this second"},
		{ID: "rev-subsecond-expired", Sub: testOpPrincipal, ExpiresAt: base.Add(-300 * time.Millisecond), Reason: "expired earlier this second"},
		{ID: "rev-expired", SandboxID: "old-bench", ExpiresAt: base.Add(-2 * time.Second), Reason: "old"},
	} {
		if err := rs.AddRevocation(ctx, rev); err != nil {
			t.Fatalf("AddRevocation(%s): %v", rev.ID, err)
		}
	}

	for _, tc := range []struct {
		rev  Revocation
		want error
	}{
		{Revocation{ID: "rev-neither", ExpiresAt: base.Add(time.Hour), Reason: "x"}, ErrInvalidInput},
		{Revocation{ID: "rev-bad-sub", Sub: "human:short", ExpiresAt: base.Add(time.Hour), Reason: "x"}, ErrInvalidPrincipal},
		{Revocation{ID: "rev-dotdot", SandboxID: "..", ExpiresAt: base.Add(time.Hour), Reason: "x"}, ErrInvalidInput},
		{Revocation{ID: "rev-long", SandboxID: strings.Repeat("a", 49), ExpiresAt: base.Add(time.Hour), Reason: "x"}, ErrInvalidInput},
		{Revocation{ID: "rev-noexp", Sub: testAlicePrincipal, Reason: "x"}, ErrInvalidInput},
		{Revocation{ID: "rev-sub", Sub: testAlicePrincipal, ExpiresAt: base.Add(time.Hour), Reason: "dup"}, ErrConflict},
	} {
		if err := rs.AddRevocation(ctx, tc.rev); !errors.Is(err, tc.want) {
			t.Fatalf("AddRevocation(%s) err = %v, want %v", tc.rev.ID, err, tc.want)
		}
	}
	// SQL CHECKs mirror the Go validation for raw writers.
	for _, args := range [][]any{
		{"raw-neither", nil, nil},
		{"raw-bad-sub", "alice", nil},
		{"raw-dot", nil, "."},
		{"raw-slash", nil, "a/b"},
	} {
		if _, err := rs.DB().ExecContext(ctx, `
			INSERT INTO revocations (id, sub, sandbox_id, expires_at, reason, created_at)
			VALUES (?, ?, ?, '2099-01-01T00:00:00Z', 'raw', '2026-12-26T00:00:00Z')
		`, args...); err == nil {
			t.Fatalf("raw revocation insert %v succeeded, want CHECK failure", args)
		}
	}

	active, err := rs.ListActiveRevocations(ctx, base)
	if err != nil {
		t.Fatalf("ListActiveRevocations: %v", err)
	}
	var ids []string
	for _, r := range active {
		ids = append(ids, r.ID)
	}
	wantIDs := []string{"rev-subsecond-active", "rev-both", "rev-sandbox", "rev-sub"}
	if strings.Join(ids, ",") != strings.Join(wantIDs, ",") {
		t.Fatalf("active revocations = %v, want %v", ids, wantIDs)
	}
	if active[2].Sub != "" || active[2].SandboxID != "ghost-bench" || active[3].SandboxID != "" || active[3].Sub != testAlicePrincipal {
		t.Fatalf("nullable columns not round-tripped: %+v", active)
	}
	// Zero now uses the store clock.
	if viaClock, err := rs.ListActiveRevocations(ctx, time.Time{}); err != nil || len(viaClock) != len(active) {
		t.Fatalf("ListActiveRevocations(zero) = (%d, %v), want %d", len(viaClock), err, len(active))
	}

	// Prune removes only rows whose expiry second is strictly before now's second.
	pruned, err := rs.PruneExpiredRevocations(ctx, base)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneExpiredRevocations = (%d, %v), want 1 (rev-expired)", pruned, err)
	}
	var remaining int
	if err := rs.DB().QueryRowContext(ctx, `SELECT count(*) FROM revocations`).Scan(&remaining); err != nil || remaining != 5 {
		t.Fatalf("remaining rows = (%d, %v), want 5", remaining, err)
	}
	pruned, err = rs.PruneExpiredRevocations(ctx, base.Add(2*time.Hour))
	if err != nil || pruned != 5 {
		t.Fatalf("PruneExpiredRevocations(+2h) = (%d, %v), want 5", pruned, err)
	}

	// Downgrade guard.
	if _, err := rs.DB().ExecContext(ctx, "PRAGMA user_version = 9"); err != nil {
		t.Fatalf("set user_version: %v", err)
	}
	_ = rs.Close()
	if bad, err := OpenRevocationStore(dbPath); err == nil {
		_ = bad.Close()
		t.Fatal("OpenRevocationStore on newer schema succeeded, want refusal")
	}

	// Unsafe mounts and symlinks fail closed like Open.
	if bad, err := OpenRevocationStore(filepath.Join(t.TempDir(), "never", "revocations.db"),
		WithMountDetector(func(string) (string, error) { return "fuse.sshfs", nil })); !errors.Is(err, ErrUnsafeWALMount) {
		if bad != nil {
			_ = bad.Close()
		}
		t.Fatalf("OpenRevocationStore on fuse.sshfs err = %v, want ErrUnsafeWALMount", err)
	}
	linkDir := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(t.TempDir(), linkDir); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if bad, err := OpenRevocationStore(filepath.Join(linkDir, "revocations.db")); !errors.Is(err, ErrSymlinkPath) {
		if bad != nil {
			_ = bad.Close()
		}
		t.Fatalf("OpenRevocationStore in symlinked dir err = %v, want ErrSymlinkPath", err)
	}
}

func TestStoreRevocationsFilterAndPruneExpired(t *testing.T) {
	base := time.Date(2026, 12, 26, 7, 0, 0, 0, time.UTC)
	st, _ := openTestStore(t, WithClock(func() time.Time { return base }))
	ctx := context.Background()
	if _, err := st.EnsurePrincipal(ctx, testAlicePrincipal, "alice"); err != nil {
		t.Fatalf("EnsurePrincipal: %v", err)
	}
	for i, offset := range []time.Duration{-time.Minute, -time.Second, time.Second, time.Hour} {
		if err := st.AddRevocation(ctx, Revocation{
			ID: fmt.Sprintf("rev-%d", i), Sub: testAlicePrincipal, ExpiresAt: base.Add(offset), Reason: "test",
		}); err != nil {
			t.Fatalf("AddRevocation %d: %v", i, err)
		}
	}
	active, err := st.ListActiveRevocations(ctx, time.Time{})
	if err != nil || len(active) != 2 || active[0].ID != "rev-2" || active[1].ID != "rev-3" {
		t.Fatalf("ListActiveRevocations = (%+v, %v), want rev-2, rev-3", active, err)
	}
	if n, err := st.PruneExpiredRevocations(ctx, time.Time{}); err != nil || n != 2 {
		t.Fatalf("Store.PruneExpiredRevocations = (%d, %v), want 2", n, err)
	}
}

const ownersHelperEnv = "ANVIL_BENCH_TEST_OWNERS_HELPER"

// TestOwnersMirrorHelperProcess is re-executed as a separate OS process by
// TestUpdateOwnersMirrorConcurrentWriters to exercise the cross-process flock.
func TestOwnersMirrorHelperProcess(t *testing.T) {
	if os.Getenv(ownersHelperEnv) != "1" {
		t.Skip("helper process only")
	}
	path := os.Getenv("OWNERS_PATH")
	prefix := os.Getenv("OWNERS_PREFIX")
	for i := 0; i < 10; i++ {
		key := fmt.Sprintf("%s-%d", prefix, i)
		if err := UpdateOwnersMirror(path, func(owners map[string]string) error {
			owners[key] = testBobPrincipal
			return nil
		}); err != nil {
			fmt.Fprintf(os.Stderr, "helper update %s: %v\n", key, err)
			os.Exit(3)
		}
	}
}

func TestUpdateOwnersMirrorConcurrentWriters(t *testing.T) {
	mirrorDir := filepath.Join(t.TempDir(), "owners-state")
	mirrorPath := filepath.Join(mirrorDir, "owners.json")

	const procs = 3
	var cmds []*exec.Cmd
	for p := 0; p < procs; p++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestOwnersMirrorHelperProcess$", "-test.count=1")
		cmd.Env = append(os.Environ(),
			ownersHelperEnv+"=1",
			"OWNERS_PATH="+mirrorPath,
			fmt.Sprintf("OWNERS_PREFIX=proc%d", p),
		)
		var stderr strings.Builder
		cmd.Stderr = &stderr
		cmd.Stdout = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatalf("start helper: %v", err)
		}
		cmds = append(cmds, cmd)
		t.Cleanup(func() {
			if t.Failed() {
				t.Logf("helper output: %s", stderr.String())
			}
		})
	}

	const goroutines = 16
	const perGoroutine = 5
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines*perGoroutine)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				key := fmt.Sprintf("g%d-%d", g, i)
				if err := UpdateOwnersMirror(mirrorPath, func(owners map[string]string) error {
					owners[key] = testAlicePrincipal
					return nil
				}); err != nil {
					errCh <- err
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("UpdateOwnersMirror: %v", err)
	}
	for _, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Errorf("helper process: %v", err)
		}
	}
	if t.Failed() {
		t.FailNow()
	}

	mirror, err := ReadOwnersMirror(mirrorPath)
	if err != nil {
		t.Fatalf("ReadOwnersMirror: %v", err)
	}
	if want := goroutines*perGoroutine + procs*10; len(mirror.Owners) != want {
		t.Fatalf("owners entries = %d, want %d (lost updates)", len(mirror.Owners), want)
	}
	for p := 0; p < procs; p++ {
		if mirror.Owners[fmt.Sprintf("proc%d-9", p)] != testBobPrincipal {
			t.Fatalf("missing cross-process entry proc%d-9", p)
		}
	}
	lockInfo, err := os.Lstat(filepath.Join(mirrorDir, ".owners.json.lock"))
	if err != nil || lockInfo.Mode().Perm() != 0o600 {
		t.Fatalf("owners lock = (%v, %v), want 0600", lockInfo, err)
	}

	// A failing update writes nothing.
	before, _ := os.ReadFile(mirrorPath)
	sentinel := errors.New("abort update")
	if err := UpdateOwnersMirror(mirrorPath, func(owners map[string]string) error {
		owners["should-not-land"] = testAlicePrincipal
		return sentinel
	}); !errors.Is(err, sentinel) {
		t.Fatalf("UpdateOwnersMirror abort err = %v, want sentinel", err)
	}
	after, _ := os.ReadFile(mirrorPath)
	if string(before) != string(after) {
		t.Fatal("owners.json changed after aborted update")
	}
	// Invalid entries are rejected without writing.
	if err := UpdateOwnersMirror(mirrorPath, func(owners map[string]string) error {
		owners["bad"] = "human:bad"
		return nil
	}); !errors.Is(err, ErrInvalidPrincipal) {
		t.Fatalf("UpdateOwnersMirror invalid principal err = %v, want ErrInvalidPrincipal", err)
	}
	if err := UpdateOwnersMirror(mirrorPath, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("UpdateOwnersMirror(nil) err = %v, want ErrInvalidInput", err)
	}
	// Deletions work and are visible to the next reader.
	if err := UpdateOwnersMirror(mirrorPath, func(owners map[string]string) error {
		delete(owners, "g0-0")
		return nil
	}); err != nil {
		t.Fatalf("UpdateOwnersMirror delete: %v", err)
	}
	if mirror, err := ReadOwnersMirror(mirrorPath); err != nil || mirror.Owners["g0-0"] != "" {
		t.Fatalf("delete not persisted: (%v, %v)", mirror.Owners["g0-0"], err)
	}

	// A symlinked lock sidecar is refused without touching the target.
	symDir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	if err := os.Symlink(victim, filepath.Join(symDir, ".owners.json.lock")); err != nil {
		t.Fatalf("symlink lock: %v", err)
	}
	if err := UpdateOwnersMirror(filepath.Join(symDir, "owners.json"), func(map[string]string) error { return nil }); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("UpdateOwnersMirror with symlinked lock err = %v, want ErrSymlinkPath", err)
	}
	if info, err := os.Stat(victim); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("symlink victim mutated: (%v, %v)", info, err)
	}
}

func TestIsUnsafeWALMountTypeExpanded(t *testing.T) {
	unsafe := []string{
		"", "nfs", "nfs4", "cifs", "smb3", "9p", "virtiofs",
		"fuse.sshfs", "fuse.s3fs", "fuse.gcsfuse", "fuse.rclone", "fuse.glusterfs", "fuse.ceph-fuse",
		"glusterfs", "ceph", "lustre", "afs", "ocfs2", "gfs2", "vboxsf", "prl_fs",
		"FUSE.SSHFS", " Ceph ", "VBoxSF",
	}
	safe := []string{"ext4", "xfs", "btrfs", "tmpfs", "overlay", "zfs", "fuse.fuse-overlayfs", "fuseblk"}
	for _, fsType := range unsafe {
		if !IsUnsafeWALMountType(fsType) {
			t.Fatalf("IsUnsafeWALMountType(%q) = false, want true", fsType)
		}
	}
	for _, fsType := range safe {
		if IsUnsafeWALMountType(fsType) {
			t.Fatalf("IsUnsafeWALMountType(%q) = true, want false", fsType)
		}
	}

	for _, fsType := range []string{"fuse.sshfs", "ceph", "vboxsf", "fuse.gcsfuse", "lustre"} {
		t.Run(fsType, func(t *testing.T) {
			newStateDir := filepath.Join(t.TempDir(), "never-created")
			st, err := Open(filepath.Join(newStateDir, "control.db"), WithMountDetector(func(string) (string, error) {
				return fsType, nil
			}))
			if st != nil {
				_ = st.Close()
			}
			if !errors.Is(err, ErrUnsafeWALMount) {
				t.Fatalf("Open on %q err = %v, want ErrUnsafeWALMount", fsType, err)
			}
			if _, statErr := os.Lstat(newStateDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("state dir created despite unsafe mount %q", fsType)
			}
		})
	}

	for magic, want := range map[int64]string{
		fsMagicCeph:   "ceph",
		fsMagicLustre: "lustre",
		fsMagicAFS:    "afs",
		fsMagicOCFS2:  "ocfs2",
		fsMagicGFS2:   "gfs2",
		fsMagicVBoxSF: "vboxsf",
		fsMagicPrlFS:  "prl_fs",
	} {
		got, isUnsafe := unsafeStatfsMagicType(magic)
		if !isUnsafe || got != want || !IsUnsafeWALMountType(got) {
			t.Fatalf("unsafeStatfsMagicType(%#x) = (%q, %v), want (%q, true)", magic, got, isUnsafe, want)
		}
	}
	// ext4 magic is not flagged.
	if _, isUnsafe := unsafeStatfsMagicType(0xEF53); isUnsafe {
		t.Fatal("ext4 statfs magic flagged unsafe")
	}
}

func TestReworkRound1Regressions(t *testing.T) {
	ctx := context.Background()

	t.Run("F1-invites-reject-unparseable-timestamps", func(t *testing.T) {
		st, _ := openTestStore(t)
		if _, err := st.EnsurePrincipal(ctx, testAlicePrincipal, "alice"); err != nil {
			t.Fatalf("EnsurePrincipal: %v", err)
		}
		if err := st.CreateBench(ctx, Bench{SandboxID: "alice", OwnerPrincipal: testAlicePrincipal, Track: "guest", WorkspaceName: "guest-alice", Port: 18473, Phase: "Ready"}); err != nil {
			t.Fatalf("CreateBench: %v", err)
		}
		// GLOB-shaped but invalid dates make julianday() NULL; the CHECK must still reject them.
		for i, ts := range [][2]string{
			{"2026-13-45T99:99:99Z", "2026-12-27T03:00:00Z"},
			{"2026-12-26T03:00:00Z", "2026-99-99T99:99:99Z"},
		} {
			if _, err := st.DB().ExecContext(ctx, `
				INSERT INTO invites (invite_id, sandbox_id, token_sha256, created_at, expires_at)
				VALUES (?, 'alice', ?, ?, ?)
			`, fmt.Sprintf("inv-bad-ts-%d", i), strings.Repeat(fmt.Sprintf("%02x", i+1), 32), ts[0], ts[1]); err == nil {
				t.Fatalf("invite with timestamps %v succeeded, want CHECK failure", ts)
			}
		}
	})

	t.Run("F2-revocation-queries-use-expires_at-index", func(t *testing.T) {
		rs, err := OpenRevocationStore(filepath.Join(t.TempDir(), "proxy", "revocations.db"))
		if err != nil {
			t.Fatalf("OpenRevocationStore: %v", err)
		}
		defer func() { _ = rs.Close() }()
		rows, err := rs.DB().QueryContext(ctx, "EXPLAIN QUERY PLAN "+activeRevocationsQuery, "2026-12-26T06:00:00")
		if err != nil {
			t.Fatalf("explain: %v", err)
		}
		defer func() { _ = rows.Close() }()
		var plan strings.Builder
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				t.Fatalf("scan plan: %v", err)
			}
			plan.WriteString(detail + "\n")
		}
		if !strings.Contains(plan.String(), "idx_revocations_expires_at") {
			t.Fatalf("active revocations query does not use idx_revocations_expires_at:\n%s", plan.String())
		}
		if got := revocationSecondPrefix(time.Date(2026, 12, 26, 6, 0, 0, 999_000_000, time.UTC)); got != "2026-12-26T06:00:00" {
			t.Fatalf("revocationSecondPrefix = %q", got)
		}
	})

	t.Run("F3-owners-mirror-enforces-sandbox-id-pattern", func(t *testing.T) {
		dir := t.TempDir()
		for _, id := range []string{".", "..", "-alice", strings.Repeat("a", 49), "a/b"} {
			if err := WriteOwnersMirror(filepath.Join(dir, "owners.json"), map[string]string{id: testAlicePrincipal}); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("WriteOwnersMirror(%q) err = %v, want ErrInvalidInput", id, err)
			}
			if err := UpdateOwnersMirror(filepath.Join(dir, "owners.json"), func(o map[string]string) error {
				o[id] = testAlicePrincipal
				return nil
			}); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("UpdateOwnersMirror(%q) err = %v, want ErrInvalidInput", id, err)
			}
			path := filepath.Join(dir, "read.json")
			content := `{"schema":"anvil-bench-owners/v1","owners":{"` + id + `":"` + testAlicePrincipal + `"}}`
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatalf("write: %v", err)
			}
			if _, err := ReadOwnersMirror(path); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("ReadOwnersMirror(%q) err = %v, want ErrInvalidInput", id, err)
			}
		}
		if _, err := os.Lstat(filepath.Join(dir, "owners.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("owners.json created by rejected writes: %v", err)
		}
	})

	t.Run("F6-current-schema-open-skips-write-lock", func(t *testing.T) {
		st, dbPath := openTestStore(t)
		_ = st.Close()

		holder, err := sql.Open("sqlite", buildSQLiteDSN(dbPath))
		if err != nil {
			t.Fatalf("open holder: %v", err)
		}
		defer func() { _ = holder.Close() }()
		conn, err := holder.Conn(ctx)
		if err != nil {
			t.Fatalf("holder conn: %v", err)
		}
		defer func() { _ = conn.Close() }()
		if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			t.Fatalf("hold write lock: %v", err)
		}
		defer func() { _, _ = conn.ExecContext(context.Background(), "ROLLBACK") }()

		start := time.Now()
		st2, err := Open(dbPath)
		if err != nil {
			t.Fatalf("Open while writer holds lock: %v", err)
		}
		_ = st2.Close()
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("Open on current schema waited %v for the write lock", elapsed)
		}
	})
}

func TestRetryOnBusyAndOwnersMirrorSizeBound(t *testing.T) {
	ctx := context.Background()

	// A real SQLITE_BUSY: hold the write lock on one handle and attempt BEGIN IMMEDIATE on
	// another with busy_timeout disabled.
	dbPath := filepath.Join(t.TempDir(), "busy.db")
	holder, err := sql.Open("sqlite", buildSQLiteDSN(dbPath))
	if err != nil {
		t.Fatalf("open holder: %v", err)
	}
	defer func() { _ = holder.Close() }()
	holderConn, err := holder.Conn(ctx)
	if err != nil {
		t.Fatalf("holder conn: %v", err)
	}
	defer func() { _ = holderConn.Close() }()
	if _, err := holderConn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatalf("hold write lock: %v", err)
	}
	contender, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open contender: %v", err)
	}
	defer func() { _ = contender.Close() }()
	contenderConn, err := contender.Conn(ctx)
	if err != nil {
		t.Fatalf("contender conn: %v", err)
	}
	defer func() { _ = contenderConn.Close() }()
	if _, err := contenderConn.ExecContext(ctx, "PRAGMA busy_timeout = 0"); err != nil {
		t.Fatalf("busy_timeout 0: %v", err)
	}
	_, busyErr := contenderConn.ExecContext(ctx, "BEGIN IMMEDIATE")
	if !isSQLiteBusy(busyErr) {
		t.Fatalf("contender BEGIN IMMEDIATE err = %v, want SQLITE_BUSY", busyErr)
	}
	if isSQLiteBusy(errors.New("database is locked")) || isSQLiteBusy(nil) {
		t.Fatal("isSQLiteBusy matched a non-sqlite error")
	}

	// retryOnBusy retries BUSY until success, and never retries other errors.
	attempts := 0
	if err := retryOnBusy(ctx, func() error {
		attempts++
		if attempts < 3 {
			return fmt.Errorf("wrapped: %w", busyErr)
		}
		return nil
	}); err != nil || attempts != 3 {
		t.Fatalf("retryOnBusy = (%v, attempts=%d), want (nil, 3)", err, attempts)
	}
	attempts = 0
	sentinel := errors.New("not busy")
	if err := retryOnBusy(ctx, func() error { attempts++; return sentinel }); !errors.Is(err, sentinel) || attempts != 1 {
		t.Fatalf("retryOnBusy non-busy = (%v, attempts=%d), want (sentinel, 1)", err, attempts)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := retryOnBusy(canceled, func() error { return busyErr }); !errors.Is(err, context.Canceled) {
		t.Fatalf("retryOnBusy canceled err = %v, want context.Canceled", err)
	}

	// owners.json reads are bounded.
	bigPath := filepath.Join(t.TempDir(), "owners.json")
	big := make([]byte, maxOwnersMirrorBytes+1)
	for i := range big {
		big[i] = ' '
	}
	if err := os.WriteFile(bigPath, big, 0o600); err != nil {
		t.Fatalf("write big mirror: %v", err)
	}
	if _, err := ReadOwnersMirror(bigPath); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ReadOwnersMirror oversized err = %v, want ErrInvalidInput", err)
	}
}

// schemaV1SQL is a frozen copy of the Schema v1 DDL used to exercise the v1 -> v2 upgrade path.
const schemaV1SQL = `-- Anvil Bench Control-Plane SQLite WAL Schema (v1)
-- PRAGMA foreign_keys = ON and PRAGMA journal_mode = WAL are enforced by Open
-- prior to executing this migration inside an atomic transaction.

CREATE TABLE IF NOT EXISTS principals (
    principal_id TEXT PRIMARY KEY NOT NULL
        CHECK (
            length(principal_id) = 70
            AND substr(principal_id, 1, 6) = 'human:'
            AND substr(principal_id, 7) NOT GLOB '*[^0-9a-f]*'
        ),
    username TEXT NOT NULL
        CHECK (length(username) >= 1 AND length(username) <= 64 AND username = trim(username)),
    disabled INTEGER NOT NULL DEFAULT 0
        CHECK (disabled IN (0, 1)),
    created_at TEXT NOT NULL
        CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z')
);

CREATE TRIGGER IF NOT EXISTS trg_principals_immutable_id
BEFORE UPDATE ON principals
FOR EACH ROW
WHEN NEW.principal_id != OLD.principal_id
BEGIN
    SELECT RAISE(ABORT, 'principals.principal_id is immutable');
END;

CREATE TABLE IF NOT EXISTS principal_aliases (
    issuer TEXT NOT NULL
        CHECK (length(issuer) >= 1 AND length(issuer) <= 512 AND issuer = trim(issuer)),
    subject TEXT NOT NULL
        CHECK (length(subject) >= 1 AND length(subject) <= 512 AND subject = trim(subject)),
    principal_id TEXT NOT NULL
        REFERENCES principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    active INTEGER NOT NULL DEFAULT 1
        CHECK (active IN (0, 1)),
    PRIMARY KEY (issuer, subject)
);

CREATE INDEX IF NOT EXISTS idx_principal_aliases_principal_id
    ON principal_aliases(principal_id);

CREATE TRIGGER IF NOT EXISTS trg_principal_aliases_immutable_binding
BEFORE UPDATE ON principal_aliases
FOR EACH ROW
WHEN NEW.principal_id != OLD.principal_id
BEGIN
    SELECT RAISE(ABORT, 'principal_aliases.principal_id is immutable');
END;

CREATE TABLE IF NOT EXISTS benches (
    sandbox_id TEXT PRIMARY KEY NOT NULL
        CHECK (length(sandbox_id) >= 1 AND length(sandbox_id) <= 64 AND sandbox_id = trim(sandbox_id)),
    owner_principal TEXT NOT NULL UNIQUE
        REFERENCES principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    track TEXT NOT NULL
        CHECK (track IN ('operator', 'guest')),
    workspace_name TEXT NOT NULL
        CHECK (length(workspace_name) >= 1 AND length(workspace_name) <= 19 AND workspace_name = trim(workspace_name)),
    port INTEGER NOT NULL
        CHECK (port >= 0 AND port <= 65535),
    phase TEXT NOT NULL
        CHECK (length(phase) >= 1 AND length(phase) <= 64 AND phase = trim(phase)),
    image_digest TEXT NOT NULL DEFAULT '',
    memory_attached INTEGER NOT NULL DEFAULT 0
        CHECK (memory_attached IN (0, 1)),
    updated_at TEXT NOT NULL
        CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z')
);

CREATE TRIGGER IF NOT EXISTS trg_benches_immutable_owner_principal
BEFORE UPDATE ON benches
FOR EACH ROW
WHEN NEW.owner_principal != OLD.owner_principal
BEGIN
    SELECT RAISE(ABORT, 'benches.owner_principal is immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_benches_immutable_sandbox_id
BEFORE UPDATE ON benches
FOR EACH ROW
WHEN NEW.sandbox_id != OLD.sandbox_id
BEGIN
    SELECT RAISE(ABORT, 'benches.sandbox_id is immutable');
END;

CREATE TABLE IF NOT EXISTS volume_receipts (
    sandbox_id TEXT PRIMARY KEY NOT NULL
        REFERENCES benches(sandbox_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    volume_name TEXT NOT NULL
        CHECK (length(volume_name) >= 1 AND length(volume_name) <= 128 AND volume_name = trim(volume_name)),
    fs_uuid TEXT NOT NULL UNIQUE
        CHECK (length(fs_uuid) >= 1 AND length(fs_uuid) <= 64 AND fs_uuid = trim(fs_uuid)),
    image_path TEXT NOT NULL
        CHECK (length(image_path) >= 1 AND image_path = trim(image_path)),
    mount_target TEXT NOT NULL
        CHECK (length(mount_target) >= 1 AND mount_target = trim(mount_target)),
    size_bytes INTEGER NOT NULL DEFAULT 17179869184
        CHECK (size_bytes > 0),
    inode_limit INTEGER NOT NULL DEFAULT 524288
        CHECK (inode_limit > 0),
    owner_principal TEXT NOT NULL
        REFERENCES principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE TRIGGER IF NOT EXISTS trg_volume_receipts_owner_matches_bench
BEFORE INSERT ON volume_receipts
FOR EACH ROW
WHEN EXISTS (SELECT 1 FROM benches b WHERE b.sandbox_id = NEW.sandbox_id)
 AND NOT EXISTS (
    SELECT 1 FROM benches b
    WHERE b.sandbox_id = NEW.sandbox_id
      AND b.owner_principal = NEW.owner_principal
)
BEGIN
    SELECT RAISE(ABORT, 'volume_receipts.owner_principal must match benches.owner_principal');
END;

CREATE TRIGGER IF NOT EXISTS trg_volume_receipts_immutable_binding
BEFORE UPDATE ON volume_receipts
FOR EACH ROW
WHEN NEW.sandbox_id != OLD.sandbox_id
   OR NEW.owner_principal != OLD.owner_principal
   OR NEW.fs_uuid != OLD.fs_uuid
BEGIN
    SELECT RAISE(ABORT, 'volume_receipts ownership and fs_uuid bindings are immutable');
END;

CREATE TABLE IF NOT EXISTS backup_snapshots (
    snapshot_id TEXT PRIMARY KEY NOT NULL
        CHECK (length(snapshot_id) >= 1 AND length(snapshot_id) <= 128 AND snapshot_id = trim(snapshot_id)),
    sandbox_id TEXT NOT NULL
        REFERENCES benches(sandbox_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    method TEXT NOT NULL
        CHECK (method IN ('xfs-reflink', 'restic', 'borg')),
    created_at TEXT NOT NULL
        CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    verified_at TEXT
        CHECK (
            verified_at IS NULL
            OR verified_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'
        ),
    size_bytes INTEGER NOT NULL
        CHECK (size_bytes >= 0),
    checksum TEXT NOT NULL
        CHECK (length(checksum) >= 1 AND checksum = trim(checksum)),
    status TEXT NOT NULL
        CHECK (length(status) >= 1 AND length(status) <= 64 AND status = trim(status))
);

CREATE INDEX IF NOT EXISTS idx_backup_snapshots_sandbox_id
    ON backup_snapshots(sandbox_id);

CREATE TABLE IF NOT EXISTS revocations (
    id TEXT PRIMARY KEY NOT NULL
        CHECK (length(id) >= 1 AND length(id) <= 128 AND id = trim(id)),
    sub TEXT NOT NULL
        REFERENCES principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    sandbox_id TEXT
        REFERENCES benches(sandbox_id) ON UPDATE RESTRICT ON DELETE RESTRICT
        CHECK (sandbox_id IS NULL OR (length(sandbox_id) >= 1 AND sandbox_id = trim(sandbox_id))),
    expires_at TEXT NOT NULL
        CHECK (expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    reason TEXT NOT NULL
        CHECK (length(reason) >= 1 AND length(reason) <= 512 AND reason = trim(reason))
);

CREATE INDEX IF NOT EXISTS idx_revocations_expires_at
    ON revocations(expires_at);

CREATE INDEX IF NOT EXISTS idx_revocations_sub
    ON revocations(sub);

CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL
        CHECK (at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    actor TEXT NOT NULL
        CHECK (length(actor) >= 1 AND length(actor) <= 128 AND actor = trim(actor)),
    action TEXT NOT NULL
        CHECK (length(action) >= 1 AND length(action) <= 128 AND action = trim(action)),
    sandbox_id TEXT
        REFERENCES benches(sandbox_id) ON UPDATE RESTRICT ON DELETE RESTRICT
        CHECK (sandbox_id IS NULL OR (length(sandbox_id) >= 1 AND sandbox_id = trim(sandbox_id))),
    outcome TEXT NOT NULL
        CHECK (length(outcome) >= 1 AND length(outcome) <= 64 AND outcome = trim(outcome)),
    detail_json TEXT NOT NULL
        CHECK (json_valid(detail_json))
);

CREATE INDEX IF NOT EXISTS idx_audit_events_at
    ON audit_events(at);

CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only: DELETE is forbidden');
END;
`

func TestOpenUpgradesV2ChannelInvites(t *testing.T) {
	store, path := openTestStore(t)
	if _, err := store.DB().Exec("DROP TABLE channel_invites; PRAGMA user_version = 2"); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	var version, objects int
	if err := upgraded.DB().QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != SchemaVersion {
		t.Fatalf("schema version = %d, error = %v", version, err)
	}
	if err := upgraded.DB().QueryRow("SELECT count(*) FROM sqlite_master WHERE name IN ('channel_invites', 'idx_channel_invites_recipient')").Scan(&objects); err != nil || objects != 2 {
		t.Fatalf("channel invite table and index = %d, error = %v", objects, err)
	}
}

func TestChannelAccessMigration(t *testing.T) {
	store, path := openTestStore(t)
	if _, err := store.DB().Exec("ALTER TABLE channel_invites DROP COLUMN channel_access; PRAGMA user_version = 3"); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	var access string
	if err := upgraded.DB().QueryRow("SELECT dflt_value FROM pragma_table_info('channel_invites') WHERE name='channel_access'").Scan(&access); err != nil || access != "'agents'" {
		t.Fatalf("legacy access = %q, error = %v", access, err)
	}
}
