package db

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

	// Verify all 7 canonical tables exist.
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

	// Ensure no stray temp files remain in mirrorDir.
	entries, err := os.ReadDir(mirrorDir)
	if err != nil {
		t.Fatalf("readdir mirrorDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "owners.json" {
		t.Fatalf("unexpected files in mirrorDir: %v", entries)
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

	if _, err := st.AppendAuditEvent(ctx, AuditEvent{
		Actor:     "operator",
		Action:    "bench.check",
		SandboxID: "missing-bench",
		Outcome:   "ok",
	}); err == nil {
		t.Fatal("AppendAuditEvent with missing sandbox_id succeeded, want FK error")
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
