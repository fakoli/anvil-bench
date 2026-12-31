package api

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fakoli/anvil-bench/internal/health"
)

func TestHostHealthAndFleet(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "live"), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, value any) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	service := &ProbeHealthService{HostDirectory: dir}
	service.BackupLookup = service.LookupDrill
	ctx := context.Background()
	get := func() AdminHealthResponse {
		t.Helper()
		report, err := service.GetHealth(ctx, Caller{})
		if err != nil || len(report.Probes) != 6 || report.Backup == nil {
			t.Fatalf("unexpected report %+v %v", report, err)
		}
		return report
	}
	now := time.Now().In(time.FixedZone("sample", 3600))
	values := map[string]map[string]int64{}
	for _, name := range []string{"cloudflare_tunnel", "authelia", "bench-api", "bench-egress", "caddy_leaf_cert", "connect_gateway_cert"} {
		values[name] = map[string]int64{"value": 1, "latency_ms": 17}
	}
	values["caddy_leaf_cert"]["value"] = now.Add(10 * 24 * time.Hour).Unix()
	values["connect_gateway_cert"]["value"] = now.Add(10 * time.Hour).Unix()
	publish := func(at time.Time) { write("live/probes.json", map[string]any{"checked_at": at, "probes": values}) }
	for _, d := range []time.Duration{-91 * time.Second, time.Minute} {
		publish(now.Add(d))
		if get().Status != health.StatusUnhealthy || !service.FleetEdge(ctx).TelemetryUnavailable {
			t.Fatal("accepted stale or future report")
		}
	}
	publish(now)
	if r := get(); r.Status != health.StatusDegraded || r.Backup.Status != "unavailable" {
		t.Fatalf("missing drill: %+v", r)
	}
	receipt := map[string]any{"snapshot_id": "abcdef12", "snapshot_at": now.Add(-time.Minute), "verified_at": now, "scope": "isolated-restic-volume-v1"}
	write("drill.json", receipt)
	if r := get(); r.Status != health.StatusHealthy || !r.Backup.Healthy || !strings.Contains(r.Backup.Method, "isolated") || r.Probes[0].LatencyMS != 17 || r.Probes[0].CheckedAt.Location() != time.UTC || r.Backup.LastVerifiedAt.Location() != time.UTC {
		t.Fatalf("healthy report %+v", r)
	}
	if e := service.FleetEdge(ctx); e.TelemetryUnavailable || !e.AutheliaHealthy || !e.EgressProxyHealthy || !e.TunnelHealthy || e.ActiveConnectors != 1 || e.CaddyLeafExpiresInSeconds <= 0 || e.ConnectGatewayCertExpiresSeconds <= 0 {
		t.Fatalf("fleet %+v", e)
	}
	values["connect_gateway_cert"]["value"] = now.Add(time.Hour).Unix()
	publish(now)
	if get().Status != health.StatusDegraded {
		t.Fatal("missed restart window")
	}
	values["connect_gateway_cert"]["value"] = now.Add(-time.Hour).Unix()
	publish(now)
	if get().Status != health.StatusUnhealthy {
		t.Fatal("missed expired certificate")
	}
	values["cloudflare_tunnel"]["value"] = 0
	values["bench-egress"]["value"] = -1
	publish(now)
	if e := service.FleetEdge(ctx); e.TelemetryUnavailable || e.TunnelHealthy || e.EgressProxyHealthy {
		t.Fatalf("false healthy: %+v", e)
	}
	delete(values["caddy_leaf_cert"], "value")
	publish(now)
	if !service.FleetEdge(ctx).TelemetryUnavailable {
		t.Fatal("missing cert")
	}
	receipt["snapshot_at"] = now.Add(-10 * 24 * time.Hour)
	receipt["verified_at"] = now.Add(-8 * 24 * time.Hour)
	write("drill.json", receipt)
	if b := get().Backup; b.Healthy || b.Status != "degraded" {
		t.Fatal("accepted stale drill")
	}
	receipt["verified_at"] = now.Add(time.Hour)
	write("drill.json", receipt)
	if get().Backup.Status != "unavailable" {
		t.Fatal("accepted future drill")
	}
	receipt["verified_at"] = now
	receipt["snapshot_id"] = "private data"
	write("drill.json", receipt)
	if b := get().Backup; b.Healthy || b.LastSnapshotID != "" {
		t.Fatal("exposed invalid receipt")
	}
}
