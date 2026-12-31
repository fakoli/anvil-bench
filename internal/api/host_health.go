package api

import (
	"context"
	"errors"
	"path/filepath"
	"regexp"
	"time"

	"github.com/fakoli/anvil-bench/internal/health"
)

var drillSnapshotID = regexp.MustCompile("^[0-9a-f]{8}([0-9a-f]{56})?$")

// LookupDrill accepts a completion receipt for a disposable volume only.
// Live workspace coverage cannot be inferred from this exercise.
func (p *ProbeHealthService) LookupDrill(context.Context) (*BackupHealthSummary, error) {
	var receipt struct {
		SnapshotID string    `json:"snapshot_id"`
		SnapshotAt time.Time `json:"snapshot_at"`
		VerifiedAt time.Time `json:"verified_at"`
		Scope      string    `json:"scope"`
	}
	err := health.ReadObservation(filepath.Join(p.HostDirectory, "drill.json"), &receipt)
	now := time.Now()
	if err != nil || receipt.Scope != "isolated-restic-volume-v1" || !drillSnapshotID.MatchString(receipt.SnapshotID) || receipt.SnapshotAt.IsZero() || receipt.VerifiedAt.Before(receipt.SnapshotAt) || receipt.VerifiedAt.After(now) {
		return nil, errors.New("invalid or missing restore drill")
	}
	receipt.SnapshotAt = receipt.SnapshotAt.UTC()
	receipt.VerifiedAt = receipt.VerifiedAt.UTC()
	summary := &BackupHealthSummary{
		Method:         "restic · isolated sample bench",
		LastSnapshotID: receipt.SnapshotID,
		LastSnapshotAt: &receipt.SnapshotAt,
		LastVerifiedAt: &receipt.VerifiedAt,
		Status:         "healthy", Healthy: true, PreservesDataDir: true,
	}
	if now.Sub(receipt.VerifiedAt) > 7*24*time.Hour {
		summary.Status = "degraded"
		summary.Healthy = false
	}
	return summary, nil
}

// FleetEdge uses the same observations and thresholds as System health.
// Fleet has no representation for an unknown expiry or connector count.
func (p *ProbeHealthService) FleetEdge(ctx context.Context) FleetEdgeStatus {
	edge := FleetEdgeStatus{TelemetryUnavailable: true}
	if p.HostDirectory == "" {
		return edge
	}
	probes := health.HostProbes(p.HostDirectory, time.Now().UTC())
	for _, probe := range p.Probes {
		if probe != nil && probe.Name() == "bench-proxy" {
			probes = append(probes, probe)
		}
	}
	report := health.RunAll(ctx, probes...)
	var tunnel, caddy, gateway bool
	for _, probe := range report.Probes {
		healthy := probe.Status == health.StatusHealthy
		switch probe.Name {
		case "cloudflare_tunnel":
			if probe.ActiveConnectors != nil {
				edge.TunnelHealthy = healthy
				edge.ActiveConnectors = *probe.ActiveConnectors
				tunnel = true
			}
		case "caddy_leaf_cert":
			if probe.SecondsToExpiry != nil {
				edge.CaddyLeafExpiresInSeconds = *probe.SecondsToExpiry
				caddy = true
			}
		case "connect_gateway_cert":
			if probe.SecondsToExpiry != nil {
				edge.ConnectGatewayCertExpiresSeconds = *probe.SecondsToExpiry
				gateway = true
			}
		case "authelia":
			edge.AutheliaHealthy = healthy
		case "bench-proxy":
			edge.ProxyHealthy = healthy
		case "bench-egress":
			edge.EgressProxyHealthy = healthy
		}
	}
	edge.TelemetryUnavailable = !(tunnel && caddy && gateway)
	return edge
}
