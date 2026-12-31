package health

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"time"
)

// ReadObservation accepts only small, regular files from the configured
// operator directory. Never include contents or filesystem errors in responses.
func ReadObservation(path string, target any) error {
	raw, code, _ := readBoundedFile(path, 8192)
	if code == "" {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(target) == nil && dec.Decode(new(any)) == io.EOF {
			return nil
		}
	}
	return errors.New("health observation unavailable")
}

type observation struct {
	Value     *int64 `json:"value"`
	LatencyMS *int64 `json:"latency_ms"`
}

type hostProbe struct{ result ProbeResult }

func (p hostProbe) Name() string                      { return p.result.Name }
func (p hostProbe) Timeout() time.Duration            { return DefaultProbeTimeout }
func (p hostProbe) Check(context.Context) ProbeResult { return p.result }

// HostProbes reads one atomic generation per request. Only known names,
// measured counts, deadlines and timings may cross the daemon boundary.
func HostProbes(directory string, now time.Time) []Probe {
	var report struct {
		CheckedAt time.Time              `json:"checked_at"`
		Probes    map[string]observation `json:"probes"`
	}
	names := [...]string{"cloudflare_tunnel", "caddy_leaf_cert", "connect_gateway_cert", "authelia", "bench-egress", "bench-api"}
	err := ReadObservation(filepath.Join(directory, "live", "probes.json"), &report)
	age := now.Sub(report.CheckedAt)
	probes := make([]Probe, 0, len(names))
	for _, name := range names {
		result := ProbeResult{Name: name, CheckedAt: now, Status: StatusUnhealthy, ErrorCode: ErrCodeReadFailed}
		if err == nil && age >= 0 && age <= 90*time.Second && len(report.Probes) == len(names) {
			result.CheckedAt = report.CheckedAt.UTC()
			result = hostResult(result, report.Probes[name], now)
		}
		probes = append(probes, hostProbe{result})
	}
	return probes
}

func hostResult(res ProbeResult, sample observation, now time.Time) ProbeResult {
	res.ErrorCode = ErrCodeMalformedResponse
	if sample.Value == nil || sample.LatencyMS == nil || *sample.LatencyMS < 0 || *sample.LatencyMS > 90000 {
		return res
	}
	res.LatencyMS = *sample.LatencyMS
	value := *sample.Value
	if value == -1 {
		res.ErrorCode = ErrCodeDialFailed
		return res
	}
	switch res.Name {
	case "cloudflare_tunnel":
		if value < 0 || value > 65535 {
			return res
		}
		res.ActiveConnectors = intPtr(int(value))
		if value == 0 {
			res.ErrorCode = ErrCodeNoConnectors
			return res
		}
	case "caddy_leaf_cert", "connect_gateway_cert":
		if value <= 0 || value > 253402300799 {
			return res
		}
		gateway := res.Name == "connect_gateway_cert"
		threshold := DefaultCaddyLeafWarnThreshold
		if gateway {
			threshold = DefaultConnectRestartWindowThreshold
		}
		res.ErrorCode = ""
		return certificateResult(res, now, time.Time{}, time.Unix(value, 0), threshold, gateway)
	default:
		if value == 0 {
			res.ErrorCode = ErrCodeBadStatus
			return res
		}
		if value != 1 {
			return res
		}
	}
	res.Status = StatusHealthy
	res.ErrorCode = ""
	return res
}
