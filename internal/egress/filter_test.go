package egress

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestIsPublicUnicastIPRejectsIETFProtocolAssignments(t *testing.T) {
	denied := []string{
		"2001:5::1",             // EID space for LISP (2001:5::/32)
		"2001::1",               // Teredo
		"2001:1::1",             // Port Control Protocol anycast
		"2001:1::2",             // TURN anycast
		"2001:3::1",             // AMT
		"2001:4:112::1",         // AS112-v6
		"2001:2::1",             // Benchmarking
		"2001:10::1",            // ORCHID
		"2001:20::1",            // ORCHIDv2
		"2001:30::1",            // Drone Remote ID
		"2001:100::1",           // unallocated within 2001::/23
		"2001:1ff:ffff:ffff::1", // last /32 inside 2001::/23
		"2001:db8::1",           // documentation
		"3fff::1",               // documentation
	}
	for _, s := range denied {
		if IsPublicUnicastIP(netip.MustParseAddr(s)) {
			t.Errorf("IsPublicUnicastIP(%s) = true, want false", s)
		}
	}

	allowed := []string{
		"2001:200::1",          // first allocation after 2001::/23 (RIR space)
		"2001:4860:4860::8888", // public resolver
		"2606:4700:4700::1111", // public resolver
	}
	for _, s := range allowed {
		if !IsPublicUnicastIP(netip.MustParseAddr(s)) {
			t.Errorf("IsPublicUnicastIP(%s) = false, want true", s)
		}
	}
}

func TestResolveTargetRejectsIETFProtocolAssignmentRecords(t *testing.T) {
	resolver := &stubResolver{records: map[string][]netip.Addr{
		"eid.example.test":   {netip.MustParseAddr("2001:5::1")},
		"mixed.example.test": {netip.MustParseAddr("2606:4700:4700::1111"), netip.MustParseAddr("2001:5::1")},
	}}
	f, err := NewFilter(nil, resolver, 0)
	if err != nil {
		t.Fatalf("NewFilter: %v", err)
	}
	for _, host := range []string{"eid.example.test", "mixed.example.test", "[2001:5::1]", "2001:5::1"} {
		_, err := f.ResolveTarget(context.Background(), host, 443)
		var de *DenyError
		if !errors.As(err, &de) || de.Reason != DenyReasonDisallowedIP || !errors.Is(err, ErrDisallowedIP) {
			t.Errorf("ResolveTarget(%q): want disallowed_ip DenyError, got %v", host, err)
		}
	}
}

func TestDenyReasonTunnelLimitIsStable(t *testing.T) {
	if DenyReasonTunnelLimit != "tunnel_limit_exceeded" {
		t.Fatalf("DenyReasonTunnelLimit = %q", DenyReasonTunnelLimit)
	}
}
