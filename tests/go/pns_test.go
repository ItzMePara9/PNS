package pns_test

import (
	"strings"
	"testing"
	"time"

	"github.com/ItzMePara/pns/internal/auth"
	"github.com/ItzMePara/pns/internal/firewall"
	"github.com/ItzMePara/pns/internal/forwarding"
)

func TestArgon2idPasswordHashAndVerify(t *testing.T) {
	hash, err := auth.HashPassword("EnterprisePNS#2026")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("expected argon2id prefix, got %s", hash)
	}
	ok, err := auth.VerifyPassword("EnterprisePNS#2026", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password verification")
	}
	ok, _ = auth.VerifyPassword("wrong-password", hash)
	if ok {
		t.Fatalf("expected mismatched password to fail")
	}
}

func TestPortSpecParsingAndConflicts(t *testing.T) {
	spans, err := forwarding.ParsePortSpec("80, 443, 8080, 25565-25575")
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if len(spans) != 4 || spans[3].Start != 25565 || spans[3].End != 25575 {
		t.Fatalf("unexpected spans: %+v", spans)
	}
	if _, err := forwarding.ParsePortSpec("25565, 25560-25570"); err == nil {
		t.Fatalf("expected overlap error")
	}
	existing := []forwarding.ExistingAllocation{
		{Name: "Existing MC", Protocol: forwarding.ProtoTCP, PortStart: 25565, PortEnd: 25565},
	}
	if err := forwarding.CheckConflicts(forwarding.PortSpan{Start: 25565, End: 25565}, forwarding.ProtoBoth, existing, false); err == nil {
		t.Fatalf("expected conflict error for tcp+both overlap")
	}
	// UDP on same port when existing is TCP should succeed
	if err := forwarding.CheckConflicts(forwarding.PortSpan{Start: 25565, End: 25565}, forwarding.ProtoUDP, existing, false); err != nil {
		t.Fatalf("unexpected conflict between tcp and udp: %v", err)
	}
}

func TestNftablesIsolatedRulesetRendering(t *testing.T) {
	ruleset, err := firewall.RenderNftablesRuleset("pns0", 51820, "10.200.0.0/24", []firewall.ForwardRule{
		{
			ID:              "rule_1",
			Protocol:        "both",
			PublicIP:        "198.51.100.14",
			PublicPortStart: 25565,
			PublicPortEnd:   25565,
			TargetPortStart: 25565,
			TargetPortEnd:   25565,
			ClientTunnelIP:  "10.200.0.2",
			SourceCIDR:      "0.0.0.0/0",
		},
	})
	if err != nil {
		t.Fatalf("render failed: %v", err)
	}
	if !strings.Contains(ruleset, "table ip pns_nat") || !strings.Contains(ruleset, "dnat to 10.200.0.2:25565") {
		t.Fatalf("missing DNAT rule in output:\n%s", ruleset)
	}
	if !strings.Contains(ruleset, `oifname "pns0" ip daddr 10.200.0.0/24 counter masquerade`) {
		t.Fatalf("missing SNAT masquerade anti-asymmetric routing rule")
	}
}

func TestRateLimiter(t *testing.T) {
	rl := auth.NewRateLimiter(2, time.Minute)
	rl.RecordFailure("10.0.0.1")
	rl.RecordFailure("10.0.0.1")
	allowed, _ := rl.Allow("10.0.0.1")
	if allowed {
		t.Fatalf("expected rate limiter to block 3rd attempt")
	}
	rl.Reset("10.0.0.1")
	if ok, _ := rl.Allow("10.0.0.1"); !ok {
		t.Fatalf("expected rate limiter reset to allow attempt")
	}
}
