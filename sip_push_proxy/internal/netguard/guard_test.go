package netguard

import (
	"context"
	"net/netip"
	"testing"
)

func TestIsPublicIPBlocksNonPublicRanges(t *testing.T) {
	g := Guard{}
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.10",
		"100.64.0.1",
		"169.254.169.254",
		"0.0.0.0",
		"224.0.0.1",
		"192.0.2.1",
		"::1",
		"fc00::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:192.168.1.1",
	}
	for _, raw := range blocked {
		if g.IsPublicIP(netip.MustParseAddr(raw)) {
			t.Errorf("expected %s to be blocked", raw)
		}
	}
	allowed := []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "2606:4700:4700::1111"}
	for _, raw := range allowed {
		if !g.IsPublicIP(netip.MustParseAddr(raw)) {
			t.Errorf("expected %s to be allowed", raw)
		}
	}
}

func TestResolveBlocksPrivateLiteral(t *testing.T) {
	g := Guard{}
	if _, _, err := g.Resolve(context.Background(), "192.168.1.10:5060"); err == nil {
		t.Fatal("expected private IP literal to be rejected")
	}
	if _, _, err := g.Resolve(context.Background(), "127.0.0.1:5060"); err == nil {
		t.Fatal("expected loopback IP literal to be rejected")
	}
	resolved, _, err := g.Resolve(context.Background(), "1.1.1.1:5061")
	if err != nil || resolved != "1.1.1.1:5061" {
		t.Fatalf("expected public IP literal to succeed, got %q err=%v", resolved, err)
	}
}
