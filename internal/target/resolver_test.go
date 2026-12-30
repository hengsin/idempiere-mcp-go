package target

import (
	"net/netip"
	"testing"

	"github.com/hengsin/idempiere-mcp-go/internal/config"
)

func TestValidateDynamicURL(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"https://erp.example.com", "https://erp.example.com/api/v1"},
		{"https://erp.example.com/api/v1/", "https://erp.example.com/api/v1"},
		{"https://erp.example.com:8443/idempiere/api/v1", "https://erp.example.com:8443/idempiere/api/v1"},
	}
	for _, tc := range valid {
		got, err := ValidateDynamicURL(tc.in, false)
		if err != nil {
			t.Errorf("ValidateDynamicURL(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ValidateDynamicURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"http://erp.example.com/api/v1",
		"ftp://erp.example.com/api/v1",
		"https://user:pass@erp.example.com/api/v1",
		"https://erp.example.com/api/v1?foo=bar",
		"https://erp.example.com/api/v1#frag",
		"https://localhost/api/v1",
		"https://sub.localhost/api/v1",
		"https://service.internal/api/v1",
		"https://127.0.0.1/api/v1",
		"https://169.254.169.254/latest/meta-data",
		"https://10.0.0.5/api/v1",
		"https://172.16.0.1/api/v1",
		"https://192.168.1.10/api/v1",
		"https://[::1]/api/v1",
		"https://[::ffff:127.0.0.1]/api/v1",
		"https://[fc00::1]/api/v1",
		"https://[fe80::1]/api/v1",
	}
	for _, raw := range invalid {
		if got, err := ValidateDynamicURL(raw, false); err == nil {
			t.Errorf("ValidateDynamicURL(%q) succeeded with %q, expected error", raw, got)
		}
	}
}

func TestIsBlockedAddr(t *testing.T) {
	blocked := []string{
		"0.0.0.0", "127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.254",
		"192.168.0.1", "169.254.169.254", "100.64.0.1", "224.0.0.1",
		"::", "::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "fc00::1", "fe80::1",
	}
	for _, s := range blocked {
		if !IsBlockedAddr(netip.MustParseAddr(s)) {
			t.Errorf("expected %s to be blocked", s)
		}
	}

	allowed := []string{
		"8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, s := range allowed {
		if IsBlockedAddr(netip.MustParseAddr(s)) {
			t.Errorf("expected %s to be allowed", s)
		}
	}
}

func TestResolverModes(t *testing.T) {
	rSingle := NewResolver(&config.Config{RestURL: "https://erp.acme.com/api/v1"})
	if rSingle.Mode() != ModeSingle {
		t.Fatalf("expected single mode, got %s", rSingle.Mode())
	}
	if _, err := rSingle.ResolveDynamic("https://other.example.com/api/v1"); err == nil {
		t.Fatal("expected dynamic URL to be rejected when disabled")
	}

	rAllow := NewResolver(&config.Config{
		Targets: map[string]string{"prod": "https://prod.acme.com/api/v1", "uat": "https://uat.acme.com/api/v1"},
	})
	if rAllow.Mode() != ModeAllowlist {
		t.Fatalf("expected allowlist mode, got %s", rAllow.Mode())
	}
	res, err := rAllow.ResolveFromParams("prod", "")
	if err != nil || res.BaseURL != "https://prod.acme.com/api/v1" || res.Alias != "prod" {
		t.Fatalf("unexpected allowlist resolution: %+v, err=%v", res, err)
	}
	if _, err := rAllow.ResolveFromParams("unknown", ""); err == nil {
		t.Fatal("expected error for unknown alias")
	}
}
