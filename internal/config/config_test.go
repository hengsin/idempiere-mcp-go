package config

import (
	"testing"
)

func TestIsValidAlias(t *testing.T) {
	valid := []string{"prod", "uat-1", "site_2", "v1.0", "A0"}
	for _, a := range valid {
		if !IsValidAlias(a) {
			t.Errorf("expected alias %q to be valid", a)
		}
	}

	invalid := []string{"", ".", "..", ".hidden", "-dash", "_under", "a/b", "a b", "prod?x=1", "a..b/c"}
	for _, a := range invalid {
		if IsValidAlias(a) {
			t.Errorf("expected alias %q to be invalid", a)
		}
	}
}

func TestLoadValidationAndNewOptions(t *testing.T) {
	t.Setenv("MCP_TRANSPORT", "http")
	t.Setenv("IDEMPIERE_REST_URL", "https://erp.example.com/api/v1")
	t.Setenv("MCP_TRUST_PROXY_HOPS", "1")
	t.Setenv("MCP_DYNAMIC_ALLOWED_PORTS", "443,8443")
	t.Setenv("MCP_PUBLIC_URL", "https://mcp.example.com/")
	t.Setenv("MCP_TARGETS", "")
	t.Setenv("MCP_STATE_STORE", "memory")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load unexpected error: %v", err)
	}
	if cfg.TrustProxyHops != 1 {
		t.Fatalf("TrustProxyHops = %d, want 1", cfg.TrustProxyHops)
	}
	if len(cfg.AllowedDynamicPorts) != 2 || cfg.AllowedDynamicPorts[0] != "443" || cfg.AllowedDynamicPorts[1] != "8443" {
		t.Fatalf("AllowedDynamicPorts = %v", cfg.AllowedDynamicPorts)
	}
	if cfg.PublicURL != "https://mcp.example.com" {
		t.Fatalf("PublicURL = %q", cfg.PublicURL)
	}

	// Reject dot-dot alias in MCP_TARGETS
	t.Setenv("MCP_TARGETS", `{"..":"https://erp.example.com/api/v1"}`)
	if _, err := Load(""); err == nil {
		t.Fatal("expected error for '..' alias in MCP_TARGETS")
	}

	// Reject userinfo in MCP_PUBLIC_URL
	t.Setenv("MCP_TARGETS", "")
	t.Setenv("MCP_PUBLIC_URL", "https://user:pass@mcp.example.com")
	if _, err := Load(""); err == nil {
		t.Fatal("expected error for userinfo in MCP_PUBLIC_URL")
	}

	// Reject invalid dynamic port
	t.Setenv("MCP_PUBLIC_URL", "")
	t.Setenv("MCP_DYNAMIC_ALLOWED_PORTS", "443,99999")
	if _, err := Load(""); err == nil {
		t.Fatal("expected error for out-of-range port in MCP_DYNAMIC_ALLOWED_PORTS")
	}

	// Reject invalid Firestore collection with path separator
	t.Setenv("MCP_DYNAMIC_ALLOWED_PORTS", "")
	t.Setenv("MCP_STATE_STORE", "firestore")
	t.Setenv("FIRESTORE_PROJECT_ID", "demo-proj")
	t.Setenv("FIRESTORE_COLLECTION", "../evil")
	if _, err := Load(""); err == nil {
		t.Fatal("expected error for invalid FIRESTORE_COLLECTION")
	}
}
