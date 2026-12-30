package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hengsin/idempiere-mcp-go/internal/config"
	"github.com/hengsin/idempiere-mcp-go/internal/oauth"
	"github.com/hengsin/idempiere-mcp-go/internal/rest"
	"github.com/hengsin/idempiere-mcp-go/internal/store"
	"github.com/hengsin/idempiere-mcp-go/internal/target"
)

func TestToolCatalogParityAndNoLegacyAuth(t *testing.T) {
	srv := NewServer(false)
	tools := srv.Tools()
	if len(tools) != 85 {
		t.Fatalf("expected 85 tools, got %d", len(tools))
	}

	seen := map[string]bool{}
	for _, tool := range tools {
		if seen[tool.Name] {
			t.Fatalf("duplicate tool name: %s", tool.Name)
		}
		seen[tool.Name] = true
		if _, ok := srv.handlers[tool.Name]; !ok {
			t.Fatalf("tool %s missing handler", tool.Name)
		}
		if strings.HasPrefix(tool.Name, "idempiere_auth_") {
			t.Fatalf("legacy auth tool should be omitted: %s", tool.Name)
		}
		if _, has := tool.InputSchema.Properties["_authorization_bearer"]; has {
			t.Fatalf("tool %s must not expose _authorization_bearer", tool.Name)
		}
		if _, has := tool.InputSchema.Properties["_authorization_bearer_token"]; has {
			t.Fatalf("tool %s must not expose _authorization_bearer_token", tool.Name)
		}
	}
	for name := range srv.handlers {
		if !seen[name] {
			t.Fatalf("handler %s missing from tool catalog", name)
		}
	}
}

func TestAttachmentSecurityModes(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "note.txt")
	if err := os.WriteFile(p, []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}

	// HTTP mode must reject local paths and remote URLs
	if _, err := resolveAttachmentPayload(map[string]any{"data": p}, false); err == nil {
		t.Fatal("expected HTTP mode to reject local file path")
	}
	if _, err := resolveAttachmentPayload(map[string]any{"data": "https://example.com/secret"}, false); err == nil {
		t.Fatal("expected HTTP mode to reject remote URL")
	}
	b64 := base64.StdEncoding.EncodeToString([]byte("hello"))
	got, err := resolveAttachmentPayload(map[string]any{"data": b64, "name": "note.txt"}, false)
	if err != nil || got["name"] != "note.txt" || got["data"] != b64 {
		t.Fatalf("HTTP mode base64 failed: %+v err=%v", got, err)
	}

	// stdio mode allows local file paths
	gotLocal, err := resolveAttachmentPayload(map[string]any{"data": p}, true)
	if err != nil || gotLocal["name"] != "note.txt" || gotLocal["data"] != b64 {
		t.Fatalf("stdio mode local file failed: %+v err=%v", gotLocal, err)
	}
}

func TestHTTPStatelessProtocolAndAllowlist(t *testing.T) {
	mockREST := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer valid-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/v1/models/C_Order" {
			_ = json.NewEncoder(w).Encode(map[string]any{"records": []map[string]any{{"id": 100}}})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockREST.Close()

	cfg := &config.Config{
		Targets:     map[string]string{"prod": mockREST.URL + "/api/v1"},
		PublicURL:   "https://mcp.example.com",
		OAuthSecret: []byte("secret-key-for-http-tests-123456"),
		AuthCodeTTL: time.Minute,
		FlowTTL:     5 * time.Minute,
		CORSOrigin:  "*",
	}
	res := target.NewResolver(cfg)
	st := store.NewMemoryStore()
	crypto, _ := oauth.NewCrypto(cfg.OAuthSecret, nil)
	oh := oauth.NewHandler(cfg, res, st, crypto, nil)
	h := NewHTTPHandler(cfg, res, NewServer(false), oh, nil)

	// Missing bearer token -> 401 with RFC 9728 WWW-Authenticate pointing to /t/prod
	req := httptest.NewRequest(http.MethodPost, "/t/prod/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"server/discover"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("WWW-Authenticate"), "/t/prod/.well-known/oauth-protected-resource") {
		t.Fatalf("unexpected WWW-Authenticate: %q", rec.Header().Get("WWW-Authenticate"))
	}

	// Trailing slash works with zero redirect
	req = httptest.NewRequest(http.MethodPost, "/t/prod/mcp/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"server/discover"}`))
	req.Header.Set("Authorization", "Bearer valid-tok")
	req.Header.Set(HeaderProtocolVersion, ProtocolVersion)
	req.Header.Set(HeaderMethod, "server/discover")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"protocolVersion":"2026-07-28"`) {
		t.Fatalf("discover failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Legacy initialize rejected
	req = httptest.NewRequest(http.MethodPost, "/t/prod/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"initialize"}`))
	req.Header.Set("Authorization", "Bearer valid-tok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `-32022`) {
		t.Fatalf("expected -32022 for legacy initialize, got %s", rec.Body.String())
	}

	// Header mismatch rejected (SEP-2243)
	req = httptest.NewRequest(http.MethodPost, "/t/prod/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`))
	req.Header.Set("Authorization", "Bearer valid-tok")
	req.Header.Set(HeaderMethod, "tools/call")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `-32020`) {
		t.Fatalf("expected -32020 for header mismatch, got %s", rec.Body.String())
	}

	// Downstream 401 propagates to HTTP 401 + WWW-Authenticate
	req = httptest.NewRequest(http.MethodPost, "/t/prod/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"idempiere_model_search_records","arguments":{"model":"C_Order"}}}`))
	req.Header.Set("Authorization", "Bearer expired-tok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("expected 401 invalid_token propagation, got code=%d hdr=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	// DELETE /mcp and GET /mcp -> 405
	for _, m := range []string{http.MethodGet, http.MethodDelete} {
		r := httptest.NewRequest(m, "/t/prod/mcp", nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s /t/prod/mcp expected 405, got %d", m, w.Code)
		}
	}

	// Notification -> 202
	req = httptest.NewRequest(http.MethodPost, "/t/prod/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	req.Header.Set("Authorization", "Bearer valid-tok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for notification, got %d", rec.Code)
	}
}

func TestStdioTransport(t *testing.T) {
	mockREST := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"models": []string{"C_Order"}})
	}))
	defer mockREST.Close()

	srv := NewServer(true)
	client := rest.NewClient(mockREST.URL, mockREST.Client())

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"server/discover"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"idempiere_model_list_models","arguments":{}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := RunStdio(context.Background(), srv, client, "tok", strings.NewReader(input), &out, nil); err != nil {
		t.Fatalf("RunStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses (notification ignored), got %d: %s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], "2026-07-28") || !strings.Contains(lines[1], "C_Order") {
		t.Fatalf("unexpected stdio output: %v", lines)
	}
}
