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
	h := NewHTTPHandler(cfg, res, NewServer(false), oh, crypto, nil)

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

	// Well-known path boundary check: must NOT match arbitrary suffixes without '/'
	req = httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource-evil", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for /.well-known/oauth-protected-resource-evil, got %d", rec.Code)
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

	// Non-object JSON array -> JSON-RPC -32600 Invalid Request (not -32700 Parse error)
	req = httptest.NewRequest(http.MethodPost, "/t/prod/mcp", strings.NewReader(`[1,2,3]`))
	req.Header.Set("Authorization", "Bearer valid-tok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `-32600`) {
		t.Fatalf("expected -32600 for JSON array, got %s", rec.Body.String())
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

func TestDynamicSealedAccessTokenOnHTTPAndCrossTargetRejection(t *testing.T) {
	mockREST := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer inner-rest-jwt" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// Include < and & to verify SetEscapeHTML(false)
		_, _ = w.Write([]byte(`{"expr":"a < b & c > d"}`))
	}))
	defer mockREST.Close()

	cfg := &config.Config{
		AllowDynamicTarget:       true,
		AllowInsecureDynamicHTTP: true,
		PublicURL:                "https://mcp.example.com",
		OAuthSecret:              []byte("secret-key-for-dynamic-http-tests"),
		AuthCodeTTL:              time.Minute,
		FlowTTL:                  5 * time.Minute,
		CORSOrigin:               "*",
	}
	res := target.NewResolver(cfg)
	st := store.NewMemoryStore()
	crypto, _ := oauth.NewCrypto(cfg.OAuthSecret, nil)
	oh := oauth.NewHandler(cfg, res, st, crypto, nil)
	h := NewHTTPHandler(cfg, res, NewServer(false), oh, crypto, nil)

	// Invalid ?target= without auth must return 400 (not 401 reflecting invalid target)
	badReq := httptest.NewRequest(http.MethodPost, "/mcp?target="+strings.ReplaceAll("ftp://evil.example/api/v1", ":", "%3A"), strings.NewReader(`{}`))
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid ?target= without auth, got %d", badRec.Code)
	}

	// Sealed at1.* token works on POST /mcp WITHOUT ?target=
	sealedAT, err := crypto.SealAccessToken(&oauth.SealedAccessPayload{
		TargetBaseURL:   mockREST.URL + "/api/v1",
		RESTAccessToken: "inner-rest-jwt",
	})
	if err != nil {
		t.Fatalf("SealAccessToken: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"idempiere_model_list_models","arguments":{}}}`))
	req.Header.Set("Authorization", "Bearer "+sealedAT)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with sealed at1.* token, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `\u003c`) || strings.Contains(rec.Body.String(), `\u0026`) {
		t.Fatalf("expected unescaped HTML chars in JSON response, got %s", rec.Body.String())
	}

	// Cross-target replay: sealed at1.* token used with a DIFFERENT ?target= must return 401
	replayReq := httptest.NewRequest(http.MethodPost, "/mcp?target=https://other.example.com/api/v1", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"server/discover"}`))
	replayReq.Header.Set("Authorization", "Bearer "+sealedAT)
	replayRec := httptest.NewRecorder()
	h.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on cross-target replay of at1.* token, got %d", replayRec.Code)
	}
}

func TestSlugifyDiacriticsAndAttachmentNormalization(t *testing.T) {
	cases := map[string]string{
		"Business Partner": "business-partner",
		"Facturación":      "facturacion",
		"Café & Menú":      "cafe-menu",
		"Über Groß":        "uber-gro",
		"Cafe\u0301":       "cafe",
		"Łódź":             "lodz",
	}
	for in, want := range cases {
		if got := Slugify(in); got != want {
			t.Errorf("Slugify(%q) = %q, want %q", in, got, want)
		}
	}

	// Unpadded base64url must be re-encoded as standard padded base64
	rawBytes := []byte{0xfb, 0xff, 0xfe, 0x01} // base64url uses '-' and '_'
	urlB64 := base64.RawURLEncoding.EncodeToString(rawBytes)
	stdB64 := base64.StdEncoding.EncodeToString(rawBytes)
	got, err := resolveAttachmentPayload(map[string]any{"data": urlB64, "name": "bin.dat"}, false)
	if err != nil || got["data"] != stdB64 {
		t.Fatalf("expected normalized StdEncoding %q, got %+v err=%v", stdB64, got, err)
	}

	// Stringified JSON object in 'data'
	gotStrJSON, err := resolveAttachmentPayload(map[string]any{
		"data": `{"name":"doc.txt","data":"` + urlB64 + `","overwrite":true}`,
	}, false)
	if err != nil || gotStrJSON["name"] != "doc.txt" || gotStrJSON["data"] != stdB64 || gotStrJSON["overwrite"] != true {
		t.Fatalf("stringified JSON attachment failed: %+v err=%v", gotStrJSON, err)
	}
}

func TestODataQueriesAndExplicitNullOptionalArgs(t *testing.T) {
	var seenRawQueries []string
	var seenHeaders []http.Header
	mockREST := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenRawQueries = append(seenRawQueries, r.URL.Path+"?"+r.URL.RawQuery)
		seenHeaders = append(seenHeaders, r.Header.Clone())
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer mockREST.Close()

	srv := NewServer(false)
	client := rest.NewClient(mockREST.URL, mockREST.Client())

	calls := []string{
		// Literal $top, $skip, $filter + negative clamping
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"idempiere_model_search_records","arguments":{"model":"C_Order","limit":-5,"offset":-2,"filter":"IsActive eq true"}}}`,
		// Info window sends $orderby (not $order_by)
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"idempiere_info_get_info_window_data","arguments":{"infoSlug":"Product Info","order_by":"Name"}}}`,
		// Explicit null optional args must NOT emit ?record_id=0 or X-ID-LogMigrationScript: N
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"idempiere_cache_reset","arguments":{"record_id":null}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"idempiere_execute_batch","arguments":{"data":{"ops":[]},"transaction":null}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"idempiere_model_create_record","arguments":{"model":"C_Order","data":{"Name":"A"},"logMigrationScript":null,"adempiereSys":null}}}`,
	}

	for _, raw := range calls {
		var req Request
		if err := json.Unmarshal([]byte(raw), &req); err != nil {
			t.Fatal(err)
		}
		resp, err := srv.Process(context.Background(), &req, "tok", client)
		if err != nil || resp.Error != nil {
			t.Fatalf("Process(%s) failed: resp=%+v err=%v", raw, resp, err)
		}
	}

	if seenRawQueries[0] != "/models/C_Order?$top=10&$skip=0&$filter=IsActive+eq+true" {
		t.Fatalf("unexpected model search query: %q", seenRawQueries[0])
	}
	if seenRawQueries[1] != "/infos/product-info?$page_no=0&$orderby=Name" {
		t.Fatalf("unexpected info window query: %q", seenRawQueries[1])
	}
	if seenRawQueries[2] != "/caches?" {
		t.Fatalf("expected no record_id query for null, got %q", seenRawQueries[2])
	}
	if seenRawQueries[3] != "/batch?" {
		t.Fatalf("expected no transaction query for null, got %q", seenRawQueries[3])
	}
	if seenHeaders[4].Get(rest.HeaderLogMigrationScript) != "" || seenHeaders[4].Get(rest.HeaderAdempiereSys) != "" {
		t.Fatalf("expected no migration headers for null args, got %v", seenHeaders[4])
	}
}

func TestStdioTransportAndContextCancel(t *testing.T) {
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

	// Verify RunStdio unblocks promptly on context cancellation even when stdin is idle
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()
	defer pw.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RunStdio(ctx, srv, client, "tok", pr, &bytes.Buffer{}, nil)
	}()
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("RunStdio did not exit promptly after context cancellation")
	}
}

func TestHTTPOversizedBodyReturns413(t *testing.T) {
	cfg := &config.Config{
		RestURL:     "https://erp.example.com/api/v1",
		PublicURL:   "https://mcp.example.com",
		OAuthSecret: []byte("secret-key-for-413-body-test-123"),
		AuthCodeTTL: time.Minute,
		FlowTTL:     5 * time.Minute,
		CORSOrigin:  "*",
	}
	res := target.NewResolver(cfg)
	st := store.NewMemoryStore()
	crypto, _ := oauth.NewCrypto(cfg.OAuthSecret, nil)
	oh := oauth.NewHandler(cfg, res, st, crypto, nil)
	h := NewHTTPHandler(cfg, res, NewServer(false), oh, crypto, nil)

	oversized := strings.Repeat("a", maxMCPBodyBytes+1)
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(oversized))
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized MCP body, got %d", rec.Code)
	}
}
