package oauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hengsin/idempiere-mcp-go/internal/config"
	"github.com/hengsin/idempiere-mcp-go/internal/store"
	"github.com/hengsin/idempiere-mcp-go/internal/target"
)

func TestDCRAndRefreshCrypto(t *testing.T) {
	c, err := NewCrypto([]byte("super-secret-master-key-for-testing"), []string{"myapp"})
	if err != nil {
		t.Fatalf("NewCrypto: %v", err)
	}

	reg, err := c.RegisterClient(map[string]any{
		"client_name":   "Test Client",
		"redirect_uris": []any{"http://127.0.0.1:4000/callback", "myapp://oauth/cb"},
	})
	if err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}

	resolved, err := c.ResolveClient(reg.ClientID)
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	if resolved.ClientName != "Test Client" {
		t.Fatalf("unexpected client name: %q", resolved.ClientName)
	}
	if !resolved.IsRedirectURIAllowed("http://127.0.0.1:54321/callback", []string{"myapp"}) {
		t.Fatal("expected loopback dynamic port match")
	}
	if resolved.IsRedirectURIAllowed("https://evil.example.com/callback", []string{"myapp"}) {
		t.Fatal("expected unregistered redirect URI to be rejected")
	}

	// Tamper check
	if _, err := c.ResolveClient(reg.ClientID + "x"); err == nil {
		t.Fatal("expected tampered client_id to fail")
	}

	// Blocked scheme
	if _, err := c.RegisterClient(map[string]any{
		"redirect_uris": []any{"javascript:alert(1)"},
	}); err == nil {
		t.Fatal("expected javascript: redirect_uri to be rejected")
	}

	// Refresh token AEAD seal/open/tamper
	sealed, err := c.SealRefreshToken(&SealedRefreshPayload{
		TargetAlias:      "prod",
		TargetBaseURL:    "https://erp.acme.com/api/v1",
		RESTRefreshToken: "rest-rt-abc",
		ClientID:         11,
		UserID:           101,
	})
	if err != nil {
		t.Fatalf("SealRefreshToken: %v", err)
	}
	opened, err := c.OpenRefreshToken(sealed)
	if err != nil {
		t.Fatalf("OpenRefreshToken: %v", err)
	}
	if opened.RESTRefreshToken != "rest-rt-abc" || opened.ClientID != 11 || opened.UserID != 101 || opened.TargetAlias != "prod" {
		t.Fatalf("unexpected unsealed payload: %+v", opened)
	}
	if _, err := c.OpenRefreshToken(sealed + "A"); err == nil {
		t.Fatal("expected tampered refresh token to fail")
	}
}

func TestEndToEndOAuth21Flow(t *testing.T) {
	// Mock iDempiere REST backend
	restMux := http.NewServeMux()
	restMux.HandleFunc("/api/v1/auth/tokens", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["userName"] != "GardenAdmin" || body["password"] != "secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":   "pre-auth-jwt",
				"clients": []map[string]any{{"id": 11, "name": "GardenWorld"}},
			})
			return
		}
		if r.Method == http.MethodPut {
			if r.Header.Get("Authorization") != "Bearer pre-auth-jwt" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":         "final-access-jwt",
				"refresh_token": "rest-refresh-1",
				"clientId":      11,
				"userId":        101,
			})
			return
		}
	})
	restMux.HandleFunc("/api/v1/auth/roles", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"roles": []map[string]any{{"id": 102, "name": "GardenWorld Admin"}}})
	})
	restMux.HandleFunc("/api/v1/auth/organizations", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"organizations": []map[string]any{{"id": 11, "name": "HQ"}}})
	})
	restMux.HandleFunc("/api/v1/auth/warehouses", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"warehouses": []map[string]any{{"id": 103, "name": "HQ Warehouse"}}})
	})
	restMux.HandleFunc("/api/v1/auth/language", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"AD_Language": "en_US"})
	})
	restMux.HandleFunc("/api/v1/auth/refresh", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["refresh_token"] != "rest-refresh-1" || int(body["clientId"].(float64)) != 11 || int(body["userId"].(float64)) != 101 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":         "final-access-jwt-2",
			"refresh_token": "rest-refresh-2",
		})
	})
	mockREST := httptest.NewServer(restMux)
	defer mockREST.Close()

	cfg := &config.Config{
		RestURL:     mockREST.URL + "/api/v1",
		PublicURL:   "https://mcp.example.com",
		OAuthSecret: []byte("test-oauth-secret-key-1234567890"),
		AuthCodeTTL: 2 * time.Minute,
		FlowTTL:     10 * time.Minute,
		CORSOrigin:  "*",
	}
	st := store.NewMemoryStore()
	crypto, _ := NewCrypto(cfg.OAuthSecret, nil)
	h := NewHandler(cfg, target.NewResolver(cfg), st, crypto, nil)

	// 1. Dynamic Client Registration
	regReq := httptest.NewRequest(http.MethodPost, "/oauth/register",
		strings.NewReader(`{"client_name":"CLI","redirect_uris":["http://127.0.0.1:9999/cb"]}`))
	regRec := httptest.NewRecorder()
	h.HandleRegister(regRec, regReq, "")
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register status = %d, body = %s", regRec.Code, regRec.Body.String())
	}
	var regResp struct {
		ClientID string `json:"client_id"`
	}
	_ = json.Unmarshal(regRec.Body.Bytes(), &regResp)

	// 2. GET /oauth/authorize
	verifier := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOP"
	challenge := SHA256Base64URL(verifier)
	authzURL := "/oauth/authorize?response_type=code&client_id=" + url.QueryEscape(regResp.ClientID) +
		"&redirect_uri=" + url.QueryEscape("http://127.0.0.1:9999/cb") +
		"&code_challenge=" + url.QueryEscape(challenge) +
		"&code_challenge_method=S256&state=xyz"
	authzReq := httptest.NewRequest(http.MethodGet, authzURL, nil)
	authzRec := httptest.NewRecorder()
	h.HandleAuthorize(authzRec, authzReq, "")
	if authzRec.Code != http.StatusOK {
		t.Fatalf("authorize status = %d, body = %s", authzRec.Code, authzRec.Body.String())
	}
	cookies := authzRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected flow cookie")
	}

	flowID := extractHiddenInput(t, authzRec.Body.String(), "flow_id")
	csrf := extractHiddenInput(t, authzRec.Body.String(), "csrf_token")

	// 3. POST /oauth/login/password
	loginForm := url.Values{
		"flow_id":    {flowID},
		"csrf_token": {csrf},
		"username":   {"GardenAdmin"},
		"password":   {"secret"},
	}
	loginReq := httptest.NewRequest(http.MethodPost, "/oauth/login/password", strings.NewReader(loginForm.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		loginReq.AddCookie(c)
	}
	loginRec := httptest.NewRecorder()
	h.HandleLoginPassword(loginRec, loginReq, "")
	if loginRec.Code != http.StatusOK || !strings.Contains(loginRec.Body.String(), "GardenWorld Admin") {
		t.Fatalf("login failed: status=%d body=%s", loginRec.Code, loginRec.Body.String())
	}

	// 4. POST /oauth/consent (approve)
	consentForm := url.Values{
		"flow_id":        {flowID},
		"csrf_token":     {csrf},
		"decision":       {"approve"},
		"ad_client_id":   {"11"},
		"ad_role_id":     {"102"},
		"ad_org_id":      {"11"},
		"m_warehouse_id": {"103"},
		"ad_language":    {"en_US"},
	}
	consentReq := httptest.NewRequest(http.MethodPost, "/oauth/consent", strings.NewReader(consentForm.Encode()))
	consentReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		consentReq.AddCookie(c)
	}
	consentRec := httptest.NewRecorder()
	h.HandleConsent(consentRec, consentReq, "")
	if consentRec.Code != http.StatusFound {
		t.Fatalf("consent status = %d, body = %s", consentRec.Code, consentRec.Body.String())
	}
	loc, _ := url.Parse(consentRec.Header().Get("Location"))
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "xyz" {
		t.Fatalf("unexpected redirect location: %s", loc.String())
	}

	// 5. POST /oauth/token (authorization_code)
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"code_verifier": {verifier},
		"redirect_uri":  {"http://127.0.0.1:9999/cb"},
		"client_id":     {regResp.ClientID},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRec := httptest.NewRecorder()
	h.HandleToken(tokRec, tokReq, "")
	if tokRec.Code != http.StatusOK {
		t.Fatalf("token status = %d, body = %s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)
	if tokResp.AccessToken != "final-access-jwt" || !strings.HasPrefix(tokResp.RefreshToken, refreshTokenPrefix) {
		t.Fatalf("unexpected token response: %+v", tokResp)
	}

	// 6. Replay of authorization code must fail
	replayReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayRec := httptest.NewRecorder()
	h.HandleToken(replayRec, replayReq, "")
	if replayRec.Code != http.StatusBadRequest {
		t.Fatalf("expected replay to fail with 400, got %d", replayRec.Code)
	}

	// 7. POST /oauth/token (refresh_token)
	refForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokResp.RefreshToken},
	}
	refReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(refForm.Encode()))
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refRec := httptest.NewRecorder()
	h.HandleToken(refRec, refReq, "")
	if refRec.Code != http.StatusOK {
		t.Fatalf("refresh status = %d, body = %s", refRec.Code, refRec.Body.String())
	}
	var refResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(refRec.Body.Bytes(), &refResp)
	if refResp.AccessToken != "final-access-jwt-2" || refResp.RefreshToken == "" {
		t.Fatalf("unexpected refresh response: %+v", refResp)
	}
}

func extractHiddenInput(t *testing.T, html, name string) string {
	t.Helper()
	marker := `name="` + name + `" value="`
	idx := strings.Index(html, marker)
	if idx < 0 {
		t.Fatalf("hidden input %q not found in html", name)
	}
	rest := html[idx+len(marker):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		t.Fatalf("unterminated hidden input %q", name)
	}
	return rest[:end]
}
