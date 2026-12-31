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

	// 8. Refresh with wrong client_id must be rejected
	wrongClientForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refResp.RefreshToken},
		"client_id":     {"mcp1.wrong.client"},
	}
	wrongClientReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(wrongClientForm.Encode()))
	wrongClientReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wrongClientRec := httptest.NewRecorder()
	h.HandleToken(wrongClientRec, wrongClientReq, "")
	if wrongClientRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched client_id on refresh, got %d: %s", wrongClientRec.Code, wrongClientRec.Body.String())
	}
}

func TestProxyTrustAndOriginResolution(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://mcp.local/mcp", nil)
	req.RemoteAddr = "198.51.100.10:12345"
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 198.51.100.20")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "spoofed.evil.example")

	// With trustProxyHops == 0, ignore X-Forwarded-* headers completely
	if got := ExtractClientIP(req, 0); got != "198.51.100.10" {
		t.Fatalf("ExtractClientIP(hops=0) = %q, want 198.51.100.10", got)
	}
	if got := ResolvePublicOrigin(req, "", 0); got != "http://mcp.local" {
		t.Fatalf("ResolvePublicOrigin(hops=0) = %q, want http://mcp.local", got)
	}

	// With trustProxyHops == 1 (e.g. Cloud Run), pick the right-most proxy-appended IP and honor X-Forwarded-*
	if got := ExtractClientIP(req, 1); got != "198.51.100.20" {
		t.Fatalf("ExtractClientIP(hops=1) = %q, want 198.51.100.20", got)
	}
	if got := ResolvePublicOrigin(req, "", 1); got != "https://spoofed.evil.example" {
		t.Fatalf("ResolvePublicOrigin(hops=1) = %q, want https://spoofed.evil.example", got)
	}
	// Explicit PublicURL always wins
	if got := ResolvePublicOrigin(req, "https://canonical.example.com", 1); got != "https://canonical.example.com" {
		t.Fatalf("ResolvePublicOrigin(explicit) = %q", got)
	}
}

func TestDynamicSealedAccessTokenRefreshRevokeAndResourceBinding(t *testing.T) {
	var logoutCalled bool
	restMux := http.NewServeMux()
	restMux.HandleFunc("/api/v1/auth/tokens", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":   "pre-jwt",
				"clients": []map[string]any{{"id": 11, "name": "GardenWorld"}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":         "dyn-access-1",
			"refresh_token": "dyn-refresh-1",
			"clientId":      11,
			"userId":        101,
		})
	})
	restMux.HandleFunc("/api/v1/auth/roles", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"roles": []map[string]any{{"id": 102, "name": "Admin"}}})
	})
	restMux.HandleFunc("/api/v1/auth/organizations", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"organizations": []map[string]any{{"id": 11, "name": "HQ"}}})
	})
	restMux.HandleFunc("/api/v1/auth/warehouses", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"warehouses": []map[string]any{}})
	})
	restMux.HandleFunc("/api/v1/auth/language", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"AD_Language": "en_US"})
	})
	restMux.HandleFunc("/api/v1/auth/refresh", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":         "dyn-access-2",
			"refresh_token": "dyn-refresh-2",
		})
	})
	restMux.HandleFunc("/api/v1/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		logoutCalled = true
		w.WriteHeader(http.StatusOK)
	})
	mockREST := httptest.NewServer(restMux)
	defer mockREST.Close()

	cfg := &config.Config{
		AllowDynamicTarget:       true,
		AllowInsecureDynamicHTTP: true, // dev test against httptest loopback
		PublicURL:                "https://mcp.example.com",
		OAuthSecret:              []byte("dynamic-oauth-test-secret-123456"),
		AuthCodeTTL:              2 * time.Minute,
		FlowTTL:                  10 * time.Minute,
		CORSOrigin:               "*",
	}
	st := store.NewMemoryStore()
	crypto, _ := NewCrypto(cfg.OAuthSecret, nil)
	h := NewHandler(cfg, target.NewResolver(cfg), st, crypto, nil)

	// Register client with multi-byte UTF-8 name > 128 runes to test rune-safe truncation
	longName := strings.Repeat("é", 150)
	reg, err := crypto.RegisterClient(map[string]any{
		"client_name":   longName,
		"redirect_uris": []any{"http://127.0.0.1:9999/cb"},
	})
	if err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	if len([]rune(reg.ClientName)) != maxClientNameLen {
		t.Fatalf("expected %d runes, got %d", maxClientNameLen, len([]rune(reg.ClientName)))
	}

	// Start authorize WITHOUT ?target= (user enters target_url in login form) + RFC 8707 resource
	verifier := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOP"
	challenge := SHA256Base64URL(verifier)
	authzURL := "/oauth/authorize?response_type=code&client_id=" + url.QueryEscape(reg.ClientID) +
		"&redirect_uri=" + url.QueryEscape("http://127.0.0.1:9999/cb") +
		"&code_challenge=" + url.QueryEscape(challenge) +
		"&code_challenge_method=S256&resource=" + url.QueryEscape("https://mcp.example.com/mcp")
	authzReq := httptest.NewRequest(http.MethodGet, authzURL, nil)
	authzRec := httptest.NewRecorder()
	h.HandleAuthorize(authzRec, authzReq, "")
	if authzRec.Code != http.StatusOK {
		t.Fatalf("authorize status=%d body=%s", authzRec.Code, authzRec.Body.String())
	}
	cookies := authzRec.Result().Cookies()
	if len(cookies) == 0 || !strings.HasPrefix(cookies[0].Name, secureFlowCookiePrefix+"_") {
		t.Fatalf("expected __Host- cookie on https PublicURL, got %+v", cookies)
	}

	flowID := extractHiddenInput(t, authzRec.Body.String(), "flow_id")
	csrf := extractHiddenInput(t, authzRec.Body.String(), "csrf_token")

	// Reject plain (non-__Host-) cookie on HTTPS origin (cookie-tossing protection)
	spoofReq := httptest.NewRequest(http.MethodPost, "/oauth/login/password", strings.NewReader(url.Values{
		"flow_id": {flowID}, "csrf_token": {csrf}, "username": {"u"}, "password": {"p"}, "target_url": {mockREST.URL + "/api/v1"},
	}.Encode()))
	spoofReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	spoofReq.AddCookie(&http.Cookie{Name: strings.TrimPrefix(cookies[0].Name, "__Host-"), Value: cookies[0].Value})
	spoofRec := httptest.NewRecorder()
	h.HandleLoginPassword(spoofRec, spoofReq, "")
	if spoofRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when non-__Host- cookie is presented on HTTPS origin, got %d", spoofRec.Code)
	}

	// Legitimate login with dynamic target_url entered in form
	loginReq := httptest.NewRequest(http.MethodPost, "/oauth/login/password", strings.NewReader(url.Values{
		"flow_id": {flowID}, "csrf_token": {csrf}, "username": {"GardenAdmin"}, "password": {"secret"}, "target_url": {mockREST.URL + "/api/v1"},
	}.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginReq.AddCookie(cookies[0])
	loginRec := httptest.NewRecorder()
	h.HandleLoginPassword(loginRec, loginReq, "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("dynamic login failed: status=%d body=%s", loginRec.Code, loginRec.Body.String())
	}

	// Approve consent
	consentReq := httptest.NewRequest(http.MethodPost, "/oauth/consent", strings.NewReader(url.Values{
		"flow_id": {flowID}, "csrf_token": {csrf}, "decision": {"approve"},
		"ad_client_id": {"11"}, "ad_role_id": {"102"}, "ad_org_id": {"11"}, "ad_language": {"en_US"},
	}.Encode()))
	consentReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	consentReq.AddCookie(cookies[0])
	consentRec := httptest.NewRecorder()
	h.HandleConsent(consentRec, consentReq, "")
	if consentRec.Code != http.StatusFound {
		t.Fatalf("consent failed: status=%d body=%s", consentRec.Code, consentRec.Body.String())
	}
	loc, _ := url.Parse(consentRec.Header().Get("Location"))
	code := loc.Query().Get("code")

	// Token exchange with mismatched RFC 8707 resource must fail
	badResReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier},
		"redirect_uri": {"http://127.0.0.1:9999/cb"}, "client_id": {reg.ClientID},
		"resource": {"https://other.example.com/mcp"},
	}.Encode()))
	badResReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badResRec := httptest.NewRecorder()
	h.HandleToken(badResRec, badResReq, "")
	if badResRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on RFC 8707 resource mismatch, got %d", badResRec.Code)
	}

	// Re-create a fresh auth code record (since single-use consume ate the previous one on mismatch)
	// and verify dynamic auth code mints an at1.* sealed access token
	bundleBytes, _ := json.Marshal(IssuedTokenBundle{
		AccessToken:      "dyn-access-1",
		RESTRefreshToken: "dyn-refresh-1",
		ClientID:         11,
		UserID:           101,
		ExpiresIn:        3600,
	})
	sealedToks, _ := crypto.SealSecret([]byte("authcode:fresh-code"), bundleBytes)
	_ = st.SaveAuthCode(authzReq.Context(), &store.AuthCodeRecord{
		Code:          "fresh-code",
		ExpiresAt:     time.Now().Add(time.Minute),
		ClientID:      reg.ClientID,
		RedirectURI:   "http://127.0.0.1:9999/cb",
		CodeChallenge: challenge,
		Resource:      "https://mcp.example.com/mcp",
		TargetBaseURL: mockREST.URL + "/api/v1",
		TargetDynamic: true,
		SealedTokens:  sealedToks,
	})
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(url.Values{
		"grant_type": {"authorization_code"}, "code": {"fresh-code"}, "code_verifier": {verifier},
		"redirect_uri": {"http://127.0.0.1:9999/cb"}, "client_id": {reg.ClientID},
		"resource": {"https://mcp.example.com/mcp"},
	}.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRec := httptest.NewRecorder()
	h.HandleToken(tokRec, tokReq, "")
	if tokRec.Code != http.StatusOK {
		t.Fatalf("dynamic token exchange failed: %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)
	if !IsSealedAccessToken(tokResp.AccessToken) {
		t.Fatalf("expected dynamic access_token to be sealed (at1.*), got %q", tokResp.AccessToken)
	}
	openedAT, err := crypto.OpenAccessToken(tokResp.AccessToken)
	if err != nil || openedAT.TargetBaseURL != mockREST.URL+"/api/v1" || openedAT.RESTAccessToken != "dyn-access-1" {
		t.Fatalf("unexpected sealed access token payload: %+v err=%v", openedAT, err)
	}

	// Refresh in dynamic mode also returns a new sealed at1.* access token
	refReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {tokResp.RefreshToken}, "client_id": {reg.ClientID},
	}.Encode()))
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refRec := httptest.NewRecorder()
	h.HandleToken(refRec, refReq, "")
	if refRec.Code != http.StatusOK {
		t.Fatalf("dynamic refresh failed: %d %s", refRec.Code, refRec.Body.String())
	}
	var refResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(refRec.Body.Bytes(), &refResp)
	if !IsSealedAccessToken(refResp.AccessToken) {
		t.Fatalf("expected refreshed dynamic access_token to be sealed (at1.*), got %q", refResp.AccessToken)
	}

	// Revoke rt1.* must exchange + call downstream /auth/logout
	revReq := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(url.Values{
		"token": {refResp.RefreshToken},
	}.Encode()))
	revReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revRec := httptest.NewRecorder()
	h.HandleRevoke(revRec, revReq, "")
	if revRec.Code != http.StatusOK || !logoutCalled {
		t.Fatalf("expected 200 and downstream logout on rt1.* revocation: code=%d logout=%v", revRec.Code, logoutCalled)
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
