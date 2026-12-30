package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hengsin/idempiere-mcp-go/internal/config"
	"github.com/hengsin/idempiere-mcp-go/internal/rest"
	"github.com/hengsin/idempiere-mcp-go/internal/store"
	"github.com/hengsin/idempiere-mcp-go/internal/target"
)

const (
	flowCookiePrefix       = "MCP_OAUTH_FLOW"
	secureFlowCookiePrefix = "__Host-MCP_OAUTH_FLOW"
	maxJSONBodyBytes       = 64 << 10
)

// IssuedTokenBundle is sealed inside AuthCodeRecord between /oauth/consent and /oauth/token.
type IssuedTokenBundle struct {
	AccessToken      string `json:"access_token"`
	RESTRefreshToken string `json:"rest_refresh_token"`
	ClientID         int    `json:"client_id"`
	UserID           int    `json:"user_id"`
	ExpiresIn        int64  `json:"expires_in"`
}

// Handler implements OAuth 2.1 discovery, DCR, Authorization Code + PKCE,
// iDempiere REST password login + context consent, token refresh, and revocation.
type Handler struct {
	cfg      *config.Config
	resolver *target.Resolver
	store    store.StateStore
	crypto   *Crypto
	logger   *slog.Logger
}

// NewHandler creates an OAuth 2.1 HTTP handler.
func NewHandler(cfg *config.Config, resolver *target.Resolver, st store.StateStore, crypto *Crypto, logger *slog.Logger) *Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handler{
		cfg:      cfg,
		resolver: resolver,
		store:    st,
		crypto:   crypto,
		logger:   logger,
	}
}

// HandleCORS handles CORS preflight for OAuth/discovery endpoints.
func (h *Handler) HandleCORS(w http.ResponseWriter) {
	h.setCORSHeaders(w)
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers",
		"Content-Type, Authorization, Mcp-Protocol-Version, Mcp-Method, Mcp-Name, x-mcp-header")
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) setCORSHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", h.cfg.CORSOrigin)
	w.Header().Set("Access-Control-Expose-Headers", "WWW-Authenticate, Content-Type")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
}

// HandleProtectedResourceMetadata serves RFC 9728 metadata.
func (h *Handler) HandleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request, alias string) {
	if r.Method == http.MethodOptions {
		h.HandleCORS(w)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	origin := ResolvePublicOrigin(r, h.cfg.PublicURL)
	dynamicTarget := strings.TrimSpace(r.URL.Query().Get("target"))
	if alias != "" {
		if _, err := h.resolver.ResolveByAlias(alias); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_target"})
			return
		}
		dynamicTarget = ""
	}
	h.setCORSHeaders(w)
	writeJSON(w, http.StatusOK, BuildProtectedResourceMetadata(origin, alias, dynamicTarget))
}

// HandleAuthorizationServerMetadata serves RFC 8414 metadata.
func (h *Handler) HandleAuthorizationServerMetadata(w http.ResponseWriter, r *http.Request, alias string) {
	if r.Method == http.MethodOptions {
		h.HandleCORS(w)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	origin := ResolvePublicOrigin(r, h.cfg.PublicURL)
	dynamicTarget := strings.TrimSpace(r.URL.Query().Get("target"))
	if alias != "" {
		if _, err := h.resolver.ResolveByAlias(alias); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_target"})
			return
		}
		dynamicTarget = ""
	}
	h.setCORSHeaders(w)
	writeJSON(w, http.StatusOK, BuildAuthorizationServerMetadata(origin, alias, dynamicTarget))
}

// HandleRegister serves RFC 7591 Dynamic Client Registration.
func (h *Handler) HandleRegister(w http.ResponseWriter, r *http.Request, alias string) {
	if r.Method == http.MethodOptions {
		h.HandleCORS(w)
		return
	}
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	if !h.store.AllowRequest("dcr:"+clientIP(r), 30, time.Minute) {
		writeOAuthError(w, http.StatusTooManyRequests, "too_many_requests", "Rate limit exceeded")
		return
	}

	var body map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, maxJSONBodyBytes)).Decode(&body); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "Invalid JSON payload")
		return
	}
	client, err := h.crypto.RegisterClient(body)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
		return
	}

	h.setCORSHeaders(w)
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  client.ClientID,
		"client_id_issued_at":        client.IssuedAt,
		"client_name":                client.ClientName,
		"redirect_uris":              client.RedirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
}

// HandleAuthorize serves GET /oauth/authorize.
func (h *Handler) HandleAuthorize(w http.ResponseWriter, r *http.Request, alias string) {
	if r.Method != http.MethodGet {
		renderErrorPage(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Use GET for /oauth/authorize.")
		return
	}
	q := r.URL.Query()
	clientID := strings.TrimSpace(q.Get("client_id"))
	redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
	responseType := strings.TrimSpace(q.Get("response_type"))
	codeChallenge := strings.TrimSpace(q.Get("code_challenge"))
	challengeMethod := strings.TrimSpace(q.Get("code_challenge_method"))
	state := q.Get("state")
	resource := strings.TrimSpace(q.Get("resource"))
	scope := strings.TrimSpace(q.Get("scope"))
	if scope == "" {
		scope = ScopeIDempiere
	}

	client, err := h.crypto.ResolveClient(clientID)
	if err != nil {
		renderErrorPage(w, http.StatusBadRequest, "Invalid Client", "The OAuth client_id is invalid or unrecognized.")
		return
	}
	if !client.IsRedirectURIAllowed(redirectURI, h.cfg.AllowedRedirectSchemes) {
		renderErrorPage(w, http.StatusBadRequest, "Invalid Redirect URI", "The requested redirect_uri is not registered for this client.")
		return
	}
	if responseType != "code" {
		redirectWithError(w, r, redirectURI, "unsupported_response_type", "Only response_type=code is supported", state)
		return
	}
	if codeChallenge == "" || !strings.EqualFold(challengeMethod, "S256") {
		redirectWithError(w, r, redirectURI, "invalid_request", "PKCE S256 code_challenge is required", state)
		return
	}

	// Resolve target from route alias, ?target= query param, or resource URL query param.
	dynamicParam := strings.TrimSpace(q.Get("target"))
	if dynamicParam == "" && resource != "" {
		if ru, err := url.Parse(resource); err == nil {
			dynamicParam = strings.TrimSpace(ru.Query().Get("target"))
		}
	}

	var targetAlias, targetBaseURL string
	var targetDynamic bool
	askTarget := false

	if alias != "" {
		res, err := h.resolver.ResolveByAlias(alias)
		if err != nil {
			renderErrorPage(w, http.StatusNotFound, "Unknown Target", "The requested iDempiere target alias does not exist.")
			return
		}
		targetAlias, targetBaseURL, targetDynamic = res.Alias, res.BaseURL, res.Dynamic
	} else if dynamicParam != "" {
		res, err := h.resolver.ResolveDynamic(dynamicParam)
		if err != nil {
			renderErrorPage(w, http.StatusBadRequest, "Invalid Target URL", err.Error())
			return
		}
		targetBaseURL, targetDynamic = res.BaseURL, res.Dynamic
	} else if h.resolver.HasSingle() {
		res, _ := h.resolver.ResolveSingle()
		targetBaseURL, targetDynamic = res.BaseURL, res.Dynamic
	} else if h.resolver.AllowDynamic() {
		askTarget = true
	} else {
		renderErrorPage(w, http.StatusBadRequest, "Missing Target", "No iDempiere REST target URL is configured for this endpoint.")
		return
	}

	flowID, err := RandomToken(24)
	if err != nil {
		renderErrorPage(w, http.StatusInternalServerError, "Server Error", "Failed to initialize authorization flow.")
		return
	}
	csrfToken, err := RandomToken(24)
	if err != nil {
		renderErrorPage(w, http.StatusInternalServerError, "Server Error", "Failed to initialize CSRF token.")
		return
	}
	cookieSecret, err := RandomToken(24)
	if err != nil {
		renderErrorPage(w, http.StatusInternalServerError, "Server Error", "Failed to initialize session cookie.")
		return
	}

	flow := &store.PendingAuthFlow{
		FlowID:            flowID,
		ExpiresAt:         time.Now().Add(h.cfg.FlowTTL),
		TargetAlias:       targetAlias,
		TargetBaseURL:     targetBaseURL,
		TargetDynamic:     targetDynamic,
		ClientID:          client.ClientID,
		ClientName:        client.ClientName,
		RedirectURI:       redirectURI,
		State:             state,
		CodeChallenge:     codeChallenge,
		Resource:          resource,
		Scope:             scope,
		CSRFToken:         csrfToken,
		BrowserCookieHash: SHA256Base64URL(cookieSecret),
	}
	if err := h.store.SaveFlow(r.Context(), flow); err != nil {
		h.logger.Error("failed to save OAuth flow", "err", err)
		renderErrorPage(w, http.StatusInternalServerError, "Server Error", "Failed to store authorization session.")
		return
	}

	h.setFlowCookie(w, r, flow.FlowID, cookieSecret)
	renderLoginPage(w, flow, BasePrefix(alias), askTarget, "")
}

// HandleLoginPassword serves POST /oauth/login/password.
func (h *Handler) HandleLoginPassword(w http.ResponseWriter, r *http.Request, alias string) {
	if r.Method != http.MethodPost {
		renderErrorPage(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Use POST.")
		return
	}
	if !h.store.AllowRequest("login:"+clientIP(r), 20, time.Minute) {
		renderErrorPage(w, http.StatusTooManyRequests, "Too Many Requests", "Please wait before trying again.")
		return
	}
	if err := r.ParseForm(); err != nil {
		renderErrorPage(w, http.StatusBadRequest, "Invalid Request", "Failed to parse form submission.")
		return
	}

	flow := h.validateFlowAndCSRF(r)
	if flow == nil || flow.TargetAlias != alias {
		renderErrorPage(w, http.StatusBadRequest, "Session Expired", "Your authorization session has expired or is invalid.")
		return
	}

	prefix := BasePrefix(alias)
	askTarget := flow.TargetBaseURL == "" && h.resolver.AllowDynamic()
	if flow.TargetBaseURL == "" {
		rawTarget := strings.TrimSpace(r.FormValue("target_url"))
		res, err := h.resolver.ResolveDynamic(rawTarget)
		if err != nil {
			renderLoginPage(w, flow, prefix, true, err.Error())
			return
		}
		flow.TargetBaseURL = res.BaseURL
		flow.TargetDynamic = true
	}

	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	if username == "" || password == "" {
		renderLoginPage(w, flow, prefix, askTarget, "Username and password are required.")
		return
	}

	rc := h.restClientForFlow(flow)
	authResp, err := rc.Authenticate(r.Context(), username, password)
	if err != nil {
		h.logger.Warn("iDempiere REST password login failed", "target", flow.TargetBaseURL, "err", err)
		renderLoginPage(w, flow, prefix, flow.TargetAlias == "" && h.resolver.AllowDynamic() && flow.TargetDynamic && askTarget,
			"Invalid credentials or unable to reach iDempiere REST server.")
		return
	}
	if authResp.Token == "" || len(authResp.Clients) == 0 {
		renderLoginPage(w, flow, prefix, askTarget, "No accessible iDempiere tenants found for this account.")
		return
	}

	sealedPreAuth, err := h.crypto.SealSecret([]byte("preauth:"+flow.FlowID), []byte(authResp.Token))
	if err != nil {
		renderErrorPage(w, http.StatusInternalServerError, "Server Error", "Failed to secure session token.")
		return
	}

	clients := make([]store.ClientOption, 0, len(authResp.Clients))
	for _, c := range authResp.Clients {
		clients = append(clients, store.ClientOption{ID: c.ID, Name: c.Name})
	}
	flow.AuthenticatedUser = username
	flow.SealedPreAuth = sealedPreAuth
	flow.Clients = clients

	if err := h.store.SaveFlow(r.Context(), flow); err != nil {
		renderErrorPage(w, http.StatusInternalServerError, "Server Error", "Failed to update authorization session.")
		return
	}

	h.renderConsentForFlow(w, r.Context(), flow, prefix, authResp.Token, -1, -1, -1, 0, "", "")
}

// HandleContextJSON serves GET /oauth/context for cascading Tenant/Role/Org/Warehouse dropdowns.
func (h *Handler) HandleContextJSON(w http.ResponseWriter, r *http.Request, alias string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flowID := strings.TrimSpace(r.URL.Query().Get("flow_id"))
	flow, err := h.store.GetFlow(r.Context(), flowID)
	if err != nil || flow == nil || flow.TargetAlias != alias || !h.verifyFlowCookie(r, flow) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_session"})
		return
	}
	preAuth, err := h.openPreAuth(flow)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "not_authenticated"})
		return
	}

	reqClient := parseIntParam(r.URL.Query().Get("client_id"), -1)
	reqRole := parseIntParam(r.URL.Query().Get("role_id"), -1)
	reqOrg := parseIntParam(r.URL.Query().Get("org_id"), -1)

	rc := h.restClientForFlow(flow)
	ctxData := h.fetchContextOptions(r.Context(), rc, preAuth, flow.Clients, reqClient, reqRole, reqOrg)
	writeJSON(w, http.StatusOK, ctxData)
}

// HandleConsent serves POST /oauth/consent.
func (h *Handler) HandleConsent(w http.ResponseWriter, r *http.Request, alias string) {
	if r.Method != http.MethodPost {
		renderErrorPage(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Use POST.")
		return
	}
	if err := r.ParseForm(); err != nil {
		renderErrorPage(w, http.StatusBadRequest, "Invalid Request", "Failed to parse form submission.")
		return
	}
	flow := h.validateFlowAndCSRF(r)
	if flow == nil || flow.TargetAlias != alias {
		renderErrorPage(w, http.StatusBadRequest, "Session Expired", "Your authorization session has expired or is invalid.")
		return
	}

	decision := strings.ToLower(strings.TrimSpace(r.FormValue("decision")))
	if decision != "approve" {
		_ = h.store.DeleteFlow(r.Context(), flow.FlowID)
		h.clearFlowCookie(w, r, flow.FlowID)
		redirectWithError(w, r, flow.RedirectURI, "access_denied", "The user denied the authorization request", flow.State)
		return
	}

	prefix := BasePrefix(alias)
	preAuth, err := h.openPreAuth(flow)
	if err != nil {
		renderLoginPage(w, flow, prefix, flow.TargetBaseURL == "" && h.resolver.AllowDynamic(), "Please sign in first.")
		return
	}

	clientID := parseIntParam(r.FormValue("ad_client_id"), -1)
	roleID := parseIntParam(r.FormValue("ad_role_id"), -1)
	orgID := parseIntParam(r.FormValue("ad_org_id"), -1)
	warehouseID := parseIntParam(r.FormValue("m_warehouse_id"), 0)
	language := strings.TrimSpace(r.FormValue("ad_language"))

	params := rest.LoginParams{
		ClientID:       strconv.Itoa(clientID),
		RoleID:         strconv.Itoa(roleID),
		OrganizationID: strconv.Itoa(orgID),
		Language:       language,
	}
	if orgID > 0 && warehouseID > 0 {
		params.WarehouseID = strconv.Itoa(warehouseID)
	}

	rc := h.restClientForFlow(flow)
	tokenResp, err := rc.SelectContext(r.Context(), preAuth, params)
	if err != nil || tokenResp.Token == "" {
		msg := "Selected context is not valid."
		if err != nil {
			msg = "Failed to authorize context: " + err.Error()
		}
		h.renderConsentForFlow(w, r.Context(), flow, prefix, preAuth, clientID, roleID, orgID, warehouseID, language, msg)
		return
	}

	// Best-effort resolve userId/clientId for refresh calls (iDempiere REST requires both by default).
	resolvedClientID := clientID
	if tokenResp.ClientID != nil {
		resolvedClientID = *tokenResp.ClientID
	}
	resolvedUserID := 0
	if tokenResp.UserID != nil {
		resolvedUserID = *tokenResp.UserID
	} else if claims, err := ParseJWTClaimsUnsafe(tokenResp.Token); err == nil {
		if uid, ok := ExtractIntClaim(claims, "AD_User_ID"); ok {
			resolvedUserID = uid
		}
	}

	bundle := IssuedTokenBundle{
		AccessToken:      tokenResp.Token,
		RESTRefreshToken: tokenResp.RefreshToken,
		ClientID:         resolvedClientID,
		UserID:           resolvedUserID,
		ExpiresIn:        ExtractExpiresInSeconds(tokenResp.Token),
	}
	code, err := RandomToken(32)
	if err != nil {
		renderErrorPage(w, http.StatusInternalServerError, "Server Error", "Failed to generate authorization code.")
		return
	}
	bundleBytes, _ := json.Marshal(bundle)
	sealedTokens, err := h.crypto.SealSecret([]byte("authcode:"+code), bundleBytes)
	if err != nil {
		renderErrorPage(w, http.StatusInternalServerError, "Server Error", "Failed to secure authorization code.")
		return
	}

	rec := &store.AuthCodeRecord{
		Code:          code,
		ExpiresAt:     time.Now().Add(h.cfg.AuthCodeTTL),
		ClientID:      flow.ClientID,
		RedirectURI:   flow.RedirectURI,
		CodeChallenge: flow.CodeChallenge,
		Resource:      flow.Resource,
		TargetAlias:   flow.TargetAlias,
		TargetBaseURL: flow.TargetBaseURL,
		SealedTokens:  sealedTokens,
	}
	if err := h.store.SaveAuthCode(r.Context(), rec); err != nil {
		h.logger.Error("failed to save auth code", "err", err)
		renderErrorPage(w, http.StatusInternalServerError, "Server Error", "Failed to save authorization code.")
		return
	}

	_ = h.store.DeleteFlow(r.Context(), flow.FlowID)
	h.clearFlowCookie(w, r, flow.FlowID)

	u, _ := url.Parse(flow.RedirectURI)
	q := u.Query()
	q.Set("code", code)
	if flow.State != "" {
		q.Set("state", flow.State)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// HandleToken serves POST /oauth/token (authorization_code and refresh_token grants).
func (h *Handler) HandleToken(w http.ResponseWriter, r *http.Request, alias string) {
	if r.Method == http.MethodOptions {
		h.HandleCORS(w)
		return
	}
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	if !h.store.AllowRequest("token:"+clientIP(r), 60, time.Minute) {
		writeOAuthError(w, http.StatusTooManyRequests, "too_many_requests", "Rate limit exceeded")
		return
	}
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Invalid form payload")
		return
	}

	h.setCORSHeaders(w)
	switch r.FormValue("grant_type") {
	case "authorization_code":
		h.handleAuthCodeGrant(w, r, alias)
	case "refresh_token":
		h.handleRefreshGrant(w, r, alias)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "Supported grant types: authorization_code, refresh_token")
	}
}

func (h *Handler) handleAuthCodeGrant(w http.ResponseWriter, r *http.Request, alias string) {
	code := strings.TrimSpace(r.FormValue("code"))
	codeVerifier := strings.TrimSpace(r.FormValue("code_verifier"))
	redirectURI := strings.TrimSpace(r.FormValue("redirect_uri"))
	clientID := resolveTokenClientID(r)

	if code == "" || codeVerifier == "" || redirectURI == "" || clientID == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code, code_verifier, redirect_uri, and client_id are required")
		return
	}

	rec, err := h.store.ConsumeAuthCode(r.Context(), code)
	if err != nil {
		h.logger.Error("consume auth code error", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "Failed to validate authorization code")
		return
	}
	if rec == nil || rec.TargetAlias != alias {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid or expired authorization code")
		return
	}
	if !ConstantTimeEquals(rec.ClientID, clientID) || !ConstantTimeEquals(rec.RedirectURI, redirectURI) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Client or redirect_uri mismatch")
		return
	}
	if !VerifyPKCES256(codeVerifier, rec.CodeChallenge) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return
	}

	bundleBytes, err := h.crypto.OpenSecret([]byte("authcode:"+code), rec.SealedTokens)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "Failed to unseal tokens")
		return
	}
	var bundle IssuedTokenBundle
	if err := json.Unmarshal(bundleBytes, &bundle); err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "Failed to decode token bundle")
		return
	}

	resp := map[string]any{
		"access_token": bundle.AccessToken,
		"token_type":   "Bearer",
		"expires_in":   bundle.ExpiresIn,
		"scope":        ScopeIDempiere,
	}
	if bundle.RESTRefreshToken != "" {
		isDynamic := rec.TargetAlias == "" && h.resolver.AllowDynamic() && rec.TargetBaseURL != h.resolver.SingleURL()
		sealedRT, err := h.crypto.SealRefreshToken(&SealedRefreshPayload{
			TargetAlias:      rec.TargetAlias,
			TargetBaseURL:    rec.TargetBaseURL,
			TargetDynamic:    isDynamic,
			RESTRefreshToken: bundle.RESTRefreshToken,
			ClientID:         bundle.ClientID,
			UserID:           bundle.UserID,
		})
		if err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "Failed to seal refresh token")
			return
		}
		resp["refresh_token"] = sealedRT
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleRefreshGrant(w http.ResponseWriter, r *http.Request, alias string) {
	rawRT := strings.TrimSpace(r.FormValue("refresh_token"))
	if rawRT == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}

	payload, err := h.crypto.OpenRefreshToken(rawRT)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid or expired refresh token")
		return
	}
	if payload.TargetAlias != alias {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Refresh token does not match target")
		return
	}

	var res *target.Resolved
	if payload.TargetAlias != "" {
		res, err = h.resolver.ResolveByAlias(payload.TargetAlias)
	} else if payload.TargetDynamic {
		res, err = h.resolver.ResolveDynamic(payload.TargetBaseURL)
	} else if h.resolver.HasSingle() {
		res, err = h.resolver.ResolveSingle()
	} else {
		err = fmt.Errorf("target unavailable")
	}
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Target backend is no longer allowed")
		return
	}

	rc := rest.NewClient(res.BaseURL, h.resolver.HTTPClient(res))
	refreshed, err := rc.Refresh(r.Context(), payload.RESTRefreshToken, payload.ClientID, payload.UserID)
	if err != nil || refreshed.Token == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Failed to refresh iDempiere REST token")
		return
	}

	resp := map[string]any{
		"access_token": refreshed.Token,
		"token_type":   "Bearer",
		"expires_in":   ExtractExpiresInSeconds(refreshed.Token),
		"scope":        ScopeIDempiere,
	}
	if refreshed.RefreshToken != "" {
		nextSealed, err := h.crypto.SealRefreshToken(&SealedRefreshPayload{
			TargetAlias:      payload.TargetAlias,
			TargetBaseURL:    res.BaseURL,
			TargetDynamic:    payload.TargetDynamic,
			RESTRefreshToken: refreshed.RefreshToken,
			ClientID:         payload.ClientID,
			UserID:           payload.UserID,
		})
		if err == nil {
			resp["refresh_token"] = nextSealed
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

// HandleRevoke serves POST /oauth/revoke (RFC 7009).
func (h *Handler) HandleRevoke(w http.ResponseWriter, r *http.Request, alias string) {
	if r.Method == http.MethodOptions {
		h.HandleCORS(w)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	tok := strings.TrimSpace(r.FormValue("token"))
	if tok != "" && !IsSealedRefreshToken(tok) {
		dynamicTarget := strings.TrimSpace(r.URL.Query().Get("target"))
		if res, err := h.resolver.ResolveFromParams(alias, dynamicTarget); err == nil {
			rc := rest.NewClient(res.BaseURL, h.resolver.HTTPClient(res))
			_ = rc.Logout(r.Context(), tok)
		}
	}
	// RFC 7009: always return 200 OK even for unknown/invalid tokens.
	h.setCORSHeaders(w)
	w.WriteHeader(http.StatusOK)
}

// --- Internal helpers ---

type contextOptionsResponse struct {
	Roles               []rest.Option `json:"roles"`
	Orgs                []rest.Option `json:"orgs"`
	Warehouses          []rest.Option `json:"warehouses"`
	SelectedRoleID      int           `json:"selected_role_id"`
	SelectedOrgID       int           `json:"selected_org_id"`
	SelectedWarehouseID int           `json:"selected_warehouse_id"`
	DefaultLanguage     string        `json:"default_language"`
}

func (h *Handler) fetchContextOptions(ctx context.Context, rc *rest.Client, preAuth string,
	clients []store.ClientOption, reqClient, reqRole, reqOrg int) contextOptionsResponse {
	selClient := pickClientID(clients, reqClient)
	out := contextOptionsResponse{}
	if selClient < 0 {
		return out
	}

	roles, err := rc.GetRoles(ctx, preAuth, selClient)
	if err != nil {
		h.logger.Warn("fetch roles failed", "err", err)
		return out
	}
	out.Roles = roles
	out.SelectedRoleID = pickOptionID(roles, reqRole)

	if out.SelectedRoleID >= 0 {
		orgs, err := rc.GetOrganizations(ctx, preAuth, selClient, out.SelectedRoleID)
		if err != nil {
			h.logger.Warn("fetch orgs failed", "err", err)
		} else {
			out.Orgs = orgs
			out.SelectedOrgID = pickOptionID(orgs, reqOrg)
		}
	}

	if out.SelectedRoleID >= 0 && out.SelectedOrgID > 0 {
		whs, err := rc.GetWarehouses(ctx, preAuth, selClient, out.SelectedRoleID, out.SelectedOrgID)
		if err != nil {
			h.logger.Warn("fetch warehouses failed", "err", err)
		} else {
			out.Warehouses = whs
			out.SelectedWarehouseID = pickOptionID(whs, 0)
		}
	}

	if lang, err := rc.GetClientLanguage(ctx, preAuth, selClient); err == nil {
		out.DefaultLanguage = lang
	}
	return out
}

func (h *Handler) renderConsentForFlow(w http.ResponseWriter, ctx context.Context, flow *store.PendingAuthFlow, prefix, preAuth string,
	reqClient, reqRole, reqOrg, reqWh int, reqLang, errMsg string) {
	rc := h.restClientForFlow(flow)
	opts := h.fetchContextOptions(ctx, rc, preAuth, flow.Clients, reqClient, reqRole, reqOrg)
	selClient := pickClientID(flow.Clients, reqClient)
	clients := make([]rest.Option, 0, len(flow.Clients))
	for _, c := range flow.Clients {
		clients = append(clients, rest.Option{ID: c.ID, Name: c.Name})
	}
	selWh := opts.SelectedWarehouseID
	if reqWh > 0 {
		selWh = pickOptionID(opts.Warehouses, reqWh)
	}
	selLang := reqLang
	if selLang == "" {
		selLang = opts.DefaultLanguage
	}
	if selLang == "" {
		selLang = "en_US"
	}
	renderConsentPage(w, flow, prefix, clients, opts.Roles, opts.Orgs, opts.Warehouses,
		selClient, opts.SelectedRoleID, opts.SelectedOrgID, selWh, selLang, errMsg)
}

func (h *Handler) restClientForFlow(flow *store.PendingAuthFlow) *rest.Client {
	res := &target.Resolved{
		Alias:   flow.TargetAlias,
		BaseURL: flow.TargetBaseURL,
		Dynamic: flow.TargetDynamic,
	}
	return rest.NewClient(res.BaseURL, h.resolver.HTTPClient(res))
}

func (h *Handler) openPreAuth(flow *store.PendingAuthFlow) (string, error) {
	if flow.SealedPreAuth == "" {
		return "", fmt.Errorf("missing pre-auth token")
	}
	raw, err := h.crypto.OpenSecret([]byte("preauth:"+flow.FlowID), flow.SealedPreAuth)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (h *Handler) validateFlowAndCSRF(r *http.Request) *store.PendingAuthFlow {
	flowID := strings.TrimSpace(r.FormValue("flow_id"))
	csrf := strings.TrimSpace(r.FormValue("csrf_token"))
	if flowID == "" || csrf == "" {
		return nil
	}
	flow, err := h.store.GetFlow(r.Context(), flowID)
	if err != nil || flow == nil {
		return nil
	}
	if !ConstantTimeEquals(flow.CSRFToken, csrf) {
		return nil
	}
	if !h.verifyFlowCookie(r, flow) {
		return nil
	}
	return flow
}

func (h *Handler) isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		return true
	}
	return strings.HasPrefix(h.cfg.PublicURL, "https://")
}

func (h *Handler) flowCookieName(r *http.Request, flowID string) string {
	prefix := flowCookiePrefix
	if h.isHTTPS(r) {
		prefix = secureFlowCookiePrefix
	}
	if len(flowID) >= 8 {
		return prefix + "_" + flowID[:8]
	}
	return prefix
}

func (h *Handler) verifyFlowCookie(r *http.Request, flow *store.PendingAuthFlow) bool {
	if flow == nil || flow.BrowserCookieHash == "" {
		return false
	}
	var names []string
	if len(flow.FlowID) >= 8 {
		names = []string{
			flowCookiePrefix + "_" + flow.FlowID[:8],
			secureFlowCookiePrefix + "_" + flow.FlowID[:8],
			flowCookiePrefix,
			secureFlowCookiePrefix,
		}
	} else {
		names = []string{flowCookiePrefix, secureFlowCookiePrefix}
	}
	for _, c := range r.Cookies() {
		for _, want := range names {
			if c.Name == want && ConstantTimeEquals(flow.BrowserCookieHash, SHA256Base64URL(c.Value)) {
				return true
			}
		}
	}
	return false
}

func (h *Handler) setFlowCookie(w http.ResponseWriter, r *http.Request, flowID, secret string) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.flowCookieName(r, flowID),
		Value:    secret,
		Path:     "/",
		MaxAge:   int(h.cfg.FlowTTL.Seconds()),
		HttpOnly: true,
		Secure:   h.isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handler) clearFlowCookie(w http.ResponseWriter, r *http.Request, flowID string) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.flowCookieName(r, flowID),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func resolveTokenClientID(r *http.Request) string {
	if cid := strings.TrimSpace(r.FormValue("client_id")); cid != "" {
		return cid
	}
	auth := r.Header.Get("Authorization")
	if len(auth) > 6 && strings.EqualFold(auth[:6], "Basic ") {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[6:]))
		if err == nil {
			parts := strings.SplitN(string(decoded), ":", 2)
			if unesc, err := url.QueryUnescape(parts[0]); err == nil && unesc != "" {
				return unesc
			}
			return parts[0]
		}
	}
	return ""
}

func redirectWithError(w http.ResponseWriter, r *http.Request, redirectURI, errCode, errDesc, state string) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		renderErrorPage(w, http.StatusBadRequest, "Authorization Error", errDesc)
		return
	}
	q := u.Query()
	q.Set("error", errCode)
	if errDesc != "" {
		q.Set("error_description", errDesc)
	}
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": description,
	})
}

func pickClientID(clients []store.ClientOption, requested int) int {
	if len(clients) == 0 {
		return -1
	}
	for _, c := range clients {
		if c.ID == requested {
			return c.ID
		}
	}
	return clients[0].ID
}

func pickOptionID(opts []rest.Option, requested int) int {
	if len(opts) == 0 {
		return -1
	}
	for _, o := range opts {
		if o.ID == requested {
			return o.ID
		}
	}
	return opts[0].ID
}

func parseIntParam(s string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return fallback
	}
	return n
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if first != "" {
			return first
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}
