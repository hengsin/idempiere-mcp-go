package mcp

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/hengsin/idempiere-mcp-go/internal/config"
	"github.com/hengsin/idempiere-mcp-go/internal/oauth"
	"github.com/hengsin/idempiere-mcp-go/internal/rest"
	"github.com/hengsin/idempiere-mcp-go/internal/target"
)

const maxMCPBodyBytes = 16 << 20 // 16 MiB

// HTTPHandler serves the stateless MCP 2026-07-28 Streamable HTTP endpoint and
// OAuth 2.1 discovery/authorization routes with zero trailing-slash 301 redirects.
type HTTPHandler struct {
	cfg      *config.Config
	resolver *target.Resolver
	server   *Server
	oauth    *oauth.Handler
	crypto   *oauth.Crypto
	logger   *slog.Logger
}

// NewHTTPHandler constructs the root HTTP handler for Cloud Run / standalone web deployment.
func NewHTTPHandler(cfg *config.Config, resolver *target.Resolver, srv *Server, oauthHandler *oauth.Handler, crypto *oauth.Crypto, logger *slog.Logger) *HTTPHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &HTTPHandler{
		cfg:      cfg,
		resolver: resolver,
		server:   srv,
		oauth:    oauthHandler,
		crypto:   crypto,
		logger:   logger,
	}
}

func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	// Health / status endpoints
	if path == "/status" || path == "/healthz" {
		if r.Method == http.MethodOptions {
			h.setCORSHeaders(w)
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleStatus(w)
		return
	}

	// RFC 9728 / RFC 8414 origin-root well-known paths (exact or '/' boundary only)
	if matchPathPrefix(path, "/.well-known/oauth-protected-resource") {
		alias := extractAliasFromWellKnown(path, "/.well-known/oauth-protected-resource")
		h.oauth.HandleProtectedResourceMetadata(w, r, alias)
		return
	}
	if matchPathPrefix(path, "/.well-known/oauth-authorization-server") {
		alias := extractAliasFromWellKnown(path, "/.well-known/oauth-authorization-server")
		h.oauth.HandleAuthorizationServerMetadata(w, r, alias)
		return
	}

	// Parse optional /t/{alias} prefix for allowlist mode
	alias, subpath := splitTargetPrefix(path)
	if alias != "" {
		if _, err := h.resolver.ResolveByAlias(alias); err != nil {
			writeHTTPJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_target", "error_description": "Target alias not found"})
			return
		}
	}

	// Per-target well-known metadata aliases and OAuth / MCP endpoints
	switch {
	case matchPathPrefix(subpath, "/.well-known/oauth-protected-resource"):
		h.oauth.HandleProtectedResourceMetadata(w, r, alias)
		return
	case matchPathPrefix(subpath, "/.well-known/oauth-authorization-server"):
		h.oauth.HandleAuthorizationServerMetadata(w, r, alias)
		return
	case subpath == "/oauth/register":
		h.oauth.HandleRegister(w, r, alias)
		return
	case subpath == "/oauth/authorize":
		h.oauth.HandleAuthorize(w, r, alias)
		return
	case subpath == "/oauth/login/password":
		h.oauth.HandleLoginPassword(w, r, alias)
		return
	case subpath == "/oauth/context":
		h.oauth.HandleContextJSON(w, r, alias)
		return
	case subpath == "/oauth/consent":
		h.oauth.HandleConsent(w, r, alias)
		return
	case subpath == "/oauth/token":
		h.oauth.HandleToken(w, r, alias)
		return
	case subpath == "/oauth/revoke":
		h.oauth.HandleRevoke(w, r, alias)
		return
	case subpath == "/mcp" || subpath == "/mcp/":
		h.handleMCP(w, r, alias)
		return
	default:
		http.NotFound(w, r)
	}
}

func (h *HTTPHandler) handleStatus(w http.ResponseWriter) {
	h.setCORSHeaders(w)
	resp := map[string]any{
		"status":                    "running",
		"protocolVersion":           ProtocolVersion,
		"supportedProtocolVersions": []string{ProtocolVersion},
		"mode":                      string(h.resolver.Mode()),
		"allowDynamicTarget":        h.resolver.AllowDynamic(),
		"toolsCount":                len(h.server.Tools()),
		"timestamp":                 time.Now().UnixMilli(),
	}
	if h.resolver.HasAllowlist() {
		resp["targets"] = h.resolver.Aliases()
	}
	writeHTTPJSON(w, http.StatusOK, resp)
}

func (h *HTTPHandler) handleMCP(w http.ResponseWriter, r *http.Request, alias string) {
	h.setCORSHeaders(w)
	switch r.Method {
	case http.MethodOptions:
		w.WriteHeader(http.StatusOK)
		return
	case http.MethodGet:
		http.Error(w, "GET method is only supported on /status. Use POST for stateless MCP requests.", http.StatusMethodNotAllowed)
		return
	case http.MethodDelete:
		http.Error(w, "DELETE method is not supported in stateless MCP.", http.StatusMethodNotAllowed)
		return
	case http.MethodPost:
		// proceed below
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Validate optional ?target= BEFORE sending any 401 WWW-Authenticate challenge
	// so invalid/disabled targets return 400 and are never reflected into headers.
	dynamicParam := strings.TrimSpace(r.URL.Query().Get("target"))
	normalizedDynamic := ""
	if alias == "" && dynamicParam != "" {
		res, err := h.resolver.ResolveDynamic(dynamicParam)
		if err != nil {
			writeHTTPJSON(w, http.StatusBadRequest, map[string]string{
				"error":             "invalid_target",
				"error_description": err.Error(),
			})
			return
		}
		normalizedDynamic = res.BaseURL
	}

	token := extractBearerToken(r)
	if token == "" {
		h.sendUnauthorized(w, r, alias, normalizedDynamic, "", "Authentication required")
		return
	}

	var (
		resolved  *target.Resolved
		restToken string
		err       error
	)

	if oauth.IsSealedAccessToken(token) {
		if h.crypto == nil || alias != "" {
			h.sendUnauthorized(w, r, alias, normalizedDynamic, "invalid_token", "The access token is invalid or not valid for this endpoint")
			return
		}
		payload, openErr := h.crypto.OpenAccessToken(token)
		if openErr != nil {
			h.sendUnauthorized(w, r, alias, normalizedDynamic, "invalid_token", "The access token is invalid or expired")
			return
		}
		resolved, err = h.resolver.ResolveDynamic(payload.TargetBaseURL)
		if err != nil {
			h.sendUnauthorized(w, r, alias, normalizedDynamic, "invalid_token", "The access token target is no longer permitted")
			return
		}
		if normalizedDynamic != "" && normalizedDynamic != resolved.BaseURL {
			h.sendUnauthorized(w, r, alias, normalizedDynamic, "invalid_token", "The access token is not valid for the requested target")
			return
		}
		restToken = payload.RESTAccessToken
	} else {
		resolved, err = h.resolver.ResolveFromParams(alias, normalizedDynamic)
		if err != nil {
			writeHTTPJSON(w, http.StatusBadRequest, map[string]string{
				"error":             "invalid_target",
				"error_description": err.Error(),
			})
			return
		}
		restToken = token
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxMCPBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeHTTPJSON(w, http.StatusRequestEntityTooLarge, newError(nil, ErrInvalidRequest, "Request body exceeds maximum allowed size"))
			return
		}
		writeHTTPJSON(w, http.StatusOK, newError(nil, ErrParseError, "Failed to read request body"))
		return
	}

	req, parseErrResp := parseJSONRPCRequest(body)
	if parseErrResp != nil {
		writeHTTPJSON(w, http.StatusOK, parseErrResp)
		return
	}
	if strings.TrimSpace(req.Method) == "" {
		writeHTTPJSON(w, http.StatusOK, newError(req.ID, ErrInvalidRequest, "Missing required 'method' property"))
		return
	}

	if h.cfg.PrintRequest {
		h.logger.Info("MCP HTTP request", "method", req.Method, "alias", alias, "target", resolved.BaseURL)
	}

	if headerErr := ValidateHeaders(req,
		r.Header.Get(HeaderProtocolVersion),
		r.Header.Get(HeaderMethod),
		r.Header.Get(HeaderName)); headerErr != nil {
		writeHTTPJSON(w, http.StatusOK, headerErr)
		return
	}

	restClient := rest.NewClient(resolved.BaseURL, h.resolver.HTTPClient(resolved))
	resp, err := h.server.Process(r.Context(), req, restToken, restClient)
	if err != nil {
		if errors.Is(err, ErrUnauthorized) {
			h.sendUnauthorized(w, r, alias, normalizedDynamic, "invalid_token", "The access token is invalid or expired")
			return
		}
		h.logger.Error("MCP request processing error", "method", req.Method, "err", err)
		writeHTTPJSON(w, http.StatusOK, newError(req.ID, ErrInternal, "Internal Error"))
		return
	}

	if resp == nil {
		// Notification processed -> 202 Accepted with empty body
		w.WriteHeader(http.StatusAccepted)
		return
	}

	writeHTTPJSON(w, http.StatusOK, resp)
}

func (h *HTTPHandler) sendUnauthorized(w http.ResponseWriter, r *http.Request, alias, dynamicTarget, errCode, errDesc string) {
	origin := oauth.ResolvePublicOrigin(r, h.cfg.PublicURL, h.cfg.TrustProxyHops)
	if alias != "" {
		dynamicTarget = ""
	}
	w.Header().Set("WWW-Authenticate", oauth.BuildWWWAuthenticateHeader(origin, alias, dynamicTarget, errCode, errDesc))
	code := errCode
	if code == "" {
		code = "unauthorized"
	}
	writeHTTPJSON(w, http.StatusUnauthorized, map[string]string{
		"error":             code,
		"error_description": errDesc,
	})
}

func (h *HTTPHandler) setCORSHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", h.cfg.CORSOrigin)
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers",
		"Content-Type, Authorization, "+HeaderProtocolVersion+", "+HeaderMethod+", "+HeaderName+", x-mcp-header")
	w.Header().Set("Access-Control-Expose-Headers",
		HeaderProtocolVersion+", "+HeaderMethod+", "+HeaderName+", WWW-Authenticate, Content-Type")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.Header().Set("X-Accel-Buffering", "no")
}

func extractBearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(auth) > len(prefix) && strings.EqualFold(auth[:len(prefix)], prefix) {
		return strings.TrimSpace(auth[len(prefix):])
	}
	return ""
}

func matchPathPrefix(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func splitTargetPrefix(path string) (alias string, subpath string) {
	if !strings.HasPrefix(path, "/t/") {
		return "", path
	}
	restPath := strings.TrimPrefix(path, "/t/")
	idx := strings.IndexByte(restPath, '/')
	if idx < 0 {
		return restPath, "/"
	}
	return restPath[:idx], restPath[idx:]
}

func extractAliasFromWellKnown(path, prefix string) string {
	suffix := strings.TrimPrefix(path, prefix)
	if !strings.HasPrefix(suffix, "/t/") {
		return ""
	}
	restPath := strings.TrimPrefix(suffix, "/t/")
	idx := strings.IndexByte(restPath, '/')
	if idx < 0 {
		return restPath
	}
	return restPath[:idx]
}

func writeHTTPJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}
