package oauth

import (
	"net/http"
	"net/url"
	"strings"
)

const ScopeIDempiere = "idempiere"

// ResolvePublicOrigin resolves scheme://host[:port] honoring an explicit publicURL
// (recommended in production to prevent Host header spoofing). Reverse-proxy
// X-Forwarded-* headers are only trusted when trustProxyHops > 0.
func ResolvePublicOrigin(r *http.Request, explicitPublicURL string, trustProxyHops int) string {
	if explicitPublicURL != "" {
		return strings.TrimRight(explicitPublicURL, "/")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := ""
	if isSafeAuthority(strings.TrimSpace(r.Host)) {
		host = strings.TrimSpace(r.Host)
	}
	if trustProxyHops > 0 {
		if fp := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))); fp == "https" || fp == "http" {
			scheme = fp
		}
		if fh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); fh != "" {
			candidate := strings.TrimSpace(strings.Split(fh, ",")[0])
			if isSafeAuthority(candidate) {
				host = candidate
			}
		}
	}
	if host == "" {
		host = "localhost"
	}
	return scheme + "://" + host
}

func isSafeAuthority(authority string) bool {
	if authority == "" || len(authority) > 255 {
		return false
	}
	if strings.ContainsAny(authority, "/\\@ \t\r\n") {
		return false
	}
	u, err := url.Parse("https://" + authority)
	return err == nil && u.Host != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}

// BasePrefix returns "" for single/dynamic mode or "/t/<alias>" for allowlist mode.
func BasePrefix(alias string) string {
	if alias == "" {
		return ""
	}
	return "/t/" + url.PathEscape(alias)
}

// BuildResourceURL returns the canonical MCP protected resource URL.
func BuildResourceURL(origin, alias, dynamicTarget string) string {
	res := origin + BasePrefix(alias) + "/mcp"
	if alias == "" && strings.TrimSpace(dynamicTarget) != "" {
		res += "?target=" + url.QueryEscape(strings.TrimSpace(dynamicTarget))
	}
	return res
}

// BuildProtectedResourceMetadataURL returns the RFC 9728 metadata URL for WWW-Authenticate.
func BuildProtectedResourceMetadataURL(origin, alias, dynamicTarget string) string {
	u := origin + BasePrefix(alias) + "/.well-known/oauth-protected-resource"
	if alias == "" && strings.TrimSpace(dynamicTarget) != "" {
		u += "?target=" + url.QueryEscape(strings.TrimSpace(dynamicTarget))
	}
	return u
}

// BuildIssuerURL returns the RFC 8414 issuer URL.
func BuildIssuerURL(origin, alias string) string {
	if alias != "" {
		return origin + BasePrefix(alias)
	}
	return origin
}

// BuildProtectedResourceMetadata builds the RFC 9728 JSON document.
func BuildProtectedResourceMetadata(origin, alias, dynamicTarget string) map[string]any {
	return map[string]any{
		"resource":                 BuildResourceURL(origin, alias, dynamicTarget),
		"authorization_servers":    []string{BuildIssuerURL(origin, alias)},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{ScopeIDempiere},
	}
}

// BuildAuthorizationServerMetadata builds the RFC 8414 JSON document.
func BuildAuthorizationServerMetadata(origin, alias, dynamicTarget string) map[string]any {
	prefix := origin + BasePrefix(alias)
	authz := prefix + "/oauth/authorize"
	if alias == "" && strings.TrimSpace(dynamicTarget) != "" {
		authz += "?target=" + url.QueryEscape(strings.TrimSpace(dynamicTarget))
	}
	return map[string]any{
		"issuer":                                BuildIssuerURL(origin, alias),
		"authorization_endpoint":                authz,
		"token_endpoint":                        prefix + "/oauth/token",
		"registration_endpoint":                 prefix + "/oauth/register",
		"revocation_endpoint":                   prefix + "/oauth/revoke",
		"response_types_supported":              []string{"code"},
		"response_modes_supported":              []string{"query"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post", "client_secret_basic"},
		"scopes_supported":                      []string{ScopeIDempiere},
	}
}

// BuildWWWAuthenticateHeader constructs the RFC 9728 WWW-Authenticate Bearer challenge header.
func BuildWWWAuthenticateHeader(origin, alias, dynamicTarget, errCode, errDesc string) string {
	metaURL := BuildProtectedResourceMetadataURL(origin, alias, dynamicTarget)
	var b strings.Builder
	b.WriteString("Bearer ")
	if errCode != "" {
		b.WriteString(`error="`)
		b.WriteString(sanitizeHeaderParam(errCode))
		b.WriteString(`", `)
		if errDesc != "" {
			b.WriteString(`error_description="`)
			b.WriteString(sanitizeHeaderParam(errDesc))
			b.WriteString(`", `)
		}
	}
	b.WriteString(`resource_metadata="`)
	b.WriteString(sanitizeHeaderParam(metaURL))
	b.WriteString(`"`)
	return b.String()
}

func sanitizeHeaderParam(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", "", "\n", "")
	return r.Replace(v)
}
