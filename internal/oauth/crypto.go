package oauth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	clientIDPrefix     = "mcp1."
	refreshTokenPrefix = "rt1."
	accessTokenPrefix  = "at1."
	maxClientNameLen   = 128
	maxRedirectURIs    = 10
	maxRedirectURILen  = 512
)

var (
	schemePattern         = regexp.MustCompile(`^[a-z][a-z0-9+.-]{1,63}$`)
	pkceS256ChallengeExpr = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	blockedSchemes        = map[string]bool{
		"javascript": true,
		"data":       true,
		"vbscript":   true,
		"file":       true,
		"blob":       true,
		"about":      true,
		"mailto":     true,
		"tel":        true,
		"ftp":        true,
		"jar":        true,
	}
)

// Crypto provides domain-separated HMAC-SHA256 signing (for stateless RFC 7591 DCR)
// and AES-256-GCM AEAD encryption (for stateless refresh tokens, dynamic access tokens,
// and ephemeral OAuth secrets).
type Crypto struct {
	dcrKey         []byte
	refreshAEAD    cipher.AEAD
	accessAEAD     cipher.AEAD
	flowStateAEAD  cipher.AEAD
	allowedSchemes []string
}

// NewCrypto derives independent cryptographic keys from masterSecret.
func NewCrypto(masterSecret []byte, allowedRedirectSchemes []string) (*Crypto, error) {
	if len(masterSecret) == 0 {
		return nil, errors.New("master OAuth secret must not be empty")
	}
	dcrKey := deriveKey(masterSecret, "idempiere-mcp-go:dcr-hmac-v1")
	refreshAEAD, err := newAESGCM(deriveKey(masterSecret, "idempiere-mcp-go:refresh-aead-v1"))
	if err != nil {
		return nil, err
	}
	accessAEAD, err := newAESGCM(deriveKey(masterSecret, "idempiere-mcp-go:access-aead-v1"))
	if err != nil {
		return nil, err
	}
	flowAEAD, err := newAESGCM(deriveKey(masterSecret, "idempiere-mcp-go:flow-aead-v1"))
	if err != nil {
		return nil, err
	}

	schemes := make([]string, 0, len(allowedRedirectSchemes))
	for _, s := range allowedRedirectSchemes {
		if t := strings.ToLower(strings.TrimSpace(s)); t != "" {
			schemes = append(schemes, t)
		}
	}

	return &Crypto{
		dcrKey:         dcrKey,
		refreshAEAD:    refreshAEAD,
		accessAEAD:     accessAEAD,
		flowStateAEAD:  flowAEAD,
		allowedSchemes: schemes,
	}, nil
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func deriveKey(master []byte, domain string) []byte {
	mac := hmac.New(sha256.New, master)
	mac.Write([]byte(domain))
	return mac.Sum(nil)
}

// RandomToken returns a cryptographically random base64url token.
func RandomToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// SHA256Base64URL computes SHA-256 and encodes it as unpadded base64url.
func SHA256Base64URL(input string) string {
	sum := sha256.Sum256([]byte(input))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ConstantTimeEquals compares two strings in constant time.
func ConstantTimeEquals(a, b string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// IsValidPKCES256Challenge checks that challenge is a 43-character unpadded base64url SHA-256 digest.
func IsValidPKCES256Challenge(challenge string) bool {
	return pkceS256ChallengeExpr.MatchString(challenge)
}

// VerifyPKCES256 validates an OAuth 2.1 PKCE S256 verifier against its stored challenge.
func VerifyPKCES256(verifier, expectedChallenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 || expectedChallenge == "" {
		return false
	}
	computed := SHA256Base64URL(verifier)
	return ConstantTimeEquals(computed, expectedChallenge)
}

// --- Stateless RFC 7591 Dynamic Client Registration ---

// RegisteredClient represents a verified dynamically registered OAuth client.
type RegisteredClient struct {
	ClientID     string
	ClientName   string
	RedirectURIs []string
	IssuedAt     int64
}

type dcrPayload struct {
	Name         string   `json:"n"`
	RedirectURIs []string `json:"r"`
	IssuedAt     int64    `json:"iat"`
}

// IsRedirectURIAllowed checks exact match or RFC 8252 loopback dynamic-port match.
func (c *RegisteredClient) IsRedirectURIAllowed(requested string, allowedSchemes []string) bool {
	if !isValidRedirectURI(requested, allowedSchemes) {
		return false
	}
	for _, reg := range c.RedirectURIs {
		if reg == requested {
			return true
		}
		if matchesLoopbackDynamicPort(reg, requested) {
			return true
		}
	}
	return false
}

// RegisterClient validates RFC 7591 registration metadata and returns a stateless HMAC-signed client_id.
func (c *Crypto) RegisterClient(raw map[string]any) (*RegisteredClient, error) {
	rawURIs, ok := raw["redirect_uris"].([]any)
	if !ok || len(rawURIs) == 0 || len(rawURIs) > maxRedirectURIs {
		return nil, fmt.Errorf("redirect_uris must be an array with 1 to %d entries", maxRedirectURIs)
	}

	redirectURIs := make([]string, 0, len(rawURIs))
	for _, item := range rawURIs {
		s, ok := item.(string)
		if !ok {
			return nil, errors.New("all redirect_uris must be strings")
		}
		uri := strings.TrimSpace(s)
		if !isValidRedirectURI(uri, c.allowedSchemes) {
			return nil, fmt.Errorf("disallowed or invalid redirect_uri: %s", uri)
		}
		if !slices.Contains(redirectURIs, uri) {
			redirectURIs = append(redirectURIs, uri)
		}
	}

	clientName := "MCP Client"
	if n, ok := raw["client_name"].(string); ok {
		n = strings.TrimSpace(n)
		if n != "" {
			clientName = truncateRunes(n, maxClientNameLen)
		}
	}

	issuedAt := time.Now().Unix()
	payload := dcrPayload{
		Name:         clientName,
		RedirectURIs: redirectURIs,
		IssuedAt:     issuedAt,
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := c.signDCR(encoded)
	clientID := clientIDPrefix + encoded + "." + base64.RawURLEncoding.EncodeToString(sig)

	return &RegisteredClient{
		ClientID:     clientID,
		ClientName:   clientName,
		RedirectURIs: redirectURIs,
		IssuedAt:     issuedAt,
	}, nil
}

func truncateRunes(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i]
		}
		count++
	}
	return s
}

// ResolveClient verifies the HMAC signature of a stateless DCR client_id and decodes its metadata.
func (c *Crypto) ResolveClient(clientID string) (*RegisteredClient, error) {
	if !strings.HasPrefix(clientID, clientIDPrefix) {
		return nil, errors.New("unknown client_id format")
	}
	rest := strings.TrimPrefix(clientID, clientIDPrefix)
	dot := strings.IndexByte(rest, '.')
	if dot <= 0 || dot >= len(rest)-1 {
		return nil, errors.New("malformed client_id")
	}
	encoded := rest[:dot]
	sigB64 := rest[dot+1:]
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return nil, errors.New("invalid client_id signature encoding")
	}
	expected := c.signDCR(encoded)
	if !hmac.Equal(sig, expected) {
		return nil, errors.New("invalid client_id signature")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("invalid client_id payload encoding")
	}
	var payload dcrPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, errors.New("invalid client_id payload JSON")
	}
	if len(payload.RedirectURIs) == 0 {
		return nil, errors.New("client_id contains no redirect_uris")
	}
	return &RegisteredClient{
		ClientID:     clientID,
		ClientName:   payload.Name,
		RedirectURIs: payload.RedirectURIs,
		IssuedAt:     payload.IssuedAt,
	}, nil
}

func (c *Crypto) signDCR(encodedPayload string) []byte {
	mac := hmac.New(sha256.New, c.dcrKey)
	mac.Write([]byte("idempiere-mcp-dcr-v1:"))
	mac.Write([]byte(encodedPayload))
	return mac.Sum(nil)
}

func isValidRedirectURI(raw string, allowedCustomSchemes []string) bool {
	if raw == "" || len(raw) > maxRedirectURILen || strings.ContainsAny(raw, "\r\n ") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Fragment != "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if blockedSchemes[scheme] || !schemePattern.MatchString(scheme) {
		return false
	}
	if scheme == "https" {
		return u.Host != "" && u.User == nil
	}
	if scheme == "http" {
		if u.User != nil {
			return false
		}
		h := strings.ToLower(u.Hostname())
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	}
	// Custom native desktop schemes: allow if in explicit allow-list.
	return slices.Contains(allowedCustomSchemes, scheme)
}

func matchesLoopbackDynamicPort(registered, requested string) bool {
	uReg, err1 := url.Parse(registered)
	uReq, err2 := url.Parse(requested)
	if err1 != nil || err2 != nil {
		return false
	}
	if !strings.EqualFold(uReg.Scheme, "http") || !strings.EqualFold(uReq.Scheme, "http") {
		return false
	}
	hReg := strings.ToLower(uReg.Hostname())
	hReq := strings.ToLower(uReq.Hostname())
	if hReg != hReq || (hReg != "127.0.0.1" && hReg != "::1" && hReg != "localhost") {
		return false
	}
	return uReg.Path == uReq.Path && uReg.RawQuery == uReq.RawQuery && uReg.Fragment == "" && uReq.Fragment == ""
}

// --- AEAD Sealing for Refresh Tokens, Dynamic Access Tokens & Ephemeral Flow Secrets ---

// SealedRefreshPayload is encrypted inside the stateless MCP refresh token.
type SealedRefreshPayload struct {
	TargetAlias      string `json:"a,omitempty"`
	TargetBaseURL    string `json:"u"`
	TargetDynamic    bool   `json:"d,omitempty"`
	RESTRefreshToken string `json:"r"`
	MCPClientID      string `json:"cid,omitempty"`
	ClientID         int    `json:"c"`
	UserID           int    `json:"uid"`
	IssuedAt         int64  `json:"iat"`
}

// SealRefreshToken encrypts a refresh payload into an opaque AEAD-authenticated token string.
func (c *Crypto) SealRefreshToken(p *SealedRefreshPayload) (string, error) {
	if p.IssuedAt == 0 {
		p.IssuedAt = time.Now().Unix()
	}
	plaintext, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	sealed, err := sealAESGCM(c.refreshAEAD, plaintext, []byte(refreshTokenPrefix))
	if err != nil {
		return "", err
	}
	return refreshTokenPrefix + sealed, nil
}

// OpenRefreshToken decrypts and authenticates an opaque MCP refresh token.
func (c *Crypto) OpenRefreshToken(token string) (*SealedRefreshPayload, error) {
	if !strings.HasPrefix(token, refreshTokenPrefix) {
		return nil, errors.New("invalid refresh token format")
	}
	raw := strings.TrimPrefix(token, refreshTokenPrefix)
	plaintext, err := openAESGCM(c.refreshAEAD, raw, []byte(refreshTokenPrefix))
	if err != nil {
		return nil, errors.New("invalid or tampered refresh token")
	}
	var p SealedRefreshPayload
	if err := json.Unmarshal(plaintext, &p); err != nil {
		return nil, errors.New("corrupt refresh token payload")
	}
	if p.TargetBaseURL == "" || p.RESTRefreshToken == "" {
		return nil, errors.New("incomplete refresh token payload")
	}
	return &p, nil
}

// IsSealedRefreshToken reports whether a token looks like an MCP-issued sealed refresh token.
func IsSealedRefreshToken(token string) bool {
	return strings.HasPrefix(token, refreshTokenPrefix)
}

// SealedAccessPayload binds a dynamic-mode OAuth access token to its validated target URL.
type SealedAccessPayload struct {
	TargetBaseURL   string `json:"u"`
	RESTAccessToken string `json:"t"`
	MCPClientID     string `json:"cid,omitempty"`
	IssuedAt        int64  `json:"iat"`
}

// SealAccessToken encrypts a dynamic access token payload into an AEAD-authenticated token string.
func (c *Crypto) SealAccessToken(p *SealedAccessPayload) (string, error) {
	if p.IssuedAt == 0 {
		p.IssuedAt = time.Now().Unix()
	}
	plaintext, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	sealed, err := sealAESGCM(c.accessAEAD, plaintext, []byte(accessTokenPrefix))
	if err != nil {
		return "", err
	}
	return accessTokenPrefix + sealed, nil
}

// OpenAccessToken decrypts and authenticates a sealed dynamic access token.
func (c *Crypto) OpenAccessToken(token string) (*SealedAccessPayload, error) {
	if !strings.HasPrefix(token, accessTokenPrefix) {
		return nil, errors.New("invalid access token format")
	}
	raw := strings.TrimPrefix(token, accessTokenPrefix)
	plaintext, err := openAESGCM(c.accessAEAD, raw, []byte(accessTokenPrefix))
	if err != nil {
		return nil, errors.New("invalid or tampered access token")
	}
	var p SealedAccessPayload
	if err := json.Unmarshal(plaintext, &p); err != nil {
		return nil, errors.New("corrupt access token payload")
	}
	if p.TargetBaseURL == "" || p.RESTAccessToken == "" {
		return nil, errors.New("incomplete access token payload")
	}
	return &p, nil
}

// IsSealedAccessToken reports whether a token is an MCP-issued sealed dynamic access token.
func IsSealedAccessToken(token string) bool {
	return strings.HasPrefix(token, accessTokenPrefix)
}

// SealSecret encrypts an ephemeral secret (e.g. pre-auth token or auth code bundle) for storage.
func (c *Crypto) SealSecret(aad, plaintext []byte) (string, error) {
	return sealAESGCM(c.flowStateAEAD, plaintext, aad)
}

// OpenSecret decrypts an ephemeral secret sealed with SealSecret.
func (c *Crypto) OpenSecret(aad []byte, sealed string) ([]byte, error) {
	return openAESGCM(c.flowStateAEAD, sealed, aad)
}

func sealAESGCM(aead cipher.AEAD, plaintext, aad []byte) (string, error) {
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ciphertext := aead.Seal(nonce, nonce, plaintext, aad)
	return base64.RawURLEncoding.EncodeToString(ciphertext), nil
}

func openAESGCM(aead cipher.AEAD, encoded string, aad []byte) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	if len(raw) < ns {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ct := raw[:ns], raw[ns:]
	return aead.Open(nil, nonce, ct, aad)
}

// ParseJWTClaimsUnsafe decodes JWT payload claims WITHOUT verifying signature.
// Use strictly for reading non-authoritative metadata (like exp, AD_User_ID, AD_Client_ID)
// from a token freshly received over TLS from iDempiere REST.
func ParseJWTClaimsUnsafe(jwt string) (map[string]any, error) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(data, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// ExtractExpiresInSeconds computes remaining seconds from a JWT's exp claim, falling back to 3600.
func ExtractExpiresInSeconds(accessToken string) int64 {
	claims, err := ParseJWTClaimsUnsafe(accessToken)
	if err != nil {
		return 3600
	}
	if expVal, ok := claims["exp"].(float64); ok && expVal > 0 {
		diff := int64(expVal) - time.Now().Unix()
		if diff < 60 {
			return 60
		}
		return diff
	}
	return 3600
}

// ExtractIntClaim reads an integer claim from decoded JWT claims.
func ExtractIntClaim(claims map[string]any, key string) (int, bool) {
	if claims == nil {
		return 0, false
	}
	v, ok := claims[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	default:
		return 0, false
	}
}
