package store

import (
	"context"
	"errors"
	"time"
)

// ErrStoreFull is returned when an in-memory state store reaches its safety capacity.
var ErrStoreFull = errors.New("state store capacity exceeded")

// ClientOption represents an accessible iDempiere tenant/client from POST /auth/tokens.
type ClientOption struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

// PendingAuthFlow holds ephemeral state for a browser OAuth 2.1 authorization flow.
type PendingAuthFlow struct {
	FlowID    string    `json:"flow_id"`
	ExpiresAt time.Time `json:"expires_at"`

	// Target backend (bound at flow creation or set during login in dynamic mode)
	TargetAlias   string `json:"target_alias,omitempty"`
	TargetBaseURL string `json:"target_base_url,omitempty"`
	TargetDynamic bool   `json:"target_dynamic,omitempty"`

	// MCP OAuth 2.1 parameters
	ClientID      string `json:"client_id"`
	ClientName    string `json:"client_name"`
	RedirectURI   string `json:"redirect_uri"`
	State         string `json:"state,omitempty"`
	CodeChallenge string `json:"code_challenge"`
	Resource      string `json:"resource,omitempty"`
	Scope         string `json:"scope,omitempty"`

	// CSRF and browser binding
	CSRFToken         string `json:"csrf_token"`
	BrowserCookieHash string `json:"browser_cookie_hash"`

	// Post-password-login state (pre-auth REST token is AEAD-encrypted at rest)
	AuthenticatedUser string         `json:"authenticated_user,omitempty"`
	SealedPreAuth     string         `json:"sealed_pre_auth,omitempty"`
	Clients           []ClientOption `json:"clients,omitempty"`
}

// IsExpired reports whether the flow has expired.
func (f *PendingAuthFlow) IsExpired(now time.Time) bool {
	return !f.ExpiresAt.IsZero() && !now.Before(f.ExpiresAt)
}

// AuthCodeRecord holds a single-use OAuth 2.1 authorization code bound to the PKCE challenge,
// target URL, and AEAD-encrypted token bundle returned by iDempiere REST.
type AuthCodeRecord struct {
	Code          string    `json:"code"`
	ExpiresAt     time.Time `json:"expires_at"`
	ClientID      string    `json:"client_id"`
	RedirectURI   string    `json:"redirect_uri"`
	CodeChallenge string    `json:"code_challenge"`
	Resource      string    `json:"resource,omitempty"`
	TargetAlias   string    `json:"target_alias,omitempty"`
	TargetBaseURL string    `json:"target_base_url"`
	TargetDynamic bool      `json:"target_dynamic,omitempty"`

	// AEAD-encrypted IssuedTokenBundle (access token, refresh token, clientId, userId, expiresIn)
	SealedTokens string `json:"sealed_tokens"`
}

// IsExpired reports whether the authorization code has expired.
func (c *AuthCodeRecord) IsExpired(now time.Time) bool {
	return !c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt)
}

// StateStore persists ephemeral OAuth 2.1 flows and single-use authorization codes.
type StateStore interface {
	SaveFlow(ctx context.Context, flow *PendingAuthFlow) error
	GetFlow(ctx context.Context, flowID string) (*PendingAuthFlow, error)
	DeleteFlow(ctx context.Context, flowID string) error

	SaveAuthCode(ctx context.Context, rec *AuthCodeRecord) error
	// ConsumeAuthCode atomically retrieves and deletes an authorization code.
	// Returns (nil, nil) if the code does not exist or is expired.
	ConsumeAuthCode(ctx context.Context, code string) (*AuthCodeRecord, error)

	// AllowRequest applies a per-key fixed-window rate limit.
	AllowRequest(key string, maxRequests int, window time.Duration) bool
}
