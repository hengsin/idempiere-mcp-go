package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderLogMigrationScript     = "X-ID-LogMigrationScript"
	HeaderAdempiereSys           = "X-ID-AdempiereSys"
	HeaderMigrationScriptComment = "X-ID-MigrationScriptComment"
	maxResponseBytes             = 32 << 20 // 32 MiB
)

var defaultHTTPClient = &http.Client{Timeout: 60 * time.Second}

// APIError represents a non-2xx HTTP response from iDempiere REST.
type APIError struct {
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Body)
	}
	return fmt.Sprintf("HTTP %d", e.StatusCode)
}

// Client is a lightweight HTTP client scoped to a single iDempiere REST base URL.
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// NewClient constructs a REST client for the given base URL and HTTP client.
func NewClient(baseURL string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = defaultHTTPClient
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTP:    httpClient,
	}
}

func (c *Client) Get(ctx context.Context, path, token string) (json.RawMessage, error) {
	return c.doJSON(ctx, http.MethodGet, path, nil, token, nil)
}

func (c *Client) Post(ctx context.Context, path string, body any, token string, headers map[string]string) (json.RawMessage, error) {
	return c.doJSON(ctx, http.MethodPost, path, body, token, headers)
}

func (c *Client) Put(ctx context.Context, path string, body any, token string, headers map[string]string) (json.RawMessage, error) {
	return c.doJSON(ctx, http.MethodPut, path, body, token, headers)
}

func (c *Client) Delete(ctx context.Context, path, token string, headers map[string]string) (json.RawMessage, error) {
	return c.doJSON(ctx, http.MethodDelete, path, nil, token, headers)
}

func (c *Client) GetYAML(ctx context.Context, path, token string) (string, error) {
	data, _, err := c.doRaw(ctx, http.MethodGet, path, nil, token, "application/yaml", "", nil)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (c *Client) GetBinary(ctx context.Context, path, token, accept string) ([]byte, string, error) {
	return c.doRaw(ctx, http.MethodGet, path, nil, token, accept, "", nil)
}

func (c *Client) PutBinary(ctx context.Context, path string, data []byte, token string, headers map[string]string) (json.RawMessage, error) {
	contentType := "application/octet-stream"
	if headers != nil && headers["Content-Type"] != "" {
		contentType = headers["Content-Type"]
	}
	respBody, _, err := c.doRaw(ctx, http.MethodPut, path, data, token, "application/json", contentType, headers)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(respBody)) == 0 {
		return json.RawMessage(`{}`), nil
	}
	if !json.Valid(respBody) {
		return nil, fmt.Errorf("invalid JSON response from server: %s", string(respBody))
	}
	return json.RawMessage(respBody), nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, token string, headers map[string]string) (json.RawMessage, error) {
	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal request body: %w", err)
		}
	} else if method == http.MethodPost || method == http.MethodPut {
		bodyBytes = []byte("{}")
	}

	respBody, _, err := c.doRaw(ctx, method, path, bodyBytes, token, "application/json", "application/json", headers)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(respBody)
	if len(trimmed) == 0 {
		return json.RawMessage(`{}`), nil
	}
	if !json.Valid(trimmed) {
		return json.RawMessage(mustQuote(string(trimmed))), nil
	}
	return json.RawMessage(trimmed), nil
}

func (c *Client) doRaw(ctx context.Context, method, path string, body []byte, token, accept, contentType string, headers map[string]string) ([]byte, string, error) {
	fullURL := c.BaseURL
	if strings.HasPrefix(path, "/") {
		fullURL += path
	} else {
		fullURL += "/" + path
	}

	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, reader)
	if err != nil {
		return nil, "", fmt.Errorf("build request: %w", err)
	}

	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if contentType != "" && (body != nil || method == http.MethodPost || method == http.MethodPut) {
		req.Header.Set("Content-Type", contentType)
	}
	if strings.TrimSpace(token) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	}
	for k, v := range headers {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			req.Header.Set(k, v)
		}
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("read response: %w", err)
	}
	if len(respBody) > maxResponseBytes {
		return nil, "", fmt.Errorf("response body exceeds maximum allowed size (%d bytes)", maxResponseBytes)
	}

	if resp.StatusCode >= 300 {
		return nil, "", &APIError{
			StatusCode: resp.StatusCode,
			Body:       string(respBody),
		}
	}

	return respBody, resp.Header.Get("Content-Type"), nil
}

func mustQuote(s string) []byte {
	b, _ := json.Marshal(s)
	return b
}

// --- iDempiere REST Auth API DTOs & Helpers ---

// Option represents an id/name pair returned by /auth/tokens, /auth/roles, /auth/organizations, /auth/warehouses.
type Option struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

// AuthTokensResponse maps POST /api/v1/auth/tokens and PUT /api/v1/auth/tokens responses.
type AuthTokensResponse struct {
	Clients        []Option `json:"clients"`
	Token          string   `json:"token"`
	RefreshToken   string   `json:"refresh_token"`
	ClientID       *int     `json:"clientId"`
	UserID         *int     `json:"userId"`
	RoleID         *int     `json:"roleId"`
	OrganizationID *int     `json:"organizationId"`
	WarehouseID    *int     `json:"warehouseId"`
	Language       string   `json:"language"`
}

// Authenticate calls POST /auth/tokens with username and password.
func (c *Client) Authenticate(ctx context.Context, userName, password string) (*AuthTokensResponse, error) {
	payload := map[string]string{
		"userName": userName,
		"password": password,
	}
	raw, err := c.Post(ctx, "/auth/tokens", payload, "", nil)
	if err != nil {
		return nil, err
	}
	var out AuthTokensResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode auth response: %w", err)
	}
	return &out, nil
}

// GetRoles calls GET /auth/roles?client=<clientID>.
func (c *Client) GetRoles(ctx context.Context, token string, clientID int) ([]Option, error) {
	raw, err := c.Get(ctx, "/auth/roles?client="+strconv.Itoa(clientID), token)
	if err != nil {
		return nil, err
	}
	var wrapper struct {
		Roles []Option `json:"roles"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, fmt.Errorf("decode roles response: %w", err)
	}
	return wrapper.Roles, nil
}

// GetOrganizations calls GET /auth/organizations?client=<clientID>&role=<roleID>.
func (c *Client) GetOrganizations(ctx context.Context, token string, clientID, roleID int) ([]Option, error) {
	q := url.Values{}
	q.Set("client", strconv.Itoa(clientID))
	q.Set("role", strconv.Itoa(roleID))
	raw, err := c.Get(ctx, "/auth/organizations?"+q.Encode(), token)
	if err != nil {
		return nil, err
	}
	var wrapper struct {
		Organizations []Option `json:"organizations"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, fmt.Errorf("decode organizations response: %w", err)
	}
	return wrapper.Organizations, nil
}

// GetWarehouses calls GET /auth/warehouses?client=<clientID>&role=<roleID>&organization=<orgID>.
func (c *Client) GetWarehouses(ctx context.Context, token string, clientID, roleID, orgID int) ([]Option, error) {
	q := url.Values{}
	q.Set("client", strconv.Itoa(clientID))
	q.Set("role", strconv.Itoa(roleID))
	q.Set("organization", strconv.Itoa(orgID))
	raw, err := c.Get(ctx, "/auth/warehouses?"+q.Encode(), token)
	if err != nil {
		return nil, err
	}
	var wrapper struct {
		Warehouses []Option `json:"warehouses"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, fmt.Errorf("decode warehouses response: %w", err)
	}
	return wrapper.Warehouses, nil
}

// GetClientLanguage calls GET /auth/language?client=<clientID>.
func (c *Client) GetClientLanguage(ctx context.Context, token string, clientID int) (string, error) {
	raw, err := c.Get(ctx, "/auth/language?client="+strconv.Itoa(clientID), token)
	if err != nil {
		return "", err
	}
	var wrapper struct {
		ADLanguage string `json:"AD_Language"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return "", fmt.Errorf("decode language response: %w", err)
	}
	return wrapper.ADLanguage, nil
}

// LoginParams represents PUT /auth/tokens request parameters.
type LoginParams struct {
	ClientID       string `json:"clientId"`
	RoleID         string `json:"roleId"`
	OrganizationID string `json:"organizationId"`
	WarehouseID    string `json:"warehouseId,omitempty"`
	Language       string `json:"language,omitempty"`
}

// SelectContext calls PUT /auth/tokens to exchange a pre-auth token for a fully-scoped REST JWT + refresh_token.
func (c *Client) SelectContext(ctx context.Context, preAuthToken string, params LoginParams) (*AuthTokensResponse, error) {
	raw, err := c.Put(ctx, "/auth/tokens", params, preAuthToken, nil)
	if err != nil {
		return nil, err
	}
	var out AuthTokensResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode context token response: %w", err)
	}
	return &out, nil
}

// RefreshResponse maps POST /api/v1/auth/refresh response.
type RefreshResponse struct {
	Token        string `json:"token"`
	RefreshToken string `json:"refresh_token"`
}

// Refresh calls POST /auth/refresh.
func (c *Client) Refresh(ctx context.Context, refreshToken string, clientID, userID int) (*RefreshResponse, error) {
	payload := map[string]any{
		"refresh_token": refreshToken,
		"clientId":      clientID,
		"userId":        userID,
	}
	raw, err := c.Post(ctx, "/auth/refresh", payload, "", nil)
	if err != nil {
		return nil, err
	}
	var out RefreshResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode refresh response: %w", err)
	}
	return &out, nil
}

// Logout calls POST /auth/logout.
func (c *Client) Logout(ctx context.Context, token string) error {
	payload := map[string]string{
		"token": token,
	}
	_, err := c.Post(ctx, "/auth/logout", payload, "", nil)
	return err
}
