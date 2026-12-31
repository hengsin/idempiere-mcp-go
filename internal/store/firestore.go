package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const defaultMetadataTokenURL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"

// FirestoreStore persists OAuth 2.1 ephemeral flows and single-use authorization codes
// in Cloud Firestore via the REST v1 API (zero external SDK dependencies).
// Single-use authorization codes are consumed atomically via Firestore transactions.
// Rate limiting uses a fast local sliding bucket per instance.
type FirestoreStore struct {
	projectID  string
	databaseID string
	collection string
	baseURL    string
	httpClient *http.Client
	limiter    *MemoryStore // local per-instance rate limiter

	tokenMu     sync.Mutex
	cachedToken string
	tokenExpiry time.Time
}

// NewFirestoreStore creates a Firestore-backed StateStore for Cloud Run multi-instance deployments.
func NewFirestoreStore(projectID, databaseID, collection string) *FirestoreStore {
	if databaseID == "" {
		databaseID = "(default)"
	}
	if collection == "" {
		collection = "idempiere_mcp_oauth"
	}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &FirestoreStore{
		projectID:  projectID,
		databaseID: databaseID,
		collection: collection,
		baseURL:    "https://firestore.googleapis.com/v1",
		httpClient: &http.Client{
			Timeout:   15 * time.Second,
			Transport: transport,
		},
		limiter: NewMemoryStore(),
	}
}

func (f *FirestoreStore) dbRootPath() string {
	return fmt.Sprintf("projects/%s/databases/%s/documents",
		url.PathEscape(f.projectID),
		url.PathEscape(f.databaseID),
	)
}

func (f *FirestoreStore) docResourcePath(kind, id string) string {
	// Hash raw tokens/codes before using them as Firestore document IDs.
	sum := sha256.Sum256([]byte(kind + ":" + id))
	docID := kind + "_" + hex.EncodeToString(sum[:])
	return fmt.Sprintf("%s/%s/%s", f.dbRootPath(), url.PathEscape(f.collection), docID)
}

func (f *FirestoreStore) SaveFlow(ctx context.Context, flow *PendingAuthFlow) error {
	payload, err := json.Marshal(flow)
	if err != nil {
		return err
	}
	return f.putDoc(ctx, "flow", flow.FlowID, string(payload), flow.ExpiresAt)
}

func (f *FirestoreStore) GetFlow(ctx context.Context, flowID string) (*PendingAuthFlow, error) {
	if flowID == "" {
		return nil, nil
	}
	payload, ok, err := f.getDoc(ctx, "flow", flowID)
	if err != nil || !ok {
		return nil, err
	}
	var flow PendingAuthFlow
	if err := json.Unmarshal([]byte(payload), &flow); err != nil {
		_ = f.DeleteFlow(ctx, flowID)
		return nil, nil
	}
	if flow.IsExpired(time.Now()) {
		_ = f.DeleteFlow(ctx, flowID)
		return nil, nil
	}
	return &flow, nil
}

func (f *FirestoreStore) DeleteFlow(ctx context.Context, flowID string) error {
	if flowID == "" {
		return nil
	}
	return f.deleteDoc(ctx, "flow", flowID)
}

func (f *FirestoreStore) SaveAuthCode(ctx context.Context, rec *AuthCodeRecord) error {
	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return f.putDoc(ctx, "code", rec.Code, string(payload), rec.ExpiresAt)
}

// ConsumeAuthCode uses a Firestore transaction to read and delete the document atomically,
// guaranteeing single-use enforcement across concurrent Cloud Run instances.
func (f *FirestoreStore) ConsumeAuthCode(ctx context.Context, code string) (*AuthCodeRecord, error) {
	if code == "" {
		return nil, nil
	}
	token, err := f.accessToken()
	if err != nil {
		return nil, err
	}
	dbRoot := f.baseURL + "/" + f.dbRootPath()
	docPath := f.docResourcePath("code", code)

	// 1. Begin read/write transaction
	txBody := []byte(`{"options":{"readWrite":{}}}`)
	txResp, status, err := f.do(ctx, http.MethodPost, dbRoot+":beginTransaction", token, txBody)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("firestore beginTransaction failed: HTTP %d: %s", status, string(txResp))
	}
	var txOut struct {
		Transaction string `json:"transaction"`
	}
	if err := json.Unmarshal(txResp, &txOut); err != nil || txOut.Transaction == "" {
		return nil, fmt.Errorf("firestore beginTransaction missing transaction id")
	}

	committed := false
	defer func() {
		if !committed {
			rbCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			f.rollbackBestEffort(rbCtx, dbRoot, token, txOut.Transaction)
		}
	}()

	// 2. Get document inside the transaction (URL-escape base64 transaction token!)
	getURL := fmt.Sprintf("%s/%s?transaction=%s", f.baseURL, docPath, url.QueryEscape(txOut.Transaction))
	docBytes, status, err := f.do(ctx, http.MethodGet, getURL, token, nil)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("firestore get failed: HTTP %d: %s", status, string(docBytes))
	}

	var doc firestoreDoc
	if err := json.Unmarshal(docBytes, &doc); err != nil {
		return nil, fmt.Errorf("decode firestore document: %w", err)
	}

	// 3. Commit delete atomically (fails on concurrent modification/consumption)
	commitReq := map[string]any{
		"transaction": txOut.Transaction,
		"writes": []map[string]any{
			{
				"delete": docPath,
				"currentDocument": map[string]any{
					"updateTime": doc.UpdateTime,
				},
			},
		},
	}
	commitBody, _ := json.Marshal(commitReq)
	commitResp, status, err := f.do(ctx, http.MethodPost, dbRoot+":commit", token, commitBody)
	if err != nil {
		return nil, err
	}
	// Firestore REST maps gRPC FAILED_PRECONDITION -> 400 and ABORTED -> 409 (plus 412 for HTTP proxies).
	if status == http.StatusBadRequest || status == http.StatusConflict || status == http.StatusPreconditionFailed {
		if isFirestoreContentionError(status, commitResp) {
			return nil, nil
		}
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("firestore commit failed: HTTP %d: %s", status, string(commitResp))
	}
	committed = true

	raw := doc.Fields.Payload.StringValue
	if raw == "" {
		return nil, nil
	}
	var rec AuthCodeRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, nil
	}
	if rec.IsExpired(time.Now()) {
		return nil, nil
	}
	return &rec, nil
}

func isFirestoreContentionError(status int, body []byte) bool {
	if status == http.StatusConflict || status == http.StatusPreconditionFailed {
		return true
	}
	var errResp struct {
		Error struct {
			Status string `json:"status"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &errResp); err == nil {
		return errResp.Error.Status == "FAILED_PRECONDITION" || errResp.Error.Status == "ABORTED"
	}
	return false
}

func (f *FirestoreStore) AllowRequest(key string, maxRequests int, window time.Duration) bool {
	return f.limiter.AllowRequest(key, maxRequests, window)
}

type firestoreDoc struct {
	Name       string `json:"name,omitempty"`
	UpdateTime string `json:"updateTime,omitempty"`
	Fields     struct {
		Payload struct {
			StringValue string `json:"stringValue"`
		} `json:"payload"`
		ExpiresAt struct {
			TimestampValue string `json:"timestampValue"`
		} `json:"expiresAt"`
	} `json:"fields"`
}

func (f *FirestoreStore) putDoc(ctx context.Context, kind, id, payload string, expiresAt time.Time) error {
	token, err := f.accessToken()
	if err != nil {
		return err
	}
	docPath := f.docResourcePath(kind, id)
	body, err := json.Marshal(map[string]any{
		"fields": map[string]any{
			"payload": map[string]any{
				"stringValue": payload,
			},
			"expiresAt": map[string]any{
				"timestampValue": expiresAt.UTC().Format(time.RFC3339),
			},
		},
	})
	if err != nil {
		return err
	}
	resp, status, err := f.do(ctx, http.MethodPatch, f.baseURL+"/"+docPath, token, body)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("firestore write failed: HTTP %d: %s", status, string(resp))
	}
	return nil
}

func (f *FirestoreStore) getDoc(ctx context.Context, kind, id string) (string, bool, error) {
	token, err := f.accessToken()
	if err != nil {
		return "", false, err
	}
	docPath := f.docResourcePath(kind, id)
	resp, status, err := f.do(ctx, http.MethodGet, f.baseURL+"/"+docPath, token, nil)
	if err != nil {
		return "", false, err
	}
	if status == http.StatusNotFound {
		return "", false, nil
	}
	if status < 200 || status >= 300 {
		return "", false, fmt.Errorf("firestore get failed: HTTP %d: %s", status, string(resp))
	}
	var doc firestoreDoc
	if err := json.Unmarshal(resp, &doc); err != nil {
		return "", false, err
	}
	return doc.Fields.Payload.StringValue, true, nil
}

func (f *FirestoreStore) deleteDoc(ctx context.Context, kind, id string) error {
	token, err := f.accessToken()
	if err != nil {
		return err
	}
	docPath := f.docResourcePath(kind, id)
	resp, status, err := f.do(ctx, http.MethodDelete, f.baseURL+"/"+docPath, token, nil)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound {
		return nil
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("firestore delete failed: HTTP %d: %s", status, string(resp))
	}
	return nil
}

func (f *FirestoreStore) rollbackBestEffort(ctx context.Context, dbRoot, token, tx string) {
	body, _ := json.Marshal(map[string]string{"transaction": tx})
	_, _, _ = f.do(ctx, http.MethodPost, dbRoot+":rollback", token, body)
}

func (f *FirestoreStore) do(ctx context.Context, method, rawURL, token string, body []byte) ([]byte, int, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, r)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := f.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return data, resp.StatusCode, nil
}

func (f *FirestoreStore) accessToken() (string, error) {
	// Allow explicit bearer override for local testing or custom environments.
	if envTok := strings.TrimSpace(os.Getenv("GOOGLE_OAUTH_ACCESS_TOKEN")); envTok != "" {
		return envTok, nil
	}

	f.tokenMu.Lock()
	defer f.tokenMu.Unlock()

	if f.cachedToken != "" && time.Now().Add(60*time.Second).Before(f.tokenExpiry) {
		return f.cachedToken, nil
	}

	// Use a detached short timeout so one cancelled caller doesn't fail concurrent waiters.
	metaCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(metaCtx, http.MethodGet, defaultMetadataTokenURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := f.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch GCP metadata access token: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("GCP metadata token endpoint returned HTTP %d: %s", resp.StatusCode, string(body))
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.AccessToken == "" {
		return "", fmt.Errorf("invalid GCP metadata token response")
	}
	f.cachedToken = out.AccessToken
	ttl := time.Duration(out.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	f.tokenExpiry = time.Now().Add(ttl)
	return f.cachedToken, nil
}
