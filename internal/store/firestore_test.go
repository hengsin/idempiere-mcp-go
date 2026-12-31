package store

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFirestoreConsumeAuthCodeEscapesTransactionAndHandlesContention(t *testing.T) {
	const rawTxToken = "tx+with/special=chars=="
	var sawEscapedTx atomic.Bool
	var rollbackCalls atomic.Int32
	var commitStatus atomic.Int32
	commitStatus.Store(http.StatusOK)

	recordPayload, _ := json.Marshal(&AuthCodeRecord{
		Code:          "code-abc",
		ExpiresAt:     time.Now().Add(time.Minute),
		ClientID:      "mcp1.client",
		TargetBaseURL: "https://erp.example.com/api/v1",
		TargetDynamic: true,
	})

	mockFS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fake-gcp-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, ":beginTransaction"):
			_ = json.NewEncoder(w).Encode(map[string]string{"transaction": rawTxToken})
		case strings.HasSuffix(r.URL.Path, ":commit"):
			status := int(commitStatus.Load())
			if status == http.StatusBadRequest {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"code":400,"status":"FAILED_PRECONDITION","message":"exists"}}`))
				return
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{}`))
		case strings.HasSuffix(r.URL.Path, ":rollback"):
			rollbackCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodGet:
			// Verify transaction token was properly query-escaped (+ and / and = encoded)
			if strings.Contains(r.URL.RawQuery, "transaction=tx%2Bwith%2Fspecial%3Dchars%3D%3D") {
				sawEscapedTx.Store(true)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"fields": map[string]any{
					"payload": map[string]string{"stringValue": string(recordPayload)},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockFS.Close()

	fs := NewFirestoreStore("test-proj", "(default)", "oauth_col")
	fs.baseURL = mockFS.URL
	fs.httpClient = mockFS.Client()
	fs.cachedToken = "fake-gcp-token"
	fs.tokenExpiry = time.Now().Add(time.Hour)

	// 1. Happy path: transaction query param must be URL-escaped, no rollback called
	rec, err := fs.ConsumeAuthCode(context.Background(), "code-abc")
	if err != nil || rec == nil || !rec.TargetDynamic || rec.ClientID != "mcp1.client" {
		t.Fatalf("ConsumeAuthCode failed: rec=%+v err=%v", rec, err)
	}
	if !sawEscapedTx.Load() {
		t.Fatal("expected Firestore GET to query-escape base64 transaction token (+, /, =)")
	}
	if rollbackCalls.Load() != 0 {
		t.Fatalf("expected 0 rollbacks on commit success, got %d", rollbackCalls.Load())
	}

	// 2. Contention via 400 FAILED_PRECONDITION returns (nil, nil) and rolls back cleanly
	commitStatus.Store(http.StatusBadRequest)
	rec2, err := fs.ConsumeAuthCode(context.Background(), "code-abc")
	if err != nil || rec2 != nil {
		t.Fatalf("expected (nil, nil) on FAILED_PRECONDITION contention, got rec=%+v err=%v", rec2, err)
	}
	if rollbackCalls.Load() != 1 {
		t.Fatalf("expected 1 rollback on contention, got %d", rollbackCalls.Load())
	}
}
