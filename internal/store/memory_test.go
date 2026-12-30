package store

import (
	"context"
	"testing"
	"time"
)

func TestMemoryStoreAuthCodeAtomicConsume(t *testing.T) {
	st := NewMemoryStore()
	ctx := context.Background()

	rec := &AuthCodeRecord{
		Code:      "code-123",
		ExpiresAt: time.Now().Add(time.Minute),
		ClientID:  "mcp1.test",
	}
	if err := st.SaveAuthCode(ctx, rec); err != nil {
		t.Fatalf("SaveAuthCode: %v", err)
	}

	first, err := st.ConsumeAuthCode(ctx, "code-123")
	if err != nil || first == nil || first.ClientID != "mcp1.test" {
		t.Fatalf("first consume failed: rec=%+v err=%v", first, err)
	}

	second, err := st.ConsumeAuthCode(ctx, "code-123")
	if err != nil || second != nil {
		t.Fatalf("expected single-use consume to return nil on replay, got rec=%+v err=%v", second, err)
	}
}

func TestMemoryStoreExpirationAndRateLimit(t *testing.T) {
	st := NewMemoryStore()
	ctx := context.Background()

	flow := &PendingAuthFlow{
		FlowID:    "expired-flow",
		ExpiresAt: time.Now().Add(-time.Second),
	}
	if err := st.SaveFlow(ctx, flow); err != nil {
		t.Fatalf("SaveFlow: %v", err)
	}
	got, err := st.GetFlow(ctx, "expired-flow")
	if err != nil || got != nil {
		t.Fatalf("expected expired flow to return nil, got %+v err=%v", got, err)
	}

	if !st.AllowRequest("ip:1", 2, time.Minute) {
		t.Fatal("request 1 should pass")
	}
	if !st.AllowRequest("ip:1", 2, time.Minute) {
		t.Fatal("request 2 should pass")
	}
	if st.AllowRequest("ip:1", 2, time.Minute) {
		t.Fatal("request 3 should be rate limited")
	}
}
