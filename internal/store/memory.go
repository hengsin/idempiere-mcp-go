package store

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"
)

type rateBucket struct {
	windowStart time.Time
	count       int
}

// MemoryStore is a thread-safe in-memory StateStore suitable for single-instance
// deployments, local testing, and unit tests.
type MemoryStore struct {
	mu      sync.Mutex
	flows   map[string][]byte
	codes   map[string][]byte
	buckets map[string]*rateBucket
	writes  atomic.Uint64
}

// NewMemoryStore creates an initialized MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		flows:   make(map[string][]byte),
		codes:   make(map[string][]byte),
		buckets: make(map[string]*rateBucket),
	}
}

func (m *MemoryStore) SaveFlow(_ context.Context, flow *PendingAuthFlow) error {
	raw, err := json.Marshal(flow)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.flows[flow.FlowID] = raw
	m.maybeSweepLocked(time.Now())
	m.mu.Unlock()
	return nil
}

func (m *MemoryStore) GetFlow(_ context.Context, flowID string) (*PendingAuthFlow, error) {
	if flowID == "" {
		return nil, nil
	}
	m.mu.Lock()
	raw, ok := m.flows[flowID]
	m.mu.Unlock()
	if !ok {
		return nil, nil
	}
	var flow PendingAuthFlow
	if err := json.Unmarshal(raw, &flow); err != nil {
		m.mu.Lock()
		delete(m.flows, flowID)
		m.mu.Unlock()
		return nil, nil
	}
	if flow.IsExpired(time.Now()) {
		m.mu.Lock()
		delete(m.flows, flowID)
		m.mu.Unlock()
		return nil, nil
	}
	return &flow, nil
}

func (m *MemoryStore) DeleteFlow(_ context.Context, flowID string) error {
	if flowID == "" {
		return nil
	}
	m.mu.Lock()
	delete(m.flows, flowID)
	m.mu.Unlock()
	return nil
}

func (m *MemoryStore) SaveAuthCode(_ context.Context, rec *AuthCodeRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.codes[rec.Code] = raw
	m.maybeSweepLocked(time.Now())
	m.mu.Unlock()
	return nil
}

func (m *MemoryStore) ConsumeAuthCode(_ context.Context, code string) (*AuthCodeRecord, error) {
	if code == "" {
		return nil, nil
	}
	m.mu.Lock()
	raw, ok := m.codes[code]
	if ok {
		delete(m.codes, code)
	}
	m.mu.Unlock()
	if !ok {
		return nil, nil
	}
	var rec AuthCodeRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, nil
	}
	if rec.IsExpired(time.Now()) {
		return nil, nil
	}
	return &rec, nil
}

func (m *MemoryStore) AllowRequest(key string, maxRequests int, window time.Duration) bool {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.buckets) > 10000 {
		for k, b := range m.buckets {
			if now.Sub(b.windowStart) >= window {
				delete(m.buckets, k)
			}
		}
	}

	b, ok := m.buckets[key]
	if !ok || now.Sub(b.windowStart) >= window {
		m.buckets[key] = &rateBucket{windowStart: now, count: 1}
		return 1 <= maxRequests
	}
	b.count++
	return b.count <= maxRequests
}

func (m *MemoryStore) maybeSweepLocked(now time.Time) {
	if m.writes.Add(1)%64 != 0 {
		return
	}
	for k, raw := range m.flows {
		var f PendingAuthFlow
		if err := json.Unmarshal(raw, &f); err != nil || f.IsExpired(now) {
			delete(m.flows, k)
		}
	}
	for k, raw := range m.codes {
		var c AuthCodeRecord
		if err := json.Unmarshal(raw, &c); err != nil || c.IsExpired(now) {
			delete(m.codes, k)
		}
	}
}
