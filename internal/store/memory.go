package store

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMaxFlows   = 10000
	defaultMaxCodes   = 10000
	defaultMaxBuckets = 10000
	bucketSweepEvery  = 10 * time.Second
)

type memEntry struct {
	raw       []byte
	expiresAt time.Time
}

func (e memEntry) isExpired(now time.Time) bool {
	return !e.expiresAt.IsZero() && !now.Before(e.expiresAt)
}

type rateBucket struct {
	expiresAt time.Time
	count     int
}

// MemoryStore is a thread-safe in-memory StateStore suitable for single-instance
// deployments, local testing, and unit tests.
type MemoryStore struct {
	mu       sync.Mutex
	flows    map[string]memEntry
	codes    map[string]memEntry
	maxFlows int
	maxCodes int
	writes   atomic.Uint64

	bucketMu        sync.Mutex
	buckets         map[string]*rateBucket
	maxBuckets      int
	lastBucketSweep time.Time
}

// NewMemoryStore creates an initialized MemoryStore with bounded capacity.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		flows:      make(map[string]memEntry),
		codes:      make(map[string]memEntry),
		maxFlows:   defaultMaxFlows,
		maxCodes:   defaultMaxCodes,
		buckets:    make(map[string]*rateBucket),
		maxBuckets: defaultMaxBuckets,
	}
}

func (m *MemoryStore) SaveFlow(_ context.Context, flow *PendingAuthFlow) error {
	raw, err := json.Marshal(flow)
	if err != nil {
		return err
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.flows[flow.FlowID]; !exists && len(m.flows) >= m.maxFlows {
		m.sweepExpiredLocked(now)
		if len(m.flows) >= m.maxFlows {
			return ErrStoreFull
		}
	}
	m.flows[flow.FlowID] = memEntry{raw: raw, expiresAt: flow.ExpiresAt}
	if m.writes.Add(1)%64 == 0 {
		m.sweepExpiredLocked(now)
	}
	return nil
}

func (m *MemoryStore) GetFlow(_ context.Context, flowID string) (*PendingAuthFlow, error) {
	if flowID == "" {
		return nil, nil
	}
	now := time.Now()
	m.mu.Lock()
	entry, ok := m.flows[flowID]
	if ok && entry.isExpired(now) {
		delete(m.flows, flowID)
		ok = false
	}
	m.mu.Unlock()
	if !ok {
		return nil, nil
	}
	var flow PendingAuthFlow
	if err := json.Unmarshal(entry.raw, &flow); err != nil {
		m.mu.Lock()
		delete(m.flows, flowID)
		m.mu.Unlock()
		return nil, nil
	}
	if flow.IsExpired(now) {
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
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.codes[rec.Code]; !exists && len(m.codes) >= m.maxCodes {
		m.sweepExpiredLocked(now)
		if len(m.codes) >= m.maxCodes {
			return ErrStoreFull
		}
	}
	m.codes[rec.Code] = memEntry{raw: raw, expiresAt: rec.ExpiresAt}
	if m.writes.Add(1)%64 == 0 {
		m.sweepExpiredLocked(now)
	}
	return nil
}

func (m *MemoryStore) ConsumeAuthCode(_ context.Context, code string) (*AuthCodeRecord, error) {
	if code == "" {
		return nil, nil
	}
	now := time.Now()
	m.mu.Lock()
	entry, ok := m.codes[code]
	if ok {
		delete(m.codes, code)
	}
	m.mu.Unlock()
	if !ok || entry.isExpired(now) {
		return nil, nil
	}
	var rec AuthCodeRecord
	if err := json.Unmarshal(entry.raw, &rec); err != nil {
		return nil, nil
	}
	if rec.IsExpired(now) {
		return nil, nil
	}
	return &rec, nil
}

func (m *MemoryStore) AllowRequest(key string, maxRequests int, window time.Duration) bool {
	now := time.Now()
	m.bucketMu.Lock()
	defer m.bucketMu.Unlock()

	b, ok := m.buckets[key]
	if ok && now.Before(b.expiresAt) {
		b.count++
		return b.count <= maxRequests
	}

	// Only sweep expired buckets periodically or when at capacity.
	if len(m.buckets) >= m.maxBuckets && now.Sub(m.lastBucketSweep) >= bucketSweepEvery {
		for k, v := range m.buckets {
			if !now.Before(v.expiresAt) {
				delete(m.buckets, k)
			}
		}
		m.lastBucketSweep = now
	}
	if !ok && len(m.buckets) >= m.maxBuckets {
		// Fail closed under extreme rate-limiter flooding rather than unbounded memory growth or O(N) scan per call.
		return false
	}

	m.buckets[key] = &rateBucket{expiresAt: now.Add(window), count: 1}
	return 1 <= maxRequests
}

func (m *MemoryStore) sweepExpiredLocked(now time.Time) {
	for k, e := range m.flows {
		if e.isExpired(now) {
			delete(m.flows, k)
		}
	}
	for k, e := range m.codes {
		if e.isExpired(now) {
			delete(m.codes, k)
		}
	}
}
