// internal/ratelimit/limiter.go
package ratelimit

import (
	"sync"
	"time"
)

// FixedWindow enforces a per-key request quota inside a sliding/resetting time window.
// Periodic cleanup bounds memory usage on low-RAM servers.
type FixedWindow struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	entries map[string]*bucket
	now     func() time.Time
}

type bucket struct {
	count   int
	resetAt time.Time
}

// NewFixedWindow creates a rate limiter allowing up to limit calls per key per window.
func NewFixedWindow(limit int, window time.Duration) *FixedWindow {
	return &FixedWindow{
		limit:   limit,
		window:  window,
		entries: make(map[string]*bucket),
		now:     time.Now,
	}
}

// Allow consumes one quota unit for key and returns true if permitted, along with retry-after seconds.
func (l *FixedWindow) Allow(key string) (allowed bool, retryAfterSec int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	b, ok := l.entries[key]
	if !ok || !now.Before(b.resetAt) {
		l.entries[key] = &bucket{
			count:   1,
			resetAt: now.Add(l.window),
		}
		return true, 0
	}
	if b.count >= l.limit {
		wait := int(b.resetAt.Sub(now).Seconds())
		if wait < 1 {
			wait = 1
		}
		return false, wait
	}
	b.count++
	return true, 0
}

// Cleanup removes expired buckets so the map never grows unbounded.
func (l *FixedWindow) Cleanup() {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	for k, b := range l.entries {
		if !now.Before(b.resetAt) {
			delete(l.entries, k)
		}
	}
}
