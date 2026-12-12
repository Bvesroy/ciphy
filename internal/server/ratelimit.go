// Rate limiting for the Ciphy server: a small in-memory token-bucket
// limiter (no external dependency). Two buckets are used:
//
//   - per-IP auth bucket (register/login/hook-token creation): generous
//     burst so legitimate multi-device sign-ins never trip it, but a
//     credential-stuffing loop from one IP is throttled with 429.
//   - per-user message bucket (POST messages): burst covers normal chat
//     bursts; sustained flooding returns 429.
//
// Buckets are refilled lazily from elapsed wall-clock time on each call,
// so no background goroutine is required. The map ispruned opportunistically
// when it grows large (full buckets idle for a while are dropped).
package server

import (
	"sync"
	"time"
)

type tokenBucketState struct {
	tokens float64
	last   time.Time
}

type rateLimiter struct {
	mu           sync.Mutex
	buckets      map[string]*tokenBucketState
	capacity     float64 // burst size
	refillPerSec float64 // sustained rate
}

func newRateLimiter(capacity, refillPerSec float64) *rateLimiter {
	if capacity <= 0 {
		capacity = 1
	}
	if refillPerSec < 0 {
		refillPerSec = 0
	}
	return &rateLimiter{
		buckets:      make(map[string]*tokenBucketState),
		capacity:     capacity,
		refillPerSec: refillPerSec,
	}
}

// allow consumes one token for key if available. The returned duration is
// the suggested Retry-After when denied (0 when allowed).
func (l *rateLimiter) allow(key string) (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.buckets) > 10000 {
		l.pruneLocked(now)
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &tokenBucketState{tokens: l.capacity, last: now}
		l.buckets[key] = b
	}
	if l.refillPerSec > 0 {
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * l.refillPerSec
			if b.tokens > l.capacity {
				b.tokens = l.capacity
			}
		}
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	retry := time.Duration(0)
	if l.refillPerSec > 0 {
		deficit := 1 - b.tokens
		retry = time.Duration(deficit / l.refillPerSec * float64(time.Second))
		if retry <= 0 {
			retry = time.Second
		}
	}
	return false, retry
}

func (l *rateLimiter) pruneLocked(now time.Time) {
	for k, b := range l.buckets {
		if b.tokens >= l.capacity && now.Sub(b.last) > 10*time.Minute {
			delete(l.buckets, k)
		}
	}
}
