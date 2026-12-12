// Package resilience provides fault-tolerance primitives: bounded retries
// with full-jitter exponential backoff, a three-state circuit breaker, and
// a bounded dead-letter queue (DLQ).
//
// Every failure mode maps to a defined recovery path: retryable errors are
// retried within the caller's context budget, a breaker that has seen too
// many consecutive failures fast-fails until a cooldown probe succeeds, and
// items that cannot be delivered can be parked in the DLQ where the oldest
// item is dropped (and counted) rather than growing memory without bound.
package resilience

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// ErrCircuitOpen is returned by CircuitBreaker.Execute when the breaker is
// open (or a half-open probe is already in flight) and fn is not called.
var ErrCircuitOpen = errors.New("resilience: circuit breaker open")

// ErrEmptyItem is returned by DeadLetterQueue.Push for a nil item.
var ErrEmptyItem = errors.New("resilience: empty dead-letter item")

// ---------------------------------------------------------------------------
// Retry with full-jitter exponential backoff
// ---------------------------------------------------------------------------

// RetryPolicy configures Do.
//
// MaxAttempts is the total number of attempts including the first; values
// <= 0 fall back to DefaultRetry's count. BaseDelay is the delay bound for
// the first retry; the bound doubles after every failure and is capped at
// MaxDelay (<= 0 means no explicit cap beyond an overflow guard). Jitter is
// clamped to [0,1] and controls how much of the exponential bound is
// randomised: 0 is deterministic, 1 is full jitter (uniform in
// [0, bound], the recommended setting — see Do), and intermediate values
// keep (1-Jitter) of the bound fixed and randomise the rest.
type RetryPolicy struct {
	MaxAttempts int
	BaseDelay   time.Duration
	MaxDelay    time.Duration
	Jitter      float64
}

// DefaultRetry returns a conservative general-purpose policy: 3 attempts,
// 100ms base delay doubling up to a 5s cap, with full jitter.
func DefaultRetry() RetryPolicy {
	return RetryPolicy{
		MaxAttempts: 3,
		BaseDelay:   100 * time.Millisecond,
		MaxDelay:    5 * time.Second,
		Jitter:      1.0,
	}
}

func (p RetryPolicy) normalized() RetryPolicy {
	if p.MaxAttempts <= 0 {
		p.MaxAttempts = DefaultRetry().MaxAttempts
	}
	if p.BaseDelay < 0 {
		p.BaseDelay = 0
	}
	if p.MaxDelay < 0 {
		p.MaxDelay = 0
	}
	if p.Jitter < 0 {
		p.Jitter = 0
	}
	if p.Jitter > 1 {
		p.Jitter = 1
	}
	return p
}

// IsRetryable reports whether err is worth retrying.
//
// Rationale: context.Canceled and context.DeadlineExceeded are NOT
// retryable because they report that the caller's own budget is gone —
// the context is cancelled or its deadline passed — so a retry would
// immediately fail the same way, violate cancellation, and burn the
// attempt budget for nothing. Everything else is treated as retryable by
// default (fail-open toward retry): network errors, timeouts surfaced as
// net.Error values, 5xx-ish and rate-limit failures, and unknown errors
// alike are usually transient, and the retry loop is still bounded by
// MaxAttempts and the caller's context. Callers that know an error is
// permanent should wrap it in context.Canceled/context.DeadlineExceeded
// semantics only if it truly is caller-budget exhaustion; otherwise
// IsRetryable stays the single, auditable classification point. A nil
// error is not an error at all, hence not retryable.
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	return true
}

// backoffBound returns min(MaxDelay, BaseDelay*2^attempt), overflow-safe.
// attempt is 0 for the wait before the second attempt.
func (p RetryPolicy) backoffBound(attempt int) time.Duration {
	bound := p.BaseDelay
	for i := 0; i < attempt; i++ {
		if p.MaxDelay > 0 && bound >= p.MaxDelay {
			return p.MaxDelay
		}
		if bound > (1 << 62) {
			break
		}
		bound *= 2
	}
	if p.MaxDelay > 0 && bound > p.MaxDelay {
		bound = p.MaxDelay
	}
	if bound < 0 {
		return 0
	}
	return bound
}

// backoffDelay applies the policy jitter to the exponential bound.
// Jitter==1 yields full jitter: a uniform draw from [0, bound].
func (p RetryPolicy) backoffDelay(attempt int) time.Duration {
	bound := p.backoffBound(attempt)
	if bound <= 0 || p.Jitter <= 0 {
		return bound
	}
	if p.Jitter >= 1 {
		return time.Duration(cryptoFloat64() * float64(bound))
	}
	fixed := time.Duration((1 - p.Jitter) * float64(bound))
	return fixed + time.Duration(cryptoFloat64()*p.Jitter*float64(bound))
}

// Do runs fn, retrying failures that IsRetryable approves, until fn
// succeeds, the attempt budget is exhausted, a non-retryable error occurs,
// or ctx is done — whichever comes first. It returns fn's last error
// verbatim (so errors.Is/As keep working), or ctx.Err() if the context
// ends the loop during a backoff wait or before an attempt.
//
// Backoff is exponential with full jitter (when Jitter==1):
//
//	sleep ~ Uniform(0, min(MaxDelay, BaseDelay*2^attempt))
//
// Full jitter decorrelates retries from many callers and avoids the
// thundering-herd spikes that fixed or synchronised backoff causes
// against an already-degraded dependency.
func Do(ctx context.Context, policy RetryPolicy, fn func(ctx context.Context) error) error {
	if fn == nil {
		return errors.New("resilience: nil fn")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	policy = policy.normalized()

	var lastErr error
	for attempt := 0; attempt < policy.MaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		lastErr = fn(ctx)
		if lastErr == nil {
			return nil
		}
		if !IsRetryable(lastErr) || attempt == policy.MaxAttempts-1 {
			return lastErr
		}
		delay := policy.backoffDelay(attempt)
		if delay <= 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
			continue
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return lastErr
}

// ---------------------------------------------------------------------------
// Circuit breaker
// ---------------------------------------------------------------------------

const (
	stateClosed   = "closed"
	stateOpen     = "open"
	stateHalfOpen = "half-open"
)

// CircuitBreaker is a three-state (closed | open | half-open) breaker.
//
// In closed state calls pass through; Threshold consecutive failures open
// the breaker. While open, Execute fast-fails with ErrCircuitOpen without
// calling fn. Once Cooldown has elapsed since the breaker opened (by the
// Now clock), the breaker becomes half-open and admits a single probe
// call: success closes the breaker and resets the failure count, failure
// re-opens it and restarts the cooldown.
//
// Now is an injectable clock (defaults to time.Now) so tests can advance
// time deterministically instead of sleeping. It must be set before the
// breaker is used concurrently. A zero-value CircuitBreaker is usable and
// behaves as a breaker with threshold 1 and no cooldown.
type CircuitBreaker struct {
	// Name identifies the breaker (e.g. the dependency it protects).
	Name string
	// Threshold is the number of consecutive failures that opens the
	// breaker. Values < 1 are treated as 1.
	Threshold int
	// Cooldown is how long the breaker stays open before admitting a
	// half-open probe. Values < 0 are treated as 0.
	Cooldown time.Duration
	// Now supplies the current time; nil means time.Now.
	Now func() time.Time

	mu            sync.Mutex
	state         string
	failures      int
	openedAt      time.Time
	probeInFlight bool
}

// NewCircuitBreaker creates a breaker for name that opens after threshold
// consecutive failures and stays open for cooldown before probing again.
func NewCircuitBreaker(name string, threshold int, cooldown time.Duration) *CircuitBreaker {
	if threshold < 1 {
		threshold = 1
	}
	if cooldown < 0 {
		cooldown = 0
	}
	return &CircuitBreaker{
		Name:      name,
		Threshold: threshold,
		Cooldown:  cooldown,
		state:     stateClosed,
	}
}

func (b *CircuitBreaker) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

func (b *CircuitBreaker) effectiveThreshold() int {
	if b.Threshold < 1 {
		return 1
	}
	return b.Threshold
}

func (b *CircuitBreaker) effectiveCooldown() time.Duration {
	if b.Cooldown < 0 {
		return 0
	}
	return b.Cooldown
}

// refreshLocked lazily moves an open breaker whose cooldown has elapsed
// into half-open. Caller must hold b.mu.
func (b *CircuitBreaker) refreshLocked() {
	if b.state == stateOpen && !b.openedAt.IsZero() {
		if !b.now().Before(b.openedAt.Add(b.effectiveCooldown())) {
			b.state = stateHalfOpen
			b.probeInFlight = false
		}
	}
	if b.state == "" {
		b.state = stateClosed
	}
}

// State returns the breaker's effective state: "closed", "open", or
// "half-open". An open breaker whose cooldown has elapsed (per Now)
// reports "half-open" even before the next Execute probe.
func (b *CircuitBreaker) State() string {
	if b == nil {
		return stateClosed
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refreshLocked()
	return b.state
}

// Stats returns the consecutive failure count and the time (per Now) the
// breaker last opened. openedAt is the zero time if the breaker has never
// opened, and is retained while half-open for observability.
func (b *CircuitBreaker) Stats() (failures int, openedAt time.Time) {
	if b == nil {
		return 0, time.Time{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refreshLocked()
	return b.failures, b.openedAt
}

// Execute runs fn if the breaker admits the call, otherwise it returns
// ErrCircuitOpen without calling fn. A nil fn is an error and is not
// counted as a failure.
func (b *CircuitBreaker) Execute(fn func() error) error {
	if b == nil {
		if fn == nil {
			return errors.New("resilience: nil fn")
		}
		return fn()
	}
	if fn == nil {
		return fmt.Errorf("resilience: circuit breaker %q: nil fn", b.Name)
	}

	b.mu.Lock()
	b.refreshLocked()
	isProbe := false
	switch b.state {
	case stateOpen:
		b.mu.Unlock()
		return ErrCircuitOpen
	case stateHalfOpen:
		if b.probeInFlight {
			b.mu.Unlock()
			return ErrCircuitOpen
		}
		b.probeInFlight = true
		isProbe = true
	}
	b.mu.Unlock()

	err := fn()

	b.mu.Lock()
	defer b.mu.Unlock()
	if err == nil {
		b.failures = 0
		if isProbe {
			b.probeInFlight = false
			b.state = stateClosed
			b.openedAt = time.Time{}
		}
		return nil
	}
	b.failures++
	if isProbe {
		b.probeInFlight = false
		b.state = stateOpen
		b.openedAt = b.now()
	} else if b.failures >= b.effectiveThreshold() {
		b.state = stateOpen
		b.openedAt = b.now()
	}
	return err
}

// ---------------------------------------------------------------------------
// Bounded dead-letter queue
// ---------------------------------------------------------------------------

// defaultDLQCapacity bounds a queue created with capacity < 1 (including
// the zero value), so a DLQ can never silently become unbounded.
const defaultDLQCapacity = 1024

// DeadLetterQueue is a bounded FIFO for items that failed delivery and
// need later triage or replay. It is safe for concurrent use.
//
// The queue holds at most its capacity: pushing onto a full queue drops
// the OLDEST item (counted via Dropped/DroppedCount) so the newest
// failure is never lost to a full queue and memory stays bounded.
type DeadLetterQueue struct {
	mu       sync.Mutex
	items    [][]byte
	capacity int
	dropped  int
}

// NewDeadLetterQueue creates a DLQ holding at most capacity items.
// capacity < 1 falls back to a bounded default (defaultDLQCapacity).
func NewDeadLetterQueue(capacity int) *DeadLetterQueue {
	if capacity < 1 {
		capacity = defaultDLQCapacity
	}
	return &DeadLetterQueue{capacity: capacity}
}

// NewDLQ is a short alias for NewDeadLetterQueue.
func NewDLQ(capacity int) *DeadLetterQueue { return NewDeadLetterQueue(capacity) }

func (q *DeadLetterQueue) effectiveCapacity() int {
	if q.capacity < 1 {
		return defaultDLQCapacity
	}
	return q.capacity
}

// Capacity returns the maximum number of items the queue retains.
func (q *DeadLetterQueue) Capacity() int {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.effectiveCapacity()
}

// Push copies item onto the back of the queue. If the queue is full, the
// oldest item is dropped and counted (see Dropped). A nil item is rejected
// with ErrEmptyItem; item contents are copied, so the caller may reuse or
// mutate its slice immediately.
func (q *DeadLetterQueue) Push(item []byte) error {
	if q == nil {
		return errors.New("resilience: push on nil dead-letter queue")
	}
	if item == nil {
		return ErrEmptyItem
	}
	cp := make([]byte, len(item))
	copy(cp, item)

	q.mu.Lock()
	defer q.mu.Unlock()
	q.items = append(q.items, cp)
	// Keep the capacity invariant even if Capacity was effectively
	// resolved via the default for a zero-value queue. In the normal
	// (constructor) path this drops exactly the one oldest item.
	for len(q.items) > q.effectiveCapacity() {
		q.items[0] = nil
		q.items = q.items[1:]
		q.dropped++
	}
	return nil
}

// Pop removes and returns the oldest item. The second result is false if
// the queue is empty. The returned slice is owned by the caller.
func (q *DeadLetterQueue) Pop() ([]byte, bool) {
	if q == nil {
		return nil, false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return nil, false
	}
	item := q.items[0]
	q.items[0] = nil
	q.items = q.items[1:]
	if len(q.items) == 0 {
		q.items = nil
	}
	return item, true
}

// Len returns the number of items currently queued.
func (q *DeadLetterQueue) Len() int {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// Dropped returns how many oldest items have been dropped because the
// queue was full.
func (q *DeadLetterQueue) Dropped() int {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.dropped
}

// DroppedCount is an alias for Dropped.
func (q *DeadLetterQueue) DroppedCount() int { return q.Dropped() }

// cryptoFloat64 returns a uniform float64 in [0,1) from crypto/rand
// (jitter randomness should not be predictable; gosec G404).
func cryptoFloat64() float64 {
	n, err := rand.Int(rand.Reader, big.NewInt(1<<53))
	if err != nil {
		return 0.5
	}
	return float64(n.Int64()) / float64(1<<53)
}
