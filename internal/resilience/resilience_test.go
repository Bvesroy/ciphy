package resilience

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

var errBoom = errors.New("boom")

func fastPolicy(attempts int) RetryPolicy {
	return RetryPolicy{
		MaxAttempts: attempts,
		BaseDelay:   time.Millisecond,
		MaxDelay:    5 * time.Millisecond,
		Jitter:      0,
	}
}

func TestRetrySucceedsOnThirdAttempt(t *testing.T) {
	attempts := 0
	err := Do(context.Background(), fastPolicy(5), func(context.Context) error {
		attempts++
		if attempts < 3 {
			return errBoom
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Do returned %v, want nil", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
}

func TestRetryExhaustsAttemptsReturnsLastError(t *testing.T) {
	attempts := 0
	err := Do(context.Background(), fastPolicy(3), func(context.Context) error {
		attempts++
		return errBoom
	})
	if !errors.Is(err, errBoom) {
		t.Fatalf("err = %v, want errBoom", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
}

func TestRetryContextCancelStopsDuringBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	attempts := 0
	policy := RetryPolicy{
		MaxAttempts: 10,
		BaseDelay:   10 * time.Second, // would hang the test if not interrupted
		MaxDelay:    10 * time.Second,
		Jitter:      0,
	}
	start := time.Now()
	err := Do(ctx, policy, func(context.Context) error {
		attempts++
		cancel() // caller budget gone while we are about to back off
		return errBoom
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1 (cancel must stop retries)", attempts)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Do took %v; ctx cancellation was not respected promptly", elapsed)
	}
}

func TestRetryContextAlreadyCancelledNeverCallsFn(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	err := Do(ctx, fastPolicy(3), func(context.Context) error {
		called = true
		return nil
	})
	if called {
		t.Fatal("fn called with already-cancelled context")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestRetryNonRetryableContextErrorStopsImmediately(t *testing.T) {
	attempts := 0
	wrapped := fmt.Errorf("upstream: %w", context.DeadlineExceeded)
	err := Do(context.Background(), fastPolicy(5), func(context.Context) error {
		attempts++
		return wrapped
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want wrapped DeadlineExceeded", err)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1 for non-retryable error", attempts)
	}
}

func TestRetryWithFullJitterSucceeds(t *testing.T) {
	policy := fastPolicy(3)
	policy.Jitter = 1
	attempts := 0
	err := Do(context.Background(), policy, func(context.Context) error {
		attempts++
		if attempts < 2 {
			return errBoom
		}
		return nil
	})
	if err != nil || attempts != 2 {
		t.Fatalf("err=%v attempts=%d, want nil/2", err, attempts)
	}
}

func TestIsRetryable(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{context.Canceled, false},
		{context.DeadlineExceeded, false},
		{fmt.Errorf("wrap: %w", context.Canceled), false},
		{errBoom, true},
		{fmt.Errorf("dial: %w", errBoom), true},
	}
	for _, c := range cases {
		if got := IsRetryable(c.err); got != c.want {
			t.Errorf("IsRetryable(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

func TestDefaultRetry(t *testing.T) {
	p := DefaultRetry()
	if p.MaxAttempts <= 0 || p.BaseDelay <= 0 || p.MaxDelay < p.BaseDelay || p.Jitter < 0 || p.Jitter > 1 {
		t.Fatalf("DefaultRetry() = %+v, want sane bounded policy", p)
	}
}

func TestBackoffBoundCapsAtMaxDelay(t *testing.T) {
	p := RetryPolicy{BaseDelay: time.Second, MaxDelay: 3 * time.Second}
	if got := p.backoffBound(0); got != time.Second {
		t.Errorf("bound(0) = %v, want 1s", got)
	}
	if got := p.backoffBound(1); got != 2*time.Second {
		t.Errorf("bound(1) = %v, want 2s", got)
	}
	if got := p.backoffBound(10); got != 3*time.Second {
		t.Errorf("bound(10) = %v, want capped 3s", got)
	}
}

func failFn(counter *int) func() error {
	return func() error {
		*counter++
		return errBoom
	}
}

func TestCircuitBreakerOpensAfterThresholdAndHalfOpensAfterCooldown(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	b := NewCircuitBreaker("upstream", 3, time.Minute)
	b.Now = func() time.Time { return now }

	if got := b.State(); got != "closed" {
		t.Fatalf("initial State = %q, want closed", got)
	}

	calls := 0
	for i := 0; i < 3; i++ {
		if err := b.Execute(failFn(&calls)); !errors.Is(err, errBoom) {
			t.Fatalf("failure %d: err = %v, want errBoom", i+1, err)
		}
	}
	if got := b.State(); got != "open" {
		t.Fatalf("State after threshold = %q, want open", got)
	}
	failures, openedAt := b.Stats()
	if failures != 3 {
		t.Fatalf("Stats failures = %d, want 3", failures)
	}
	if !openedAt.Equal(now) {
		t.Fatalf("Stats openedAt = %v, want %v (injected clock)", openedAt, now)
	}

	// Open breaker fast-fails without calling fn.
	before := calls
	if err := b.Execute(failFn(&calls)); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("open Execute err = %v, want ErrCircuitOpen", err)
	}
	if calls != before {
		t.Fatalf("open breaker called fn: calls %d -> %d", before, calls)
	}

	// Still open before cooldown elapses.
	now = now.Add(30 * time.Second)
	if got := b.State(); got != "open" {
		t.Fatalf("State before cooldown = %q, want open", got)
	}

	// Past cooldown: half-open, and a successful probe closes it.
	now = now.Add(31 * time.Second)
	if got := b.State(); got != "half-open" {
		t.Fatalf("State after cooldown = %q, want half-open", got)
	}
	if err := b.Execute(func() error { calls++; return nil }); err != nil {
		t.Fatalf("half-open probe err = %v, want nil", err)
	}
	if got := b.State(); got != "closed" {
		t.Fatalf("State after successful probe = %q, want closed", got)
	}
	if failures, openedAt := b.Stats(); failures != 0 || !openedAt.IsZero() {
		t.Fatalf("Stats after close = (%d, %v), want (0, zero)", failures, openedAt)
	}
}

func TestCircuitBreakerHalfOpenFailureReopens(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	b := NewCircuitBreaker("upstream", 1, time.Minute)
	b.Now = func() time.Time { return now }
	calls := 0

	if err := b.Execute(failFn(&calls)); !errors.Is(err, errBoom) {
		t.Fatal(err)
	}
	if got := b.State(); got != "open" {
		t.Fatalf("State = %q, want open after 1 failure (threshold 1)", got)
	}

	now = now.Add(2 * time.Minute)
	if got := b.State(); got != "half-open" {
		t.Fatalf("State = %q, want half-open after cooldown", got)
	}
	if err := b.Execute(failFn(&calls)); !errors.Is(err, errBoom) {
		t.Fatalf("probe err = %v, want errBoom", err)
	}
	if got := b.State(); got != "open" {
		t.Fatalf("State after failed probe = %q, want open again", got)
	}
	if _, openedAt := b.Stats(); !openedAt.Equal(now) {
		t.Fatalf("re-openedAt = %v, want %v", openedAt, now)
	}
	// Fast-fails again until the new cooldown elapses.
	if err := b.Execute(failFn(&calls)); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("err = %v, want ErrCircuitOpen", err)
	}
}

func TestCircuitBreakerSuccessResetsFailures(t *testing.T) {
	b := NewCircuitBreaker("svc", 3, time.Minute)
	calls := 0
	_ = b.Execute(failFn(&calls))
	_ = b.Execute(failFn(&calls))
	if err := b.Execute(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	_ = b.Execute(failFn(&calls))
	_ = b.Execute(failFn(&calls))
	if got := b.State(); got != "closed" {
		t.Fatalf("State = %q, want closed (success must reset consecutive count)", got)
	}
	if failures, _ := b.Stats(); failures != 2 {
		t.Fatalf("failures = %d, want 2 consecutive since last success", failures)
	}
}

func TestDeadLetterQueueBoundDropsOldestAndCounts(t *testing.T) {
	q := NewDeadLetterQueue(2)
	for _, s := range []string{"a", "b", "c"} {
		if err := q.Push([]byte(s)); err != nil {
			t.Fatalf("Push(%q): %v", s, err)
		}
	}
	if got := q.Len(); got != 2 {
		t.Fatalf("Len = %d, want bounded 2", got)
	}
	if got := q.Dropped(); got != 1 {
		t.Fatalf("Dropped = %d, want 1 oldest dropped", got)
	}
	if got := q.DroppedCount(); got != 1 {
		t.Fatalf("DroppedCount = %d, want 1", got)
	}
	// FIFO order of survivors: b, then c ("a" was dropped).
	for _, want := range []string{"b", "c"} {
		got, ok := q.Pop()
		if !ok || string(got) != want {
			t.Fatalf("Pop = (%q, %v), want (%q, true)", got, ok, want)
		}
	}
	if got, ok := q.Pop(); ok || got != nil {
		t.Fatalf("Pop on empty = (%q, %v), want (nil, false)", got, ok)
	}
	if got := q.Len(); got != 0 {
		t.Fatalf("Len after drain = %d, want 0", got)
	}
	// Dropped keeps counting across further overflow.
	if err := q.Push([]byte("d")); err != nil {
		t.Fatal(err)
	}
	if err := q.Push([]byte("e")); err != nil {
		t.Fatal(err)
	}
	if err := q.Push([]byte("f")); err != nil {
		t.Fatal(err)
	}
	if q.Dropped() != 2 || q.Len() != 2 {
		t.Fatalf("Dropped/Len = %d/%d, want 2/2", q.Dropped(), q.Len())
	}
}

func TestDeadLetterQueueRejectsNilAndCopiesInput(t *testing.T) {
	q := NewDeadLetterQueue(4)
	if err := q.Push(nil); !errors.Is(err, ErrEmptyItem) {
		t.Fatalf("Push(nil) err = %v, want ErrEmptyItem", err)
	}
	buf := []byte("item")
	if err := q.Push(buf); err != nil {
		t.Fatal(err)
	}
	buf[0] = 'X' // caller mutation must not corrupt queued item
	got, ok := q.Pop()
	if !ok || string(got) != "item" {
		t.Fatalf("Pop = (%q, %v), want (\"item\", true) — Push must copy", got, ok)
	}
}

func TestDeadLetterQueueZeroCapacityStillBounded(t *testing.T) {
	q := NewDeadLetterQueue(0)
	if q.Capacity() < 1 {
		t.Fatalf("Capacity = %d, want bounded default >= 1", q.Capacity())
	}
	if err := q.Push([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if q.Len() != 1 {
		t.Fatalf("Len = %d, want 1", q.Len())
	}
}
