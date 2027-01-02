package utils

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTokenBucket(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	bucket := NewTokenBucket(2, 10*time.Second, func() time.Time { return now })
	take := func(want bool) {
		t.Helper()
		if got := bucket.Take(); got != want {
			t.Fatalf("Take() = %v, want %v", got, want)
		}
	}

	take(true)
	take(true)
	take(false)

	now = now.Add(9 * time.Second)
	take(false)
	now = now.Add(time.Second)
	take(true)
	take(false)

	now = now.Add(time.Hour)
	if got := bucket.Available(); got != 2 {
		t.Errorf("after an hour: %v tokens, want the capacity of 2", got)
	}

	take(true)
	take(true)
	bucket.Refund()
	if got := bucket.Available(); got != 1 {
		t.Errorf("after a refund: %v tokens, want 1", got)
	}
	bucket.Refund()
	bucket.Refund()
	if got := bucket.Available(); got != 2 {
		t.Errorf("after too many refunds: %v tokens, want the capacity of 2", got)
	}

	now = now.Add(-time.Hour)
	take(true)
	if got := bucket.Available(); got != 1 {
		t.Errorf("after the clock went back: %v tokens, want 1", got)
	}
}

func TestTokenBucketConcurrently(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	bucket := NewTokenBucket(50, time.Second, func() time.Time { return now })
	var taken atomic.Int64
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			if bucket.Take() {
				taken.Add(1)
			}
		})
	}
	wg.Wait()
	if got := taken.Load(); got != 50 {
		t.Errorf("%d tokens taken, want 50", got)
	}
}
