package utils

import (
	"sync"
	"time"
)

type TokenBucket struct {
	mtx         sync.Mutex
	capacity    float64
	tokens      float64
	refillEvery time.Duration
	last        time.Time
	now         func() time.Time
}

func NewTokenBucket(capacity int, refillEvery time.Duration, now func() time.Time) *TokenBucket {
	return &TokenBucket{
		capacity:    float64(capacity),
		tokens:      float64(capacity),
		refillEvery: refillEvery,
		last:        now(),
		now:         now,
	}
}

func (b *TokenBucket) Take() bool {
	b.mtx.Lock()
	defer b.mtx.Unlock()
	b.refill()
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (b *TokenBucket) Refund() {
	b.mtx.Lock()
	defer b.mtx.Unlock()
	b.refill()
	b.tokens = min(b.capacity, b.tokens+1)
}

func (b *TokenBucket) Available() float64 {
	b.mtx.Lock()
	defer b.mtx.Unlock()
	b.refill()
	return b.tokens
}

func (b *TokenBucket) refill() {
	now := b.now()
	if !now.After(b.last) {
		return
	}
	b.tokens = min(b.capacity, b.tokens+float64(now.Sub(b.last))/float64(b.refillEvery))
	b.last = now
}
