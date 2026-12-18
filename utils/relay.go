package utils

import (
	"context"
	"sync"
	"time"
)

type Relay struct {
	mtx     sync.Mutex
	pending chan struct{}
	run     chan struct{}
	wg      sync.WaitGroup
	ctx     context.Context
	cancel  context.CancelFunc
	closed  bool
}
type RelaySlot struct {
	r    *Relay
	once sync.Once
}

func NewRelay(backlog, concurrencyLimit int) *Relay {
	ctx, cancel := context.WithCancel(context.Background())
	return &Relay{
		pending: make(chan struct{}, backlog+concurrencyLimit),
		run:     make(chan struct{}, concurrencyLimit),
		ctx:     ctx,
		cancel:  cancel,
	}
}
func (r *Relay) Shutdown(ctx context.Context) error {
	func() {
		r.mtx.Lock()
		defer r.mtx.Unlock()
		r.closed = true
	}()
	done := make(chan struct{}, 1)
	go func() {
		r.wg.Wait()
		done <- struct{}{}
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		r.cancel()
		return ctx.Err()
	}
}
func (r *Relay) Reserve() (*RelaySlot, bool) {
	r.mtx.Lock()
	defer r.mtx.Unlock()
	if r.closed {
		return nil, false
	}
	select {
	case r.pending <- struct{}{}:
		r.wg.Add(1)
		return &RelaySlot{r: r}, true
	default:
		return nil, false
	}
}
func (s *RelaySlot) Release() {
	s.once.Do(s.free)
}
func (s *RelaySlot) Run(timeout time.Duration, cb func(ctx context.Context)) {
	s.once.Do(func() {
		go func() {
			defer s.free()
			select {
			case s.r.run <- struct{}{}:
			case <-s.r.ctx.Done():
				return
			}
			defer func() { <-s.r.run }()
			ctx, cancel := context.WithTimeout(s.r.ctx, timeout)
			defer cancel()
			cb(ctx)
		}()
	})
}
func (s *RelaySlot) free() {
	<-s.r.pending
	s.r.wg.Done()
}
