package app

import (
	"bruger/domain/valueobjects"
	"bruger/ports"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
	"sync"
	"time"
)

type fakeClock struct {
	now time.Time
}

func (c *fakeClock) Now() time.Time { return c.now }

// fakeRandom never repeats itself, so that values can't be equal by accident.
type fakeRandom struct {
	count uint64
}

func (r *fakeRandom) fill(b []byte) {
	r.count++
	binary.BigEndian.PutUint64(b, r.count)
}

func (r *fakeRandom) GenerateId() (id valueobjects.RandomId) {
	r.fill(id[:])
	return id
}

func (r *fakeRandom) GenerateChallenge() (challenge valueobjects.Challenge) {
	r.fill(challenge[:])
	return challenge
}

func (r *fakeRandom) GenerateToken() (token valueobjects.RandomToken) {
	r.fill(token[:])
	return token
}

type fakeSigner struct {
	errs []error // of the next signatures
}

func (s *fakeSigner) Algorithm() string { return "TEST" }
func (s *fakeSigner) KeyId() string     { return "key" }

func (s *fakeSigner) Sign(ctx context.Context, signingInput []byte) ([]byte, error) {
	if len(s.errs) > 0 {
		err := s.errs[0]
		s.errs = s.errs[1:]
		if err != nil {
			return nil, err
		}
	}
	signature := sha256.Sum256(signingInput)
	return signature[:], nil
}

func (s *fakeSigner) Verify(keyId string, signingInput, signature []byte) bool {
	want := sha256.Sum256(signingInput)
	return keyId == s.KeyId() && slices.Equal(signature, want[:])
}

type fakeTelemetry struct {
	mtx   sync.Mutex
	calls []string
}

func (f *fakeTelemetry) add(name string, args ...any) {
	f.mtx.Lock()
	defer f.mtx.Unlock()
	f.calls = append(f.calls, fmt.Sprintf("%s%v", name, args))
}

func (f *fakeTelemetry) AuthorizeRequestFailed(code string)       { f.add("AuthorizeRequestFailed", code) }
func (f *fakeTelemetry) LoginFinished(outcome ports.LoginOutcome) { f.add("LoginFinished", outcome) }
func (f *fakeTelemetry) TokensIssued(grantType string, keyId string) {
	f.add("TokensIssued", grantType, keyId)
}
func (f *fakeTelemetry) TokenRequestFailed(code string)          { f.add("TokenRequestFailed", code) }
func (f *fakeTelemetry) CodeReplayed()                           { f.add("CodeReplayed") }
func (f *fakeTelemetry) EmailRefused(reason ports.EmailRefusal)  { f.add("EmailRefused", reason) }
func (f *fakeTelemetry) EmailHandled(outcome ports.EmailOutcome) { f.add("EmailHandled", outcome) }
func (f *fakeTelemetry) OutboxMeasured(oldestDue time.Duration, deadCount int64) {
	f.add("OutboxMeasured", oldestDue, deadCount)
}
func (f *fakeTelemetry) OutboxNotMeasured()                { f.add("OutboxNotMeasured") }
func (f *fakeTelemetry) FuturePartitionsCounted(count int) { f.add("FuturePartitionsCounted", count) }
func (f *fakeTelemetry) FuturePartitionsNotCounted()       { f.add("FuturePartitionsNotCounted") }

type fakeEmailClient struct {
	mtx  sync.Mutex
	sent []ports.EmailMessage
	send func(ctx context.Context, message *ports.EmailMessage) error // sends nothing if it fails
}

func (c *fakeEmailClient) Send(ctx context.Context, message *ports.EmailMessage) error {
	if c.send != nil {
		if err := c.send(ctx, message); err != nil {
			return err
		}
	}
	c.mtx.Lock()
	defer c.mtx.Unlock()
	c.sent = append(c.sent, *message)
	return nil
}
