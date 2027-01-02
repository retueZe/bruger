package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"context"
	"testing"
	"time"
)

const testBatchSize = 2

func (e *testEnv) cleanupService() *CleanupService {
	return NewCleanupService(e.db, e.clock, time.Hour, testBatchSize)
}

// addExpired adds items that expired a little more than an hour before e.clock.now, and as many that expired an hour before.
func (e *testEnv) addExpired(count int) (clean fakeState) {
	passkey := e.addPasskey(e.addUser("ann@bruger.test"))
	add := func(ttl time.Duration) {
		for range count {
			expiresAt := e.clock.now.Add(ttl)
			key := valueobjects.Sha256Hash(e.random.GenerateChallenge())
			session := entities.UserSession{Id: valueobjects.UserSessionId(e.random.GenerateId()), UserId: passkey.userId, CredentialId: passkey.id, ExpiresAt: expiresAt}
			e.db.userSessions[session.Id] = session
			e.db.authorizationSessions[key] = entities.AuthorizationSession{HashedId: key, ExpiresAt: expiresAt}
			e.db.codes[key] = entities.AuthorizationCode{HashedValue: key, ExpiresAt: expiresAt}
			e.db.windows[fakeWindowKey{hashedRecipient: key}] = entities.EmailVerificationWindow{HashedRecipient: key, ExpiresAt: expiresAt}
			e.db.accountSessions[key] = entities.AccountSession{HashedId: key, ExpiresAt: expiresAt}
			userId := valueobjects.UserId(e.random.GenerateId())
			e.db.emailChanges[userId] = entities.EmailChange{UserId: userId, ExpiresAt: expiresAt}
			e.db.undos[key] = entities.AccountUndo{HashedCode: key, ExpiresAt: expiresAt}
		}
	}
	add(-time.Hour)
	clean = e.db.fakeState.clone()
	add(-time.Hour - 1)
	return clean
}

func TestCleanup(t *testing.T) {
	for _, count := range []int64{0, 1, 2, 5} {
		e := newTestEnv(t)
		clean := e.addExpired(int(count))
		e.failWrites(4)
		result, err := e.cleanupService().Run(t.Context())
		checkError(t, err, nil)
		checkEqual(t, "result", result, CleanupResult{count, count, count, count, count, count, count})
		checkEqual(t, "state", e.db.fakeState, clean)
		checkEqual(t, "transactions", len(e.db.calls)-1, 4+7*(int(count)/testBatchSize+1))
	}
}

func TestCleanupContinuesAfterErrors(t *testing.T) {
	e := newTestEnv(t)
	e.addExpired(3)
	e.db.brokenCall = 3 // after Connect and the first two authorization sessions
	result, err := e.cleanupService().Run(t.Context())
	checkError(t, err, errFakeDb)
	checkEqual(t, "result", result, CleanupResult{2, 3, 3, 3, 3, 3, 3})

	e = newTestEnv(t)
	e.addExpired(1)
	e.failWrites(5)
	result, err = e.cleanupService().Run(t.Context())
	checkError(t, err, ports.ErrTransactionOutOfRetries)
	checkEqual(t, "result", result, CleanupResult{0, 1, 1, 1, 1, 1, 1})

	e = newTestEnv(t)
	e.db.brokenCall = 1
	_, err = e.cleanupService().Run(t.Context())
	checkError(t, err, errFakeDb)
}

func TestCleanupStopsWhenCancelled(t *testing.T) {
	e := newTestEnv(t)
	e.addExpired(3)
	ctx, cancel := context.WithCancel(t.Context())
	e.beforeWrite(cancel)
	result, err := e.cleanupService().Run(ctx)
	checkError(t, err, context.Canceled)
	checkEqual(t, "message", err.Error(), "cleanup service: deleting expired authorization sessions: context canceled")
	checkEqual(t, "result", result, CleanupResult{AuthorizationSessions: 2})
	checkEqual(t, "calls", e.db.calls, []string{"Connect", "Transact"})
}
