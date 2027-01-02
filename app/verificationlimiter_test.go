package app

import (
	"testing"
	"time"
)

func TestEmailsPerRecipient(t *testing.T) {
	e := newTestEnv(t)
	e.clock.now = testNow.Truncate(24 * time.Hour)
	service := e.emailService()
	send := func(email string) error {
		e.clock.now = e.clock.now.Add(time.Minute) // refills the budget
		id, _ := e.addAuthorizationSession("", nil)
		return service.Set(t.Context(), id, email)
	}

	checkError(t, send("ann@bruger.test"), nil)
	checkError(t, send("ANN+tag@bruger.test"), nil)
	checkError(t, send("ann@bruger.test"), ErrEmailRecipientLimit)
	checkEqual(t, "telemetry", e.telemetry.calls, []string{"EmailRefused[recipient_limit]"})
	checkEqual(t, "budget after a refused email", service.limiter.budget.Available(), 1)
	checkError(t, send("bob@bruger.test"), nil)

	e.clock.now = e.clock.now.Add(time.Hour)
	checkError(t, send("ann@bruger.test"), nil)
	checkError(t, send("ann@bruger.test"), ErrEmailRecipientLimit) // the limit per day

	e.clock.now = e.clock.now.Add(24 * time.Hour)
	checkError(t, send("ann@bruger.test"), nil)
}

func TestEmailLimitReachedInTheMeantime(t *testing.T) {
	e := newTestEnv(t)
	id, _ := e.addAuthorizationSession("", nil)
	e.beforeWrite(func() {
		for range 2 {
			otherId, _ := e.addAuthorizationSession("", nil)
			checkError(t, e.emailService().Set(t.Context(), otherId, "ann@bruger.test"), nil)
		}
	})
	checkError(t, e.emailService().Set(t.Context(), id, "ann@bruger.test"), ErrEmailRecipientLimit)
	checkEqual(t, "emails", len(e.db.outbox), 2)
}

func TestEmailBudget(t *testing.T) {
	const report = "ERROR send budget exhausted, refusing verification emails"
	checkLogs := captureLogs(t)
	e := newTestEnv(t)
	limiter := e.limiter()
	checkError(t, limiter.take(t.Context()), nil)
	checkLogs()

	checkError(t, limiter.take(t.Context()), ErrEmailUnavailable)
	checkError(t, limiter.take(t.Context()), ErrEmailUnavailable)
	checkEqual(t, "telemetry", e.telemetry.calls, []string{"EmailRefused[budget]", "EmailRefused[budget]"})
	checkLogs(report)

	e.clock.now = testNow.Add(time.Minute)
	checkError(t, limiter.take(t.Context()), nil)
	checkError(t, limiter.take(t.Context()), ErrEmailUnavailable)
	checkLogs(report)

	limiter.refund()
	checkError(t, limiter.take(t.Context()), nil)
}
