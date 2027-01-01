package app

import (
	"bruger/domain/entities"
	"bruger/ports"
	"bruger/utils"
	"context"
	"crypto/sha256"
	"log/slog"
	"sync/atomic"
	"time"
)

const budgetReportInterval = time.Minute

type EmailVerificationLimit struct {
	Window   time.Duration
	MaxCount uint32
}

type VerificationLimiter struct {
	budget           *utils.TokenBucket
	timeProvider     ports.TimeProvider
	telemetry        ports.Telemetry
	limits           []EmailVerificationLimit
	budgetReportedAt atomic.Int64
}

func NewVerificationLimiter(budget *utils.TokenBucket, timeProvider ports.TimeProvider, telemetry ports.Telemetry, limits []EmailVerificationLimit) *VerificationLimiter {
	return &VerificationLimiter{budget: budget, timeProvider: timeProvider, telemetry: telemetry, limits: limits}
}

func (l *VerificationLimiter) take(ctx context.Context) error {
	if !l.budget.Take() {
		l.telemetry.EmailRefused(ports.EmailRefusedByBudget)
		l.reportBudgetExhausted(ctx)
		return ErrEmailUnavailable
	}
	return nil
}

func (l *VerificationLimiter) refund() {
	l.budget.Refund()
}

func (l *VerificationLimiter) check(ctx context.Context, conn ports.DbConnection, email string, now time.Time) ([]*entities.EmailVerificationWindow, error) {
	hashedRecipient := sha256.Sum256([]byte(utils.CanonicalEmail(email)))
	windows := make([]*entities.EmailVerificationWindow, len(l.limits))
	for i, limit := range l.limits {
		windows[i] = entities.NewEmailVerificationWindow(hashedRecipient, limit.Window, now)
		current, err := conn.EmailVerificationWindow().Get(ctx, hashedRecipient, limit.Window, windows[i].Start)
		if err != nil {
			return nil, err
		}
		if current != nil && current.IsExhausted(limit.MaxCount) {
			l.telemetry.EmailRefused(ports.EmailRefusedByRecipientLimit)
			return nil, ErrEmailRecipientLimit
		}
	}
	return windows, nil
}

func (l *VerificationLimiter) record(tx ports.Transaction, windows []*entities.EmailVerificationWindow) {
	for i, limit := range l.limits {
		tx.EmailVerificationWindow().IncreaseSendCount(windows[i], limit.MaxCount)
	}
}

func (l *VerificationLimiter) reportBudgetExhausted(ctx context.Context) {
	now := l.timeProvider.Now().UnixNano()
	last := l.budgetReportedAt.Load()
	if now-last < int64(budgetReportInterval) || !l.budgetReportedAt.CompareAndSwap(last, now) {
		return
	}
	slog.ErrorContext(ctx, "send budget exhausted, refusing verification emails")
}
