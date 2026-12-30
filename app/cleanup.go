package app

import (
	"bruger/ports"
	"context"
	"errors"
	"fmt"
	"time"
)

type CleanupResult struct {
	AuthorizationSessions    int64
	AuthorizationCodes       int64
	UserSessions             int64
	EmailVerificationWindows int64
	AccountSessions          int64
	EmailChanges             int64
	AccountUndos             int64
}

func (r CleanupResult) Total() int64 {
	return r.AuthorizationSessions + r.AuthorizationCodes + r.UserSessions + r.EmailVerificationWindows +
		r.AccountSessions + r.EmailChanges + r.AccountUndos
}

type CleanupService struct {
	dbClient     ports.DbClient
	timeProvider ports.TimeProvider
	grace        time.Duration
	batchSize    int
}

func NewCleanupService(dbClient ports.DbClient, timeProvider ports.TimeProvider, grace time.Duration, batchSize int) *CleanupService {
	return &CleanupService{dbClient, timeProvider, grace, batchSize}
}

type deleteExpired func(tx ports.Transaction, before time.Time, limit int)

func (s *CleanupService) Run(ctx context.Context) (CleanupResult, error) {
	before := s.timeProvider.Now().Add(-s.grace)
	var result CleanupResult
	tables := []struct {
		name          string
		deleteExpired deleteExpired
		count         *int64
	}{
		{
			"authorization sessions",
			func(tx ports.Transaction, before time.Time, limit int) {
				tx.AuthorizationSession().DeleteExpired(before, limit)
			},
			&result.AuthorizationSessions,
		},
		{
			"authorization codes",
			func(tx ports.Transaction, before time.Time, limit int) {
				tx.AuthorizationCode().DeleteExpired(before, limit)
			},
			&result.AuthorizationCodes,
		},
		{
			"user sessions",
			func(tx ports.Transaction, before time.Time, limit int) {
				tx.UserSession().DeleteExpired(before, limit)
			},
			&result.UserSessions,
		},
		{
			"email verification windows",
			func(tx ports.Transaction, before time.Time, limit int) {
				tx.EmailVerificationWindow().DeleteExpired(before, limit)
			},
			&result.EmailVerificationWindows,
		},
		{
			"account sessions",
			func(tx ports.Transaction, before time.Time, limit int) {
				tx.AccountSession().DeleteExpired(before, limit)
			},
			&result.AccountSessions,
		},
		{
			"email changes",
			func(tx ports.Transaction, before time.Time, limit int) {
				tx.EmailChange().DeleteExpired(before, limit)
			},
			&result.EmailChanges,
		},
		{
			"account undos",
			func(tx ports.Transaction, before time.Time, limit int) {
				tx.AccountUndo().DeleteExpired(before, limit)
			},
			&result.AccountUndos,
		},
	}
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		var errs []error
		for _, table := range tables {
			count, err := s.drain(ctx, conn, table.deleteExpired, before)
			*table.count = count
			if err != nil {
				errs = append(errs, fmt.Errorf("cleanup service: deleting expired %s: %w", table.name, err))
				if ctx.Err() != nil {
					break
				}
			}
		}
		return errors.Join(errs...)
	})
	return result, err
}

func (s *CleanupService) drain(ctx context.Context, conn ports.DbConnection, deleteExpired deleteExpired, before time.Time) (int64, error) {
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		count, err := s.deleteBatch(ctx, conn, deleteExpired, before)
		total += count
		if err != nil {
			return total, err
		}
		if count == 0 || count < int64(s.batchSize) {
			return total, nil
		}
	}
}

func (s *CleanupService) deleteBatch(ctx context.Context, conn ports.DbConnection, deleteExpired deleteExpired, before time.Time) (int64, error) {
	for range 5 {
		count, err := conn.Transact(ctx, func(tx ports.Transaction) {
			deleteExpired(tx, before, s.batchSize)
		})
		if !errors.Is(err, ports.ErrTransactionFailed) {
			return count, err
		}
	}
	return 0, ports.ErrTransactionOutOfRetries
}
