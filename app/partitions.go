package app

import (
	"bruger/ports"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

const partitionMonthsAhead = 3

var ErrPartitionMissing = errors.New("partition service: partition missing")

type PartitionResult struct {
	Created     []time.Time
	Dropped     []time.Time
	FutureCount int
}

// PartitionService maintains the monthly partitions of security events.
type PartitionService struct {
	dbClient     ports.DbClient
	timeProvider ports.TimeProvider
}

func NewPartitionService(dbClient ports.DbClient, timeProvider ports.TimeProvider) *PartitionService {
	return &PartitionService{dbClient, timeProvider}
}

func (s *PartitionService) Run(ctx context.Context) (PartitionResult, error) {
	var result PartitionResult
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		now := s.timeProvider.Now()
		partitions := conn.SecurityEventPartition()
		existing, err := partitions.ListMonths(ctx)
		if err != nil {
			return err
		}
		required := requiredMonths(now)
		for _, month := range required {
			if containsMonth(existing, month) {
				continue
			}
			if err := retryTransaction(func() error { return partitions.Create(ctx, month) }); err != nil {
				return fmt.Errorf("partition service: creating %s: %w", formatMonth(month), err)
			}
			result.Created = append(result.Created, month)
		}
		for _, month := range existing {
			if month.AddDate(0, 1, 0).After(now.Add(-SecurityEventRetention)) {
				continue
			}
			if err := retryTransaction(func() error { return partitions.Drop(ctx, month) }); err != nil {
				return fmt.Errorf("partition service: dropping %s: %w", formatMonth(month), err)
			}
			result.Dropped = append(result.Dropped, month)
		}

		// read again, because creating a partition does nothing if a detached table has its name
		existing, err = partitions.ListMonths(ctx)
		if err != nil {
			return err
		}
		result.FutureCount = countFutureMonths(existing, now)
		return checkMonths(existing, required)
	})
	return result, err
}

func (s *PartitionService) CheckCurrentMonth(ctx context.Context) error {
	return s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		existing, err := conn.SecurityEventPartition().ListMonths(ctx)
		if err != nil {
			return err
		}
		return checkMonths(existing, requiredMonths(s.timeProvider.Now())[:1])
	})
}

func requiredMonths(now time.Time) []time.Time {
	now = now.UTC()
	months := make([]time.Time, partitionMonthsAhead+1)
	for i := range months {
		months[i] = time.Date(now.Year(), now.Month()+time.Month(i), 1, 0, 0, 0, 0, time.UTC)
	}
	return months
}

func checkMonths(existing []time.Time, required []time.Time) error {
	for _, month := range required {
		if !containsMonth(existing, month) {
			return fmt.Errorf("%w: %s", ErrPartitionMissing, formatMonth(month))
		}
	}
	return nil
}

func containsMonth(months []time.Time, month time.Time) bool {
	return slices.ContainsFunc(months, month.Equal)
}

func countFutureMonths(months []time.Time, now time.Time) int {
	count := 0
	for _, month := range months {
		if month.After(now) {
			count++
		}
	}
	return count
}

func formatMonth(month time.Time) string {
	return month.Format("2006-01")
}
