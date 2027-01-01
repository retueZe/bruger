package app

import (
	"bruger/ports"
	"context"
	"errors"
	"time"
)

const measurementTimeout = 10 * time.Second

// MonitorService measures what would go unnoticed if the process responsible for it stopped.
type MonitorService struct {
	dbClient     ports.DbClient
	timeProvider ports.TimeProvider
	telemetry    ports.Telemetry
}

func NewMonitorService(dbClient ports.DbClient, timeProvider ports.TimeProvider, telemetry ports.Telemetry) *MonitorService {
	return &MonitorService{dbClient, timeProvider, telemetry}
}

func (s *MonitorService) Run(ctx context.Context) error {
	outboxErr := s.measureOutbox(ctx)
	if outboxErr != nil {
		s.telemetry.OutboxNotMeasured()
	}
	partitionsErr := s.countFuturePartitions(ctx)
	if partitionsErr != nil {
		s.telemetry.FuturePartitionsNotCounted()
	}
	return errors.Join(outboxErr, partitionsErr)
}

func (s *MonitorService) measureOutbox(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, measurementTimeout)
	defer cancel()
	return s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		oldestFiresAt, err := conn.OutboxEvent().GetOldestFiresAt(ctx)
		if err != nil {
			return err
		}
		deadCount, err := conn.OutboxEvent().CountDead(ctx)
		if err != nil {
			return err
		}
		var oldestDue time.Duration
		if oldestFiresAt != nil {
			oldestDue = max(0, s.timeProvider.Now().Sub(*oldestFiresAt))
		}
		s.telemetry.OutboxMeasured(oldestDue, deadCount)
		return nil
	})
}

func (s *MonitorService) countFuturePartitions(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, measurementTimeout)
	defer cancel()
	return s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		months, err := conn.SecurityEventPartition().ListMonths(ctx)
		if err != nil {
			return err
		}
		s.telemetry.FuturePartitionsCounted(countFutureMonths(months, s.timeProvider.Now()))
		return nil
	})
}
