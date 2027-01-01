package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

type OutboxService struct {
	dbClient         ports.DbClient
	emailClient      ports.EmailClient
	timeProvider     ports.TimeProvider
	telemetry        ports.Telemetry
	limit            int
	concurrencyLimit int
}

const (
	emailTimeout = 15 * time.Second
)

var errOutboxEmailExpired = errors.New("expired before it was sent")

func NewOutboxService(dbClient ports.DbClient, emailClient ports.EmailClient, timeProvider ports.TimeProvider, telemetry ports.Telemetry, limit int, concurrencyLimit int) *OutboxService {
	return &OutboxService{dbClient, emailClient, timeProvider, telemetry, limit, concurrencyLimit}
}

func (s *OutboxService) Run(ctx context.Context) (int64, error) {
	var count int64
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		now := s.timeProvider.Now()
		var err error
		count, err = conn.TransactOutboxEvents(ctx, s.limit, false, now, func(ctx context.Context, items []entities.OutboxEvent, tx ports.Transaction) {
			in := make(chan *entities.OutboxEvent, len(items))
			out := make(chan *handlerResult, len(items))
			var wg sync.WaitGroup

			for range s.concurrencyLimit {
				wg.Go(func() {
					s.handle(ctx, in, out)
				})
			}

			for i := range items {
				in <- &items[i]
			}
			close(in)
			wg.Wait() // ctx not needed here: already cancelled inside individual handlers
			close(out)
			repo := tx.OutboxEvent()
			for {
				res, ok := <-out
				if !ok {
					break
				}
				eventId := hex.EncodeToString(res.Id[:])
				if res.ShouldMarkAsDead {
					slog.Error("outbox event is dead", "event_id", eventId, "error", res.Error)
					repo.MarkAsDead(res.Id)
				} else if res.Backoff != nil {
					slog.Warn("outbox event will be retried", "event_id", eventId, "retry_in", res.Backoff.String(), "error", res.Error)
					now := s.timeProvider.Now()
					repo.NextAttempt(res.Id, now.Add(*res.Backoff))
				} else {
					if res.Error != nil {
						slog.Warn("outbox event is dropped", "event_id", eventId, "error", res.Error)
					}
					repo.Delete(res.Id)
				}
			}
		})
		return err
	})
	return count, err
}

type handlerResult struct {
	Error            error
	Id               valueobjects.RandomId
	ShouldMarkAsDead bool
	Backoff          *time.Duration
}

func (r *handlerResult) emailOutcome() ports.EmailOutcome {
	switch {
	case r.ShouldMarkAsDead:
		return ports.EmailDead
	case r.Backoff != nil:
		return ports.EmailRetried
	case r.Error != nil:
		return ports.EmailDropped
	default:
		return ports.EmailSent
	}
}

var sendEmailBackoffs = []time.Duration{
	1 * time.Minute,
	5 * time.Minute,
	30 * time.Minute,
	2 * time.Hour,
	12 * time.Hour,
}

func (s *OutboxService) handle(ctx context.Context, in <-chan *entities.OutboxEvent, out chan<- *handlerResult) {
	for {
		quit := false
		select {
		case item, ok := <-in:
			if !ok {
				quit = true
				break
			}
			switch data := item.Data.(type) {
			case ports.SendEmailOutboxEventData:
				result := s.sendEmail(item, data)
				s.telemetry.EmailHandled(result.emailOutcome())
				out <- result
			case ports.InvalidOutboxEventData:
				out <- &handlerResult{
					Error:            data.Error,
					Id:               item.Id,
					ShouldMarkAsDead: true,
				}
			default:
				out <- &handlerResult{
					Error:            fmt.Errorf("unknown outbox event data %T", data),
					Id:               item.Id,
					ShouldMarkAsDead: true,
				}
			}
		case <-ctx.Done():
			quit = true
		}
		if quit {
			break
		}
	}
}

func (s *OutboxService) sendEmail(item *entities.OutboxEvent, data ports.SendEmailOutboxEventData) *handlerResult {
	if data.IsExpired(s.timeProvider.Now()) {
		return &handlerResult{Error: errOutboxEmailExpired, Id: item.Id}
	}
	data.Message.MessageId = &item.Id
	ctx, stop := context.WithTimeout(context.Background(), emailTimeout)
	defer stop()
	result := newResult(item, sendEmailBackoffs, s.emailClient.Send(ctx, &data.Message))
	if result.Backoff != nil && data.IsExpired(s.timeProvider.Now().Add(*result.Backoff)) {
		return &handlerResult{Error: result.Error, Id: item.Id}
	}
	return result
}

func newResult(item *entities.OutboxEvent, backoffs []time.Duration, err error) *handlerResult {
	if err == nil {
		return &handlerResult{Id: item.Id}
	}
	var backoff time.Duration
	var shouldMarkAsDead bool
	if item.AttemptCount < uint8(len(backoffs)) {
		backoff = backoffs[item.AttemptCount]
	} else {
		shouldMarkAsDead = true
	}
	return &handlerResult{
		Error:            err,
		Id:               item.Id,
		Backoff:          &backoff,
		ShouldMarkAsDead: shouldMarkAsDead,
	}
}
