package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bruger/utils"
	"context"
	"crypto/sha256"
	"errors"
)

var (
	ErrUndoNotFound = errors.New("undo service: link not found")
	ErrUndoExpired  = errors.New("undo service: link expired")
)

type UndoService struct {
	dbClient     ports.DbClient
	random       ports.Random
	timeProvider ports.TimeProvider
	emails       *EmailComposer
}

func NewUndoService(dbClient ports.DbClient, random ports.Random, timeProvider ports.TimeProvider, emails *EmailComposer) *UndoService {
	return &UndoService{dbClient, random, timeProvider, emails}
}

func (s *UndoService) Undo(ctx context.Context, code valueobjects.RandomToken) error {
	return s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		return retryTransaction(func() error {
			now := s.timeProvider.Now()
			undo, err := conn.AccountUndo().Get(ctx, sha256.Sum256(code[:]))
			if err != nil {
				return err
			}
			if undo == nil {
				return ErrUndoNotFound
			}
			if undo.IsExpired(now) {
				return ErrUndoExpired
			}
			user, err := conn.User().Get(ctx, undo.UserId)
			if err != nil {
				return err
			}
			if user == nil {
				return ErrUndoNotFound
			}
			_, err = conn.Transact(ctx, func(tx ports.Transaction) {
				tx.User().UpdateEmail(undo.UserId, undo.Email)
				tx.User().RecordUndo(undo.UserId, now)
				tx.AccountUndo().Delete(undo.HashedCode, now)
				tx.AccountUndo().DeleteNewer(undo.UserId, undo.CreatedAt)
				tx.Credential().DeleteByUser(undo.UserId)
				tx.AccountUndo().DeleteByEmail(undo.UserId, undo.Email) // after the passkeys, whose removal creates these links
				tx.EmailChange().DeleteByUser(undo.UserId)
				recordSecurityEvent(ctx, tx, s.random, entities.SecurityEvent{
					UserId:    undo.UserId,
					Type:      valueobjects.SecurityEventAccountChangesUndone,
					CreatedAt: now,
				})
				if utils.NormalizeEmail(user.Email) != utils.NormalizeEmail(undo.Email) {
					tx.OutboxEvent().SendEmail(s.random.GenerateId(), &ports.SendEmailOutboxEventData{
						Message: s.emails.changesUndone(user.Email, now),
					}, now)
				}
			})
			return err
		})
	})
}
