package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"context"
	"errors"
	"time"
)

var (
	ErrSupportAccountNotFound = errors.New("support service: account not found")
	ErrSupportEmailChanged    = errors.New("support service: the account's email has changed")
)

type SupportAccount struct {
	User          *entities.User
	Credentials   []entities.Credential
	Events        []AccountEvent
	EventsError   error
	PendingChange *entities.EmailChange
	LoadedAt      time.Time
}

// SupportService is for the people who help users. It doesn't check who is asking.
type SupportService struct {
	dbClient     ports.DbClient
	random       ports.Random
	timeProvider ports.TimeProvider
	emails       *EmailComposer
}

func NewSupportService(dbClient ports.DbClient, random ports.Random, timeProvider ports.TimeProvider, emails *EmailComposer) *SupportService {
	return &SupportService{dbClient, random, timeProvider, emails}
}

func (s *SupportService) GetAccount(ctx context.Context, id valueobjects.UserId) (*SupportAccount, error) {
	return s.getAccount(ctx, func(conn ports.DbConnection) (*entities.User, error) {
		return conn.User().Get(ctx, id)
	})
}

func (s *SupportService) GetAccountByEmail(ctx context.Context, email string) (*SupportAccount, error) {
	return s.getAccount(ctx, func(conn ports.DbConnection) (*entities.User, error) {
		return conn.User().GetByEmail(ctx, email)
	})
}

func (s *SupportService) getAccount(ctx context.Context, getUser func(conn ports.DbConnection) (*entities.User, error)) (*SupportAccount, error) {
	var account *SupportAccount
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		now := s.timeProvider.Now()
		user, err := getUser(conn)
		if err != nil {
			return err
		}
		if user == nil {
			return ErrSupportAccountNotFound
		}
		credentials, err := conn.Credential().ListByUser(ctx, user.Id)
		if err != nil {
			return err
		}
		// an account with unreadable events still needs help
		events, eventsErr := listEvents(ctx, conn, newClientCache(conn), user.Id, now)
		change, err := getPendingChange(ctx, conn, user.Id, now)
		if err != nil {
			return err
		}
		account = &SupportAccount{user, credentials, events, eventsErr, change, now}
		return nil
	})
	return account, err
}

// ResetPasskeys fails if the account doesn't have this email anymore, because then someone else may have taken it over.
// Undo links sent to previous addresses keep working: they are the owner's only way back after that.
func (s *SupportService) ResetPasskeys(ctx context.Context, id valueobjects.UserId, email string) error {
	return s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		return retryTransaction(func() error {
			now := s.timeProvider.Now()
			user, err := conn.User().Get(ctx, id)
			if err != nil {
				return err
			}
			if user == nil {
				return ErrSupportAccountNotFound
			}
			if user.Email != email {
				return ErrSupportEmailChanged
			}
			_, err = conn.Transact(ctx, func(tx ports.Transaction) {
				tx.User().EnsureEmailUnchanged(user.Id, user.Email, now)
				tx.User().RecordUndo(user.Id, now) // so that sign-ins started before this can't add a passkey anymore
				tx.Credential().DeleteByUser(user.Id)
				tx.AccountUndo().DeleteByEmail(user.Id, user.Email) // after the passkeys, whose removal creates these links
				tx.EmailChange().DeleteByUser(user.Id)
				recordSecurityEvent(ctx, tx, s.random, entities.SecurityEvent{
					UserId:    user.Id,
					Type:      valueobjects.SecurityEventPasskeysReset,
					CreatedAt: now,
				})
				tx.OutboxEvent().SendEmail(s.random.GenerateId(), &ports.SendEmailOutboxEventData{
					Message: s.emails.passkeysReset(user.Email, now),
				}, now)
			})
			return err
		})
	})
}
