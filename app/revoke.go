package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"context"
	"crypto/sha256"
	"errors"
	"time"
)

var (
	ErrRevokeInvalidClient        = errors.New("revoke service: invalid client")
	ErrRevokeUnsupportedTokenType = errors.New("revoke service: unsupported token type")
)

type RevokeParams struct {
	Client        ClientCredentials
	RefreshToken  *valueobjects.RandomToken
	IsAccessToken bool
}

type RevokeService struct {
	dbClient     ports.DbClient
	random       ports.Random
	timeProvider ports.TimeProvider
}

func NewRevokeService(dbClient ports.DbClient, random ports.Random, timeProvider ports.TimeProvider) *RevokeService {
	return &RevokeService{dbClient, random, timeProvider}
}

func (s *RevokeService) Revoke(ctx context.Context, p RevokeParams) error {
	return s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		client, err := authenticateClient(ctx, conn, p.Client)
		if err != nil {
			return err
		}
		if client == nil {
			return ErrRevokeInvalidClient
		}
		if p.IsAccessToken {
			return ErrRevokeUnsupportedTokenType
		}
		if p.RefreshToken == nil {
			return nil
		}
		session, err := conn.UserSession().Get(ctx, sha256.Sum256(p.RefreshToken[:]))
		if err != nil {
			return err
		}
		if session == nil || session.ClientId != client.Id {
			return nil
		}
		return revokeUserSession(ctx, conn, s.random, session.Id, valueobjects.SecurityEventSessionRevoked, s.timeProvider.Now())
	})
}

// revokeUserSession records the event only if it deletes the session, so repeated requests don't add more events.
func revokeUserSession(ctx context.Context, conn ports.DbConnection, random ports.Random, id valueobjects.UserSessionId, eventType valueobjects.SecurityEventType, now time.Time) error {
	return retryTransaction(func() error {
		session, err := conn.UserSession().GetById(ctx, id)
		if session == nil || err != nil {
			return err
		}
		_, err = conn.Transact(ctx, func(tx ports.Transaction) {
			tx.UserSession().Delete(session.Id)
			recordSecurityEvent(ctx, tx, random, entities.SecurityEvent{
				UserId:       session.UserId,
				Type:         eventType,
				ClientId:     &session.ClientId,
				CredentialId: session.CredentialId,
				CreatedAt:    now,
			})
		})
		return err
	})
}
