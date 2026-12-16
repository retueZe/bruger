package app

import (
	"bruger/domain/valueobjects"
	"bruger/ports"
	"context"
	"crypto/sha256"
	"errors"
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
	dbClient ports.DbClient
}

func NewRevokeService(dbClient ports.DbClient) *RevokeService {
	return &RevokeService{dbClient}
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
		_, err = conn.Transact(ctx, func(tx ports.Transaction) {
			tx.UserSession().Delete(session.Id)
		})
		return err
	})
}
