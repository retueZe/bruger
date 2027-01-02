package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

var (
	ErrClientNotFound    = errors.New("client service: client not found")
	ErrClientHasNoSecret = errors.New("client service: client has no secret")
)

type ClientCredentials struct {
	ClientId valueobjects.ClientId
	Secret   string
}

func authenticateClient(ctx context.Context, conn ports.DbConnection, credentials ClientCredentials) (*entities.Client, error) {
	client, err := conn.Client().Get(ctx, credentials.ClientId)
	if err != nil || client == nil || !client.HasSecret(credentials.Secret) {
		return nil, err
	}
	return client, nil
}

type AddClientParams struct {
	Name        string
	RedirectUri string
	Audience    []string
}

type ClientService struct {
	dbClient     ports.DbClient
	random       ports.Random
	timeProvider ports.TimeProvider
}

func NewClientService(dbClient ports.DbClient, random ports.Random, timeProvider ports.TimeProvider) *ClientService {
	return &ClientService{dbClient, random, timeProvider}
}

func (s *ClientService) Add(ctx context.Context, params AddClientParams) (ClientCredentials, error) {
	secret, hashedSecret := s.generateSecret()
	client := &entities.Client{
		Id:            valueobjects.ClientId(s.random.GenerateId()),
		Name:          params.Name,
		Audience:      params.Audience,
		HashedSecrets: []valueobjects.Sha256Hash{hashedSecret},
		RedirectUri:   params.RedirectUri,
		CreatedAt:     s.timeProvider.Now(),
	}
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		return retryTransaction(func() error {
			_, err := conn.Transact(ctx, func(tx ports.Transaction) {
				tx.Client().Create(client)
			})
			return err
		})
	})
	return ClientCredentials{client.Id, secret}, err
}

// RotateSecret keeps the old secrets, so that the app can switch to the new one without downtime.
func (s *ClientService) RotateSecret(ctx context.Context, id valueobjects.ClientId) (string, error) {
	secret, hashedSecret := s.generateSecret()
	return secret, s.changeSecrets(ctx, id, func(tx ports.Transaction) {
		tx.Client().AddSecret(id, hashedSecret)
	})
}

func (s *ClientService) DropOldSecrets(ctx context.Context, id valueobjects.ClientId) error {
	return s.changeSecrets(ctx, id, func(tx ports.Transaction) {
		tx.Client().DeleteOldSecrets(id)
	})
}

func (s *ClientService) changeSecrets(ctx context.Context, id valueobjects.ClientId, change func(tx ports.Transaction)) error {
	return s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		return retryTransaction(func() error {
			client, err := conn.Client().Get(ctx, id)
			if err != nil {
				return err
			}
			if client == nil {
				return ErrClientNotFound
			}
			// only the account page has none, and it can't sign anyone in once it has one
			if len(client.HashedSecrets) == 0 {
				return ErrClientHasNoSecret
			}
			_, err = conn.Transact(ctx, change)
			return err
		})
	})
}

func (s *ClientService) generateSecret() (string, valueobjects.Sha256Hash) {
	token := s.random.GenerateToken()
	secret := base64.RawURLEncoding.EncodeToString(token[:])
	return secret, sha256.Sum256([]byte(secret))
}
