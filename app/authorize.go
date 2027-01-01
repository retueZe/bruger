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

type AuthorizeError string

var (
	AuthorizeErrorUnauthorizedClient      = errors.New("unauthorized_client")
	AuthorizeErrorInvalidRequestUri       = errors.New("invalid_request_uri")
	AuthorizeErrorInvalidScope            = errors.New("invalid_scope")
	AuthorizeErrorInvalidRequest          = errors.New("invalid_request")
	AuthorizeErrorUnsupportedResponseType = errors.New("unsupported_response_type")
	AuthorizeErrorServerError             = errors.New("server_error")
	AuthorizeErrorLoginRequired           = errors.New("login_required")
	AuthorizeErrorRequestNotSupported     = errors.New("request_not_supported")
	AuthorizeErrorRequestUriNotSupported  = errors.New("request_uri_not_supported")
)

type AuthorizePrologueParams struct {
	ClientId    valueobjects.ClientId
	RedirectUri string
}

type AuthorizeBodyParams struct {
	Client        *entities.Client
	State         string
	Nonce         string
	CodeChallenge valueobjects.Sha256Hash
}

type AuthorizeService struct {
	dbClient     ports.DbClient
	random       ports.Random
	timeProvider ports.TimeProvider
	sessionTtl   time.Duration
}

func NewAuthorizeService(dbClient ports.DbClient, random ports.Random, timeProvider ports.TimeProvider, sessionTtl time.Duration) *AuthorizeService {
	return &AuthorizeService{dbClient, random, timeProvider, sessionTtl}
}

func (s *AuthorizeService) AuthorizePrologue(ctx context.Context, params AuthorizePrologueParams) (*entities.Client, error) {
	var client *entities.Client
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		var err error
		client, err = conn.Client().Get(ctx, params.ClientId)
		if err != nil {
			return err
		}
		if client == nil {
			return AuthorizeErrorUnauthorizedClient
		}
		if client.RedirectUri != params.RedirectUri {
			return AuthorizeErrorInvalidRequestUri
		}
		return nil
	})
	return client, err
}

func (s *AuthorizeService) AuthorizeBody(ctx context.Context, params AuthorizeBodyParams) (valueobjects.AuthorizationSessionId, valueobjects.Challenge, error) {
	var sessionId valueobjects.AuthorizationSessionId
	var authChallenge valueobjects.Challenge
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		for range 5 {
			now := s.timeProvider.Now()
			sessionId = valueobjects.AuthorizationSessionId(s.random.GenerateToken())
			hashedSessionId := sha256.Sum256(sessionId[:])
			authChallenge = s.random.GenerateChallenge()
			_, err := conn.Transact(ctx, func(tx ports.Transaction) {
				tx.AuthorizationSession().Create(&entities.AuthorizationSession{
					HashedId:               hashedSessionId,
					ClientId:               params.Client.Id,
					State:                  params.State,
					Nonce:                  params.Nonce,
					CodeChallenge:          params.CodeChallenge,
					AuthenticatorChallenge: authChallenge,
					CreatedAt:              now,
					ExpiresAt:              now.Add(s.sessionTtl),
				})
			})
			if err != nil {
				if errors.Is(err, ports.ErrTransactionFailed) {
					continue
				}
				return err
			}
			return nil
		}
		return ports.ErrTransactionOutOfRetries
	})
	return sessionId, authChallenge, err
}
