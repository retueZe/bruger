package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

var (
	ErrTokenInvalidClient        = errors.New("token service: invalid client")
	ErrTokenCodeNotFound         = errors.New("token service: authorization code not found")
	ErrTokenCodeExpired          = errors.New("token service: authorization code expired")
	ErrTokenCodeRedeemed         = errors.New("token service: authorization code already redeemed, session revoked")
	ErrTokenRedirectUriMismatch  = errors.New("token service: redirect URI mismatch")
	ErrTokenCodeVerifierMismatch = errors.New("token service: code verifier mismatch")
	ErrTokenUserNotFound         = errors.New("token service: user not found")
	ErrTokenSessionNotFound      = errors.New("token service: user session not found")
	ErrTokenSessionExpired       = errors.New("token service: user session expired")
)

type ExchangeCodeParams struct {
	Client       ClientCredentials
	Code         *valueobjects.RandomToken
	RedirectUri  string
	CodeVerifier string
}

type RefreshParams struct {
	Client       ClientCredentials
	RefreshToken *valueobjects.RandomToken
}

const (
	accessTokenType = "at+jwt"
	idTokenType     = "JWT"
)

var jwtEncoding = base64.RawURLEncoding

type TokenLifetimes struct {
	AccessToken      time.Duration
	IdToken          time.Duration
	RefreshTokenIdle time.Duration
	SessionMax       time.Duration
}

type TokenSet struct {
	AccessToken  string
	IdToken      string
	RefreshToken valueobjects.RandomToken
	ExpiresIn    time.Duration
}

type TokenService struct {
	dbClient     ports.DbClient
	random       ports.Random
	timeProvider ports.TimeProvider
	signer       ports.TokenSigner
	telemetry    ports.Telemetry
	issuer       string
	lifetimes    TokenLifetimes
}

func NewTokenService(dbClient ports.DbClient, random ports.Random, timeProvider ports.TimeProvider, signer ports.TokenSigner, telemetry ports.Telemetry, issuer string, lifetimes TokenLifetimes) *TokenService {
	return &TokenService{dbClient, random, timeProvider, signer, telemetry, issuer, lifetimes}
}

func (s *TokenService) ExchangeCode(ctx context.Context, p ExchangeCodeParams) (*TokenSet, error) {
	now := s.timeProvider.Now()
	var tokens *TokenSet
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		client, err := authenticateClient(ctx, conn, p.Client)
		if err != nil {
			return err
		}
		if client == nil {
			return ErrTokenInvalidClient
		}
		if p.Code == nil {
			return ErrTokenCodeNotFound
		}
		hashedCode := sha256.Sum256(p.Code[:])
		code, err := conn.AuthorizationCode().Get(ctx, hashedCode)
		if err != nil {
			return err
		}
		if code == nil || code.ClientId != client.Id {
			return ErrTokenCodeNotFound
		}
		if code.IsRedeemed() {
			return s.revokeReplayedCode(ctx, conn, code, now)
		}
		if code.IsExpired(now) {
			return ErrTokenCodeExpired
		}
		if p.RedirectUri != client.RedirectUri {
			return ErrTokenRedirectUriMismatch
		}
		if !code.MatchesCodeVerifier(p.CodeVerifier) {
			return ErrTokenCodeVerifierMismatch
		}
		user, err := conn.User().Get(ctx, code.UserId)
		if err != nil {
			return err
		}
		if user == nil {
			return ErrTokenUserNotFound
		}

		tokens, err = s.sign(ctx, client, user, code.Nonce, code.CreatedAt, now)
		if err != nil {
			return err
		}
		for range 5 {
			refreshToken := s.random.GenerateToken()
			session := &entities.UserSession{
				Id:                 valueobjects.UserSessionId(s.random.GenerateId()),
				UserId:             user.Id,
				ClientId:           client.Id,
				CredentialId:       code.CredentialId,
				HashedRefreshToken: sha256.Sum256(refreshToken[:]),
				AuthenticatedAt:    code.CreatedAt,
				CreatedAt:          now,
			}
			session.ExpiresAt = session.NextExpiresAt(now, s.lifetimes.RefreshTokenIdle, s.lifetimes.SessionMax)
			_, err = conn.Transact(ctx, func(tx ports.Transaction) {
				tx.Credential().EnsureExists(code.CredentialId)
				tx.AuthorizationCode().Redeem(hashedCode, session.Id, now)
				tx.UserSession().Create(session)
				recordSecurityEvent(ctx, tx, s.random, entities.SecurityEvent{
					UserId:       user.Id,
					Type:         valueobjects.SecurityEventSessionCreated,
					ClientId:     &client.Id,
					CredentialId: code.CredentialId,
					CreatedAt:    now,
				})
			})
			if err == nil {
				tokens.RefreshToken = refreshToken
				return nil
			}
			if !errors.Is(err, ports.ErrTransactionFailed) {
				return err
			}
			current, err := conn.AuthorizationCode().Get(ctx, hashedCode)
			if err != nil {
				return err
			}
			if current == nil {
				return ErrTokenCodeNotFound
			}
			if current.IsRedeemed() {
				return s.revokeReplayedCode(ctx, conn, current, now)
			}
		}
		return ports.ErrTransactionOutOfRetries
	})
	if err != nil {
		return nil, err
	}
	s.telemetry.TokensIssued("authorization_code", s.signer.KeyId())
	return tokens, nil
}

func (s *TokenService) Refresh(ctx context.Context, p RefreshParams) (*TokenSet, error) {
	now := s.timeProvider.Now()
	var tokens *TokenSet
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		client, err := authenticateClient(ctx, conn, p.Client)
		if err != nil {
			return err
		}
		if client == nil {
			return ErrTokenInvalidClient
		}
		if p.RefreshToken == nil {
			return ErrTokenSessionNotFound
		}
		hashedRefreshToken := sha256.Sum256(p.RefreshToken[:])
		session, err := conn.UserSession().Get(ctx, hashedRefreshToken)
		if err != nil {
			return err
		}
		if session == nil || session.ClientId != client.Id {
			return ErrTokenSessionNotFound
		}
		if session.IsExpired(now) {
			return ErrTokenSessionExpired
		}
		user, err := conn.User().Get(ctx, session.UserId)
		if err != nil {
			return err
		}
		if user == nil {
			return ErrTokenUserNotFound
		}

		tokens, err = s.sign(ctx, client, user, "", session.AuthenticatedAt, now)
		if err != nil {
			return err
		}
		next := s.random.GenerateToken()
		expiresAt := session.NextExpiresAt(now, s.lifetimes.RefreshTokenIdle, s.lifetimes.SessionMax)
		_, err = conn.Transact(ctx, func(tx ports.Transaction) {
			tx.UserSession().Extend(session.Id, hashedRefreshToken, sha256.Sum256(next[:]), expiresAt)
		})
		if errors.Is(err, ports.ErrTransactionFailed) {
			return ErrTokenSessionNotFound
		}
		if err != nil {
			return err
		}
		tokens.RefreshToken = next
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.telemetry.TokensIssued("refresh_token", s.signer.KeyId())
	return tokens, nil
}

func (s *TokenService) revokeReplayedCode(ctx context.Context, conn ports.DbConnection, code *entities.AuthorizationCode, now time.Time) error {
	s.telemetry.CodeReplayed()
	if err := revokeUserSession(ctx, conn, s.random, *code.UserSessionId, valueobjects.SecurityEventTokenCodeReplayed, now); err != nil {
		return err
	}
	return ErrTokenCodeRedeemed
}

type jwtHeader struct {
	Algorithm string `json:"alg"`
	KeyId     string `json:"kid"`
	Type      string `json:"typ"`
}

type accessTokenClaims struct {
	Issuer   string   `json:"iss"`
	Subject  string   `json:"sub"`
	Audience []string `json:"aud"`
	ClientId string   `json:"client_id"`
	IssuedAt int64    `json:"iat"`
	Expires  int64    `json:"exp"`
	Id       string   `json:"jti"`
}

type idTokenClaims struct {
	Issuer        string `json:"iss"`
	Subject       string `json:"sub"`
	Audience      string `json:"aud"`
	IssuedAt      int64  `json:"iat"`
	Expires       int64  `json:"exp"`
	Nonce         string `json:"nonce,omitempty"`
	AuthTime      int64  `json:"auth_time"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}

func (s *TokenService) sign(ctx context.Context, client *entities.Client, user *entities.User, nonce string, authTime, now time.Time) (*TokenSet, error) {
	subject := jwtEncoding.EncodeToString(user.Id[:])
	clientId := jwtEncoding.EncodeToString(client.Id[:])
	jwtId := s.random.GenerateToken()

	accessToken, err := s.signJwt(ctx, accessTokenType, accessTokenClaims{
		Issuer:   s.issuer,
		Subject:  subject,
		Audience: accessTokenAudience(client, s.issuer),
		ClientId: clientId,
		IssuedAt: now.Unix(),
		Expires:  now.Add(s.lifetimes.AccessToken).Unix(),
		Id:       jwtEncoding.EncodeToString(jwtId[:]),
	})
	if err != nil {
		return nil, err
	}
	idToken, err := s.signJwt(ctx, idTokenType, idTokenClaims{
		Issuer:        s.issuer,
		Subject:       subject,
		Audience:      clientId,
		IssuedAt:      now.Unix(),
		Expires:       now.Add(s.lifetimes.IdToken).Unix(),
		Nonce:         nonce,
		AuthTime:      authTime.Unix(),
		Email:         user.Email,
		EmailVerified: true,
	})
	if err != nil {
		return nil, err
	}
	return &TokenSet{
		AccessToken: accessToken,
		IdToken:     idToken,
		ExpiresIn:   s.lifetimes.AccessToken,
	}, nil
}

func (s *TokenService) signJwt(ctx context.Context, typ string, claims any) (string, error) {
	header, err := encodeJwtSegment(jwtHeader{Algorithm: s.signer.Algorithm(), KeyId: s.signer.KeyId(), Type: typ})
	if err != nil {
		return "", err
	}
	payload, err := encodeJwtSegment(claims)
	if err != nil {
		return "", err
	}
	signingInput := header + "." + payload
	signature, err := s.signer.Sign(ctx, []byte(signingInput))
	if err != nil {
		return "", err
	}
	return signingInput + "." + jwtEncoding.EncodeToString(signature), nil
}

func encodeJwtSegment(value any) (string, error) {
	b, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return jwtEncoding.EncodeToString(b), nil
}

func accessTokenAudience(client *entities.Client, issuer string) []string {
	audience := client.Audience
	if slices.Contains(audience, issuer) {
		return audience
	}
	return slices.Concat(audience, []string{issuer})
}
