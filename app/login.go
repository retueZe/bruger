package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bruger/utils"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"html"
	"net/mail"
	"slices"
	"time"
)

var (
	ErrLoginSessionNotFound            = errors.New("login service: session not found")
	ErrLoginSessionExpired             = errors.New("login service: session expired")
	ErrLoginClientNotFound             = errors.New("login service: client not found")
	ErrLoginMalformedClientData        = errors.New("login service: malformed client data")
	ErrLoginMalformedAuthenticatorData = errors.New("login service: malformed authenticator data")
	ErrLoginCeremonyMismatch           = errors.New("login service: ceremony mismatch")
	ErrLoginChallengeMismatch          = errors.New("login service: challenge mismatch")
	ErrLoginOriginMismatch             = errors.New("login service: origin mismatch")
	ErrLoginRpIdMismatch               = errors.New("login service: RP ID mismatch")
	ErrLoginUserNotVerified            = errors.New("login service: user not verified")
	ErrLoginCredentialNotFound         = errors.New("login service: credential not found")
	ErrLoginInvalidSignature           = errors.New("login service: invalid signature")
	ErrLoginEmailNotVerified           = errors.New("login service: email not verified")
	ErrLoginCredentialIdMismatch       = errors.New("login service: credential ID mismatch")
	ErrLoginUnsupportedPasskeyMethod   = errors.New("login service: unsupported passkey method")
	ErrLoginPasskeyMethodMismatch      = errors.New("login service: passkey method mismatch")
	ErrLoginUserAlreadyExists          = errors.New("login service: user already exists")
	ErrLoginCredentialRejected         = errors.New("login service: credential rejected")
	ErrLoginCredentialAlreadyExists    = errors.New("login service: credential already exists")
	ErrLoginEmailChanged               = errors.New("login service: account email changed")
	ErrLoginAccountCreatedConcurrently = errors.New("login service: account created concurrently")
)

type LoginParams struct {
	SessionId         valueobjects.AuthorizationSessionId
	CredentialId      []byte
	ClientDataJson    []byte
	AuthenticatorData []byte
	Signature         []byte
	UserId            *valueobjects.UserId
	PublicKey         []byte
	PasskeyMethod     *valueobjects.PasskeyMethod
}

type LoginService struct {
	dbClient     ports.DbClient
	random       ports.Random
	timeProvider ports.TimeProvider
	rpIdHash     valueobjects.Sha256Hash
	origin       string
	codeTtl      time.Duration
	emailFrom    mail.Address
	brandName    string
}

func NewLoginService(dbClient ports.DbClient, random ports.Random, timeProvider ports.TimeProvider, rpId string, origin string, codeTtl time.Duration, emailFrom mail.Address, brandName string) *LoginService {
	return &LoginService{dbClient, random, timeProvider, sha256.Sum256([]byte(rpId)), origin, codeTtl, emailFrom, brandName}
}

func (s *LoginService) Login(ctx context.Context, params LoginParams) (valueobjects.RandomToken, *entities.AuthorizationSession, *entities.Client, error) {
	var code valueobjects.RandomToken
	var session *entities.AuthorizationSession
	var client *entities.Client
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		now := s.timeProvider.Now()
		hashedSessionId := sha256.Sum256(params.SessionId[:])
		var err error
		session, err = conn.AuthorizationSession().Get(ctx, hashedSessionId)
		if err != nil {
			return err
		}
		if session == nil {
			return ErrLoginSessionNotFound
		}
		if session.IsExpired(now) {
			return ErrLoginSessionExpired
		}
		client, err = conn.Client().Get(ctx, session.ClientId)
		if err != nil {
			return err
		}
		if client == nil {
			return ErrLoginClientNotFound
		}

		var newUser, existingUser *entities.User
		var credential *entities.Credential
		var authData valueobjects.AuthenticatorData
		isRegistration := params.UserId == nil
		if isRegistration {
			credential, err = s.verifyRegistration(params, session, now)
			if err != nil {
				return err
			}
			existingUser, err = s.verifySessionUser(ctx, conn, session)
			if err != nil {
				return err
			}
			if existingUser == nil {
				newUser = &entities.User{
					Id:        *session.UserId,
					Email:     *session.Email,
					CreatedAt: now,
				}
			}
		} else {
			authData, credential, err = s.verifyAssertion(ctx, conn, params, session, now)
			if err != nil {
				return err
			}
		}

		eventId := s.random.GenerateId()
		for range 5 {
			code = s.random.GenerateToken()
			hashedCode := sha256.Sum256(code[:])
			_, err = conn.Transact(ctx, func(tx ports.Transaction) {
				tx.AuthorizationSession().Delete(session.HashedId)
				if newUser != nil {
					tx.User().Create(newUser)
				}
				if isRegistration {
					tx.Credential().Create(credential)
				} else {
					tx.Credential().RecordAssertion(credential)
				}
				tx.AuthorizationCode().Create(&entities.AuthorizationCode{
					HashedValue:   hashedCode,
					UserId:        credential.UserId,
					ClientId:      client.Id,
					CodeChallenge: session.CodeChallenge,
					Nonce:         session.Nonce,
					CreatedAt:     now,
					ExpiresAt:     now.Add(s.codeTtl),
				})
				if existingUser != nil {
					tx.OutboxEvent().SendEmail(eventId, &ports.SendEmailOutboxEventData{
						Header: s.newPasskeyAddedEmail(existingUser.Email, client.Name, now),
					}, now)
				}
			})
			if err == nil {
				return nil
			}
			if !errors.Is(err, ports.ErrTransactionFailed) {
				return err
			}
			currentSession, err := conn.AuthorizationSession().Get(ctx, session.HashedId)
			if err != nil {
				return err
			}
			if currentSession == nil {
				return ErrLoginSessionNotFound
			}
			if newUser != nil {
				currentUser, err := conn.User().Get(ctx, newUser.Id)
				if err != nil {
					return err
				}
				if currentUser != nil {
					return ErrLoginUserAlreadyExists
				}
				emailOwner, err := conn.User().GetByEmail(ctx, newUser.Email)
				if err != nil {
					return err
				}
				if emailOwner != nil {
					return ErrLoginAccountCreatedConcurrently
				}
			}
			if isRegistration {
				existingCredential, err := conn.Credential().Get(ctx, credential.Id)
				if err != nil {
					return err
				}
				if existingCredential != nil {
					return ErrLoginCredentialAlreadyExists
				}
			} else {
				credential, err = s.assertCredential(ctx, conn, params, authData, now)
				if err != nil {
					return err
				}
			}
		}
		return ports.ErrTransactionOutOfRetries
	})
	return code, session, client, err
}

func (s *LoginService) verifyAssertion(ctx context.Context, conn ports.DbConnection, params LoginParams, session *entities.AuthorizationSession, now time.Time) (valueobjects.AuthenticatorData, *entities.Credential, error) {
	if err := s.verifyClientData(params.ClientDataJson, valueobjects.ClientDataTypeGet, session); err != nil {
		return valueobjects.AuthenticatorData{}, nil, err
	}
	authData, err := s.verifyAuthenticatorData(params.AuthenticatorData)
	if err != nil {
		return valueobjects.AuthenticatorData{}, nil, err
	}
	credential, err := s.assertCredential(ctx, conn, params, authData, now)
	if err != nil {
		return valueobjects.AuthenticatorData{}, nil, err
	}
	return authData, credential, nil
}

func (s *LoginService) assertCredential(ctx context.Context, conn ports.DbConnection, params LoginParams, authData valueobjects.AuthenticatorData, now time.Time) (*entities.Credential, error) {
	credential, err := conn.Credential().Get(ctx, params.CredentialId)
	if err != nil {
		return nil, err
	}
	if credential == nil || credential.UserId != *params.UserId {
		return nil, ErrLoginCredentialNotFound
	}
	clientDataHash := sha256.Sum256(params.ClientDataJson)
	signedData := slices.Concat(params.AuthenticatorData, clientDataHash[:])
	if err := credential.Method.Verify(credential.PublicKey, signedData, params.Signature); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLoginInvalidSignature, err)
	}
	if err := credential.RecordAssertion(authData, now); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLoginCredentialRejected, err)
	}
	return credential, nil
}

func (s *LoginService) verifySessionUser(ctx context.Context, conn ports.DbConnection, session *entities.AuthorizationSession) (*entities.User, error) {
	user, err := conn.User().Get(ctx, *session.UserId)
	if user == nil || err != nil {
		return nil, err
	}
	if utils.NormalizeEmail(user.Email) != utils.NormalizeEmail(*session.Email) {
		return nil, ErrLoginEmailChanged
	}
	return user, nil
}

func (s *LoginService) newPasskeyAddedEmail(to string, clientName string, now time.Time) ports.EmailHeader {
	what := fmt.Sprintf("A new passkey was added to your %s account on %s, while signing in to %s. It can now be used to sign in to your account.",
		s.brandName, now.UTC().Format("2 January 2006 at 15:04 UTC"), clientName)
	const (
		expected   = "If this was you, you don't need to do anything."
		unexpected = "If it wasn't you, someone else can read your email: a passkey can only be added by opening a link sent to this address. Change your email password now."
	)
	return ports.EmailHeader{
		From:          s.emailFrom,
		To:            mail.Address{Address: to},
		SubjectLine:   fmt.Sprintf("A passkey was added to your %s account", s.brandName),
		PlainTextBody: what + "\n\n" + expected + "\n\n" + unexpected + "\n",
		HtmlBody:      "<p>" + html.EscapeString(what) + "</p><p>" + html.EscapeString(expected) + "</p><p>" + html.EscapeString(unexpected) + "</p>",
	}
}

func (s *LoginService) verifyRegistration(params LoginParams, session *entities.AuthorizationSession, now time.Time) (*entities.Credential, error) {
	if !session.IsEmailVerified() {
		return nil, ErrLoginEmailNotVerified
	}
	if err := s.verifyClientData(params.ClientDataJson, valueobjects.ClientDataTypeCreate, session); err != nil {
		return nil, err
	}
	authData, err := s.verifyAuthenticatorData(params.AuthenticatorData)
	if err != nil {
		return nil, err
	}
	if authData.CredentialId == nil || !bytes.Equal(authData.CredentialId, params.CredentialId) {
		return nil, ErrLoginCredentialIdMismatch
	}
	if params.PasskeyMethod == nil {
		return nil, ErrLoginUnsupportedPasskeyMethod
	}
	if err := params.PasskeyMethod.ValidatePublicKey(params.PublicKey); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLoginPasskeyMethodMismatch, err)
	}
	return entities.NewCredential(*session.UserId, authData, *params.PasskeyMethod, params.PublicKey, now), nil
}

func (s *LoginService) verifyClientData(raw []byte, ceremony valueobjects.ClientDataType, session *entities.AuthorizationSession) error {
	clientData, err := valueobjects.ParseClientData(raw)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrLoginMalformedClientData, err)
	}
	if clientData.Type != ceremony {
		return ErrLoginCeremonyMismatch
	}
	if !bytes.Equal(clientData.Challenge, session.AuthenticatorChallenge[:]) {
		return ErrLoginChallengeMismatch
	}
	if clientData.CrossOrigin || clientData.Origin != s.origin {
		return ErrLoginOriginMismatch
	}
	return nil
}

func (s *LoginService) verifyAuthenticatorData(raw []byte) (valueobjects.AuthenticatorData, error) {
	authData, err := valueobjects.ParseAuthenticatorData(raw)
	if err != nil {
		return valueobjects.AuthenticatorData{}, fmt.Errorf("%w: %w", ErrLoginMalformedAuthenticatorData, err)
	}
	if authData.RpIdHash != s.rpIdHash {
		return valueobjects.AuthenticatorData{}, ErrLoginRpIdMismatch
	}
	if !authData.UserPresent || !authData.UserVerified {
		return valueobjects.AuthenticatorData{}, ErrLoginUserNotVerified
	}
	return authData, nil
}
