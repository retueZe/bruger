package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bruger/utils"
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"time"
)

var (
	ErrLoginSessionNotFound            = errors.New("login service: session not found")
	ErrLoginSessionExpired             = errors.New("login service: session expired")
	ErrLoginClientNotFound             = errors.New("login service: client not found")
	ErrLoginEmailNotVerified           = errors.New("login service: email not verified")
	ErrLoginUserAlreadyExists          = errors.New("login service: user already exists")
	ErrLoginEmailChanged               = errors.New("login service: account email changed")
	ErrLoginAccountUndone              = errors.New("login service: account changes undone since the session started")
	ErrLoginEmailReserved              = errors.New("login service: email is reserved for undoing a change")
	ErrLoginAccountCreatedConcurrently = errors.New("login service: account created concurrently")
)

// LoginParams has either an assertion or a registration.
type LoginParams struct {
	SessionId    valueobjects.AuthorizationSessionId
	Assertion    *PasskeyAssertion
	Registration *PasskeyRegistration
	Browser      string
}

type LoginResult struct {
	Code     valueobjects.RandomToken
	Session  *entities.AuthorizationSession
	Client   *entities.Client
	Passkeys *AcceptedPasskeys
}

type LoginService struct {
	dbClient         ports.DbClient
	random           ports.Random
	timeProvider     ports.TimeProvider
	verifier         *PasskeyVerifier
	emails           *EmailComposer
	codeTtl          time.Duration
	newPasskeyPeriod time.Duration
}

func NewLoginService(dbClient ports.DbClient, random ports.Random, timeProvider ports.TimeProvider, verifier *PasskeyVerifier, emails *EmailComposer, codeTtl time.Duration, newPasskeyPeriod time.Duration) *LoginService {
	return &LoginService{dbClient, random, timeProvider, verifier, emails, codeTtl, newPasskeyPeriod}
}

func (s *LoginService) Login(ctx context.Context, params LoginParams) (LoginResult, error) {
	var result LoginResult
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		now := s.timeProvider.Now()
		hashedSessionId := sha256.Sum256(params.SessionId[:])
		session, err := conn.AuthorizationSession().Get(ctx, hashedSessionId)
		if err != nil {
			return err
		}
		if session == nil {
			return ErrLoginSessionNotFound
		}
		if session.IsExpired(now) {
			return ErrLoginSessionExpired
		}
		client, err := conn.Client().Get(ctx, session.ClientId)
		if err != nil {
			return err
		}
		if client == nil {
			return ErrLoginClientNotFound
		}

		var newUser, existingUser *entities.User
		var credential *entities.Credential
		isRegistration := params.Registration != nil
		if isRegistration {
			if !session.IsEmailVerified() {
				return ErrLoginEmailNotVerified
			}
			credential, err = s.verifier.verifyRegistration(*params.Registration, *session.UserId, session.AuthenticatorChallenge, now)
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
			} else {
				credentialIds, err := conn.Credential().ListIdsByUser(ctx, existingUser.Id)
				if err != nil {
					return err
				}
				if len(credentialIds) > 0 {
					restrictedUntil := now.Add(s.newPasskeyPeriod)
					credential.RestrictedUntil = &restrictedUntil
				}
			}
		} else {
			credential, err = s.verifyAssertion(ctx, conn, *params.Assertion, session, now)
			if err != nil {
				return err
			}
		}

		eventId := s.random.GenerateId()
		for range 5 {
			code := s.random.GenerateToken()
			hashedCode := sha256.Sum256(code[:])
			_, err = conn.Transact(ctx, func(tx ports.Transaction) {
				tx.AuthorizationSession().Delete(session.HashedId)
				event := entities.SecurityEvent{UserId: credential.UserId, ClientId: &client.Id, CredentialId: credential.Id, CreatedAt: now}
				if newUser != nil {
					tx.User().Create(newUser)
					// after Create, which fails or waits while another account still has this email
					tx.AccountUndo().EnsureEmailNotReserved(newUser.Email, now)
					event.Type = valueobjects.SecurityEventAccountCreated
					recordSecurityEvent(ctx, tx, s.random, event)
				}
				if existingUser != nil {
					tx.User().EnsureEmailUnchanged(existingUser.Id, existingUser.Email, session.CreatedAt)
				}
				if isRegistration {
					tx.Credential().Create(credential)
					event.Type = valueobjects.SecurityEventPasskeyRegistered
				} else {
					tx.Credential().RecordAssertion(credential)
					event.Type = valueobjects.SecurityEventLoginSucceeded
				}
				recordSecurityEvent(ctx, tx, s.random, event)
				tx.AuthorizationCode().Create(&entities.AuthorizationCode{
					HashedValue:   hashedCode,
					UserId:        credential.UserId,
					ClientId:      client.Id,
					CredentialId:  credential.Id,
					CodeChallenge: session.CodeChallenge,
					Nonce:         session.Nonce,
					CreatedAt:     now,
					ExpiresAt:     now.Add(s.codeTtl),
				})
				if existingUser != nil {
					tx.OutboxEvent().SendEmail(eventId, &ports.SendEmailOutboxEventData{
						Message: s.emails.passkeyAdded(existingUser.Email, credential, params.Browser, client.Name, now),
					}, now)
				}
			})
			if err == nil {
				result = LoginResult{
					Code:     code,
					Session:  session,
					Client:   client,
					Passkeys: s.acceptedPasskeys(ctx, conn, credential.UserId),
				}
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
				isReserved, err := conn.AccountUndo().IsEmailReserved(ctx, newUser.Email, nil, now)
				if err != nil {
					return err
				}
				if isReserved {
					return ErrLoginEmailReserved
				}
			}
			if existingUser != nil {
				if _, err := s.verifySessionUser(ctx, conn, session); err != nil {
					return err
				}
			}
			if isRegistration {
				existingCredential, err := conn.Credential().Get(ctx, credential.Id)
				if err != nil {
					return err
				}
				if existingCredential != nil {
					return ErrPasskeyAlreadyExists
				}
			} else {
				credential, err = s.verifyAssertion(ctx, conn, *params.Assertion, session, now)
				if err != nil {
					return err
				}
			}
		}
		return ports.ErrTransactionOutOfRetries
	})
	return result, err
}

func (s *LoginService) verifyAssertion(ctx context.Context, conn ports.DbConnection, assertion PasskeyAssertion, session *entities.AuthorizationSession, now time.Time) (*entities.Credential, error) {
	credential, err := s.verifier.verifyAssertion(ctx, conn, assertion, *assertion.UserId, session.AuthenticatorChallenge, now)
	if reason := passkeyRejectionReason(err); reason != "" {
		_, recordErr := conn.Transact(ctx, func(tx ports.Transaction) {
			recordSecurityEvent(ctx, tx, s.random, entities.SecurityEvent{
				UserId:       *assertion.UserId,
				Type:         valueobjects.SecurityEventLoginRejected,
				ClientId:     &session.ClientId,
				CredentialId: assertion.CredentialId,
				Reason:       reason,
				CreatedAt:    now,
			})
		})
		if recordErr != nil {
			// an error even if the client has left, because the security log is incomplete
			slog.ErrorContext(ctx, "recording a rejected passkey failed", "error", recordErr)
		}
	}
	return credential, err
}

func (s *LoginService) verifySessionUser(ctx context.Context, conn ports.DbConnection, session *entities.AuthorizationSession) (*entities.User, error) {
	user, err := conn.User().Get(ctx, *session.UserId)
	if user == nil || err != nil {
		return nil, err
	}
	if utils.NormalizeEmail(user.Email) != utils.NormalizeEmail(*session.Email) {
		return nil, ErrLoginEmailChanged
	}
	if user.IsUndoneSince(session.CreatedAt) {
		return nil, ErrLoginAccountUndone
	}
	return user, nil
}

// the sign-in is already saved, so it must succeed even if the passkeys can't be read
func (s *LoginService) acceptedPasskeys(ctx context.Context, conn ports.DbConnection, userId valueobjects.UserId) *AcceptedPasskeys {
	user, err := conn.User().Get(ctx, userId)
	if err != nil {
		utils.LogError(ctx, "reading the user for password managers failed", "error", err)
		return nil
	}
	credentialIds, err := conn.Credential().ListIdsByUser(ctx, userId)
	if err != nil {
		utils.LogError(ctx, "reading passkeys for password managers failed", "error", err)
		return nil
	}
	if user == nil || len(credentialIds) == 0 {
		return nil
	}
	return &AcceptedPasskeys{user.Id, user.Email, credentialIds}
}
