package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"
)

var errTestSigner = errors.New("KMS is down")

var testLifetimes = TokenLifetimes{
	AccessToken:      10 * time.Minute,
	IdToken:          20 * time.Minute,
	RefreshTokenIdle: 7 * 24 * time.Hour,
	SessionMax:       30 * 24 * time.Hour,
}

func (e *testEnv) tokenService() *TokenService {
	return NewTokenService(e.db, e.random, e.clock, e.signer, e.telemetry, testOrigin, testLifetimes)
}

func (e *testEnv) exchange(code valueobjects.RandomToken) (*TokenSet, error) {
	return e.tokenService().ExchangeCode(e.t.Context(), ExchangeCodeParams{e.credentials(), &code, e.client.RedirectUri, testCodeVerifier})
}

func (e *testEnv) refresh(refreshToken valueobjects.RandomToken) (*TokenSet, error) {
	return e.tokenService().Refresh(e.t.Context(), RefreshParams{e.credentials(), &refreshToken})
}

func checkJwt[T any](e *testEnv, token string, typ string, want T) {
	e.t.Helper()
	segments := strings.Split(token, ".")
	if len(segments) != 3 {
		e.t.Fatalf("got %d segments", len(segments))
	}
	var header jwtHeader
	checkError(e.t, decodeJwtSegment(segments[0], &header), nil)
	checkEqual(e.t, "header", header, jwtHeader{"TEST", "key", typ})
	var claims T
	checkError(e.t, decodeJwtSegment(segments[1], &claims), nil)
	checkEqual(e.t, "claims", claims, want)
	signature, err := jwtEncoding.DecodeString(segments[2])
	checkError(e.t, err, nil)
	if !e.signer.Verify("key", []byte(segments[0]+"."+segments[1]), signature) {
		e.t.Error("the signature is invalid")
	}
}

func (e *testEnv) checkTokens(tokens *TokenSet, user *entities.User, nonce string, authTime time.Time) {
	e.t.Helper()
	subject, clientId := jwtEncoding.EncodeToString(user.Id[:]), jwtEncoding.EncodeToString(e.client.Id[:])
	var access accessTokenClaims
	checkError(e.t, decodeJwtSegment(strings.Split(tokens.AccessToken, ".")[1], &access), nil)
	if access.Id == "" {
		e.t.Error("the access token has no ID")
	}
	checkJwt(e, tokens.AccessToken, "at+jwt", accessTokenClaims{
		Issuer:   testOrigin,
		Subject:  subject,
		Audience: []string{"https://api.test", testOrigin},
		ClientId: clientId,
		IssuedAt: e.clock.now.Unix(),
		Expires:  e.clock.now.Add(testLifetimes.AccessToken).Unix(),
		Id:       access.Id,
	})
	checkJwt(e, tokens.IdToken, "JWT", idTokenClaims{
		Issuer:        testOrigin,
		Subject:       subject,
		Audience:      clientId,
		IssuedAt:      e.clock.now.Unix(),
		Expires:       e.clock.now.Add(testLifetimes.IdToken).Unix(),
		Nonce:         nonce,
		AuthTime:      authTime.Unix(),
		Email:         user.Email,
		EmailVerified: true,
	})
	checkEqual(e.t, "expires in", tokens.ExpiresIn, testLifetimes.AccessToken)
}

func TestExchangeCode(t *testing.T) {
	e := newTestEnv(t)
	user := e.addUser("ann@bruger.test")
	passkey := e.addPasskey(user)
	value, code := e.addAuthorizationCode(passkey, e.client.Id)
	e.clock.now = testNow.Add(time.Minute)
	e.failWrites(1)
	tokens, err := e.exchange(value)
	checkError(t, err, nil)
	e.checkTokens(tokens, user, "nonce", testNow)
	sessionId := e.db.codes[code.HashedValue].UserSessionId
	if sessionId == nil {
		t.Fatal("the code can be used again")
	}
	checkEqual(t, "sessions", e.db.userSessions, map[valueobjects.UserSessionId]entities.UserSession{*sessionId: {
		Id:                 *sessionId,
		UserId:             user.Id,
		ClientId:           e.client.Id,
		CredentialId:       passkey.id,
		HashedRefreshToken: sha256.Sum256(tokens.RefreshToken[:]),
		AuthenticatedAt:    testNow,
		CreatedAt:          e.clock.now,
		ExpiresAt:          e.clock.now.Add(testLifetimes.RefreshTokenIdle),
	}})
	checkEqual(t, "events", e.db.events, []entities.SecurityEvent{{
		Id:           e.db.events[0].Id,
		UserId:       user.Id,
		Type:         valueobjects.SecurityEventSessionCreated,
		ClientId:     &e.client.Id,
		CredentialId: passkey.id,
		CreatedAt:    e.clock.now,
	}})
	checkEqual(t, "telemetry", e.telemetry.calls, []string{"TokensIssued[authorization_code key]"})

	value, _ = e.addAuthorizationCode(passkey, e.client.Id)
	_, err = e.exchange(value)
	checkError(t, err, nil)
	checkEqual(t, "sessions after a second sign-in", len(e.db.userSessions), 2)
}

func TestExchangeCodeErrors(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(e *testEnv, code *entities.AuthorizationCode, p *ExchangeCodeParams)
		want    error
	}{
		{"unknown client", func(e *testEnv, code *entities.AuthorizationCode, p *ExchangeCodeParams) {
			p.Client.ClientId[0]++
		}, ErrTokenInvalidClient},
		{"wrong secret", func(e *testEnv, code *entities.AuthorizationCode, p *ExchangeCodeParams) {
			p.Client.Secret = "other"
		}, ErrTokenInvalidClient},
		{"malformed code", func(e *testEnv, code *entities.AuthorizationCode, p *ExchangeCodeParams) {
			p.Code = nil
		}, ErrTokenCodeNotFound},
		{"unknown code", func(e *testEnv, code *entities.AuthorizationCode, p *ExchangeCodeParams) {
			p.Code = &valueobjects.RandomToken{}
		}, ErrTokenCodeNotFound},
		{"code of another client", func(e *testEnv, code *entities.AuthorizationCode, p *ExchangeCodeParams) {
			p.Client.ClientId = e.addClient("Mail").Id
		}, ErrTokenCodeNotFound},
		{"expired code", func(e *testEnv, code *entities.AuthorizationCode, p *ExchangeCodeParams) {
			e.clock.now = code.ExpiresAt.Add(1)
		}, ErrTokenCodeExpired},
		{"another redirect URI", func(e *testEnv, code *entities.AuthorizationCode, p *ExchangeCodeParams) {
			p.RedirectUri += "/"
		}, ErrTokenRedirectUriMismatch},
		{"another code verifier", func(e *testEnv, code *entities.AuthorizationCode, p *ExchangeCodeParams) {
			p.CodeVerifier = strings.Repeat("w", 43)
		}, ErrTokenCodeVerifierMismatch},
		{"deleted user", func(e *testEnv, code *entities.AuthorizationCode, p *ExchangeCodeParams) {
			delete(e.db.users, code.UserId)
		}, ErrTokenUserNotFound},
		{"signing the access token fails", func(e *testEnv, code *entities.AuthorizationCode, p *ExchangeCodeParams) {
			e.signer.errs = []error{errTestSigner}
		}, errTestSigner},
		{"signing the ID token fails", func(e *testEnv, code *entities.AuthorizationCode, p *ExchangeCodeParams) {
			e.signer.errs = []error{nil, errTestSigner}
		}, errTestSigner},
		{"passkey deleted in the meantime", func(e *testEnv, code *entities.AuthorizationCode, p *ExchangeCodeParams) {
			e.beforeWrite(func() {
				e.db.deleteCredentials(func(c entities.Credential) bool { return true })
			})
		}, ErrTokenCodeNotFound},
		{"too many conflicts", func(e *testEnv, code *entities.AuthorizationCode, p *ExchangeCodeParams) {
			e.failWrites(5)
		}, ports.ErrTransactionOutOfRetries},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			value, code := e.addAuthorizationCode(e.addPasskey(e.addUser("ann@bruger.test")), e.client.Id)
			params := ExchangeCodeParams{e.credentials(), &value, e.client.RedirectUri, testCodeVerifier}
			tt.prepare(e, code, &params)
			tokens, err := e.tokenService().ExchangeCode(t.Context(), params)
			checkError(t, err, tt.want)
			if tokens != nil || len(e.db.userSessions) > 0 || len(e.db.events) > 0 || len(e.telemetry.calls) > 0 {
				t.Errorf("got %+v, %+v, %+v, %v", tokens, e.db.userSessions, e.db.events, e.telemetry.calls)
			}
		})
	}
	testBrokenDb(t, func(e *testEnv) func() error {
		value, _ := e.addAuthorizationCode(e.addPasskey(e.addUser("ann@bruger.test")), e.client.Id)
		e.failWrites(1)
		return func() error {
			_, err := e.exchange(value)
			return err
		}
	})
}

func TestCodeReplay(t *testing.T) {
	wantTelemetry := []string{"TokensIssued[authorization_code key]", "CodeReplayed[]"}
	check := func(t *testing.T, e *testEnv, tokens *TokenSet, err error) {
		t.Helper()
		checkError(t, err, ErrTokenCodeRedeemed)
		if tokens != nil || len(e.db.userSessions) != 0 {
			t.Errorf("got tokens %+v, sessions %+v, want none", tokens, e.db.userSessions)
		}
		checkEqual(t, "events", e.eventTypes(), []valueobjects.SecurityEventType{
			valueobjects.SecurityEventSessionCreated, valueobjects.SecurityEventTokenCodeReplayed,
		})
		checkEqual(t, "telemetry", e.telemetry.calls, wantTelemetry)
	}

	t.Run("later", func(t *testing.T) {
		e := newTestEnv(t)
		value, _ := e.addAuthorizationCode(e.addPasskey(e.addUser("ann@bruger.test")), e.client.Id)
		_, err := e.exchange(value)
		checkError(t, err, nil)
		e.clock.now = testNow.Add(time.Hour) // expired codes are replays too
		tokens, err := e.exchange(value)
		check(t, e, tokens, err)

		// the session is already gone, so there is nothing to record
		_, err = e.exchange(value)
		checkError(t, err, ErrTokenCodeRedeemed)
		checkEqual(t, "events", len(e.db.events), 2)
	})
	t.Run("at once", func(t *testing.T) {
		e := newTestEnv(t)
		value, _ := e.addAuthorizationCode(e.addPasskey(e.addUser("ann@bruger.test")), e.client.Id)
		e.beforeWrite(func() {
			_, err := e.exchange(value)
			checkError(t, err, nil)
		})
		tokens, err := e.exchange(value)
		check(t, e, tokens, err)
	})
	t.Run("session can't be revoked", func(t *testing.T) {
		e := newTestEnv(t)
		value, _ := e.addAuthorizationCode(e.addPasskey(e.addUser("ann@bruger.test")), e.client.Id)
		_, err := e.exchange(value)
		checkError(t, err, nil)
		e.failWrites(5)
		_, err = e.exchange(value)
		checkError(t, err, ports.ErrTransactionOutOfRetries)
	})
}

func TestRefresh(t *testing.T) {
	e := newTestEnv(t)
	user := e.addUser("ann@bruger.test")
	refreshToken, session := e.addUserSession(e.addPasskey(user))
	e.clock.now = testNow.Add(time.Minute)
	e.updateUser(user.Id, func(u *entities.User) { u.Email = "new@bruger.test" })
	user.Email = "new@bruger.test"
	tokens, err := e.refresh(refreshToken)
	checkError(t, err, nil)
	e.checkTokens(tokens, user, "", testNow)
	want := *session
	want.HashedRefreshToken = sha256.Sum256(tokens.RefreshToken[:])
	want.ExpiresAt = e.clock.now.Add(testLifetimes.RefreshTokenIdle)
	checkEqual(t, "session", e.db.userSessions[session.Id], want)
	checkEqual(t, "telemetry", e.telemetry.calls, []string{"TokensIssued[refresh_token key]"})

	_, err = e.refresh(refreshToken)
	checkError(t, err, ErrTokenSessionNotFound)
}

func TestSessionEndsAfterItsLongestLifetime(t *testing.T) {
	e := newTestEnv(t)
	refreshToken, session := e.addUserSession(e.addPasskey(e.addUser("ann@bruger.test")))
	end := testNow.Add(testLifetimes.SessionMax)
	e.clock.now = end.Add(-time.Hour)
	session.ExpiresAt = e.clock.now
	e.db.userSessions[session.Id] = *session
	tokens, err := e.refresh(refreshToken)
	checkError(t, err, nil)
	checkEqual(t, "expires at", e.db.userSessions[session.Id].ExpiresAt, end)
	e.clock.now = end.Add(1)
	_, err = e.refresh(tokens.RefreshToken)
	checkError(t, err, ErrTokenSessionExpired)
}

func TestRefreshErrors(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(e *testEnv, session *entities.UserSession, p *RefreshParams)
		want    error
	}{
		{"wrong secret", func(e *testEnv, session *entities.UserSession, p *RefreshParams) {
			p.Client.Secret = "other"
		}, ErrTokenInvalidClient},
		{"malformed token", func(e *testEnv, session *entities.UserSession, p *RefreshParams) {
			p.RefreshToken = nil
		}, ErrTokenSessionNotFound},
		{"unknown token", func(e *testEnv, session *entities.UserSession, p *RefreshParams) {
			p.RefreshToken = &valueobjects.RandomToken{}
		}, ErrTokenSessionNotFound},
		{"token of another client", func(e *testEnv, session *entities.UserSession, p *RefreshParams) {
			p.Client.ClientId = e.addClient("Mail").Id
		}, ErrTokenSessionNotFound},
		{"expired", func(e *testEnv, session *entities.UserSession, p *RefreshParams) {
			e.clock.now = session.ExpiresAt.Add(1)
		}, ErrTokenSessionExpired},
		{"deleted user", func(e *testEnv, session *entities.UserSession, p *RefreshParams) {
			delete(e.db.users, session.UserId)
		}, ErrTokenUserNotFound},
		{"signing fails", func(e *testEnv, session *entities.UserSession, p *RefreshParams) {
			e.signer.errs = []error{errTestSigner}
		}, errTestSigner},
		{"used twice at once", func(e *testEnv, session *entities.UserSession, p *RefreshParams) {
			e.beforeWrite(func() {
				session.HashedRefreshToken = valueobjects.Sha256Hash{1}
				e.db.userSessions[session.Id] = *session
			})
		}, ErrTokenSessionNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			refreshToken, session := e.addUserSession(e.addPasskey(e.addUser("ann@bruger.test")))
			params := RefreshParams{e.credentials(), &refreshToken}
			tt.prepare(e, session, &params)
			tokens, err := e.tokenService().Refresh(t.Context(), params)
			checkError(t, err, tt.want)
			if tokens != nil || len(e.telemetry.calls) > 0 {
				t.Errorf("got %+v, %v", tokens, e.telemetry.calls)
			}
			checkEqual(t, "session", e.db.userSessions[session.Id], *session)
		})
	}
	testBrokenDb(t, func(e *testEnv) func() error {
		refreshToken, _ := e.addUserSession(e.addPasskey(e.addUser("ann@bruger.test")))
		return func() error {
			_, err := e.refresh(refreshToken)
			return err
		}
	})
}

func TestAccessTokenAudience(t *testing.T) {
	tests := []struct{ audience, want []string }{
		{nil, []string{"issuer"}},
		{[]string{"api"}, []string{"api", "issuer"}},
		{[]string{"issuer", "api"}, []string{"issuer", "api"}},
	}
	for _, tt := range tests {
		checkEqual(t, "audience", accessTokenAudience(&entities.Client{Audience: tt.audience}, "issuer"), tt.want)
	}
}
