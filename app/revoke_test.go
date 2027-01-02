package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"testing"
	"time"
)

func TestRevoke(t *testing.T) {
	tests := []struct {
		name        string
		prepare     func(e *testEnv, p *RevokeParams)
		want        error
		wantRevoked bool
	}{
		{"valid", func(e *testEnv, p *RevokeParams) {}, nil, true},
		{"after a conflict", func(e *testEnv, p *RevokeParams) { e.failWrites(1) }, nil, true},
		{"expired", func(e *testEnv, p *RevokeParams) { e.clock.now = testNow.Add(24 * time.Hour) }, nil, true},
		{"wrong secret", func(e *testEnv, p *RevokeParams) { p.Client.Secret = "other" }, ErrRevokeInvalidClient, false},
		{"access token", func(e *testEnv, p *RevokeParams) { p.IsAccessToken = true }, ErrRevokeUnsupportedTokenType, false},
		{"malformed token", func(e *testEnv, p *RevokeParams) { p.RefreshToken = nil }, nil, false},
		{"unknown token", func(e *testEnv, p *RevokeParams) { p.RefreshToken = &valueobjects.RandomToken{} }, nil, false},
		{"token of another client", func(e *testEnv, p *RevokeParams) { p.Client.ClientId = e.addClient("Mail").Id }, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			passkey := e.addPasskey(e.addUser("ann@bruger.test"))
			refreshToken, _ := e.addUserSession(passkey)
			_, other := e.addUserSession(passkey)
			params := RevokeParams{Client: e.credentials(), RefreshToken: &refreshToken}
			tt.prepare(e, &params)
			checkError(t, NewRevokeService(e.db, e.random, e.clock).Revoke(t.Context(), params), tt.want)
			if !tt.wantRevoked {
				checkEqual(t, "sessions", len(e.db.userSessions), 2)
				checkEqual(t, "events", len(e.db.events), 0)
				return
			}
			checkEqual(t, "sessions", e.db.userSessions, map[valueobjects.UserSessionId]entities.UserSession{other.Id: *other})
			checkEqual(t, "events", e.db.events, []entities.SecurityEvent{{
				Id:           e.db.events[0].Id,
				UserId:       passkey.userId,
				Type:         valueobjects.SecurityEventSessionRevoked,
				ClientId:     &e.client.Id,
				CredentialId: passkey.id,
				CreatedAt:    e.clock.now,
			}})
		})
	}
}

func TestRevokeTwiceAtOnce(t *testing.T) {
	e := newTestEnv(t)
	refreshToken, _ := e.addUserSession(e.addPasskey(e.addUser("ann@bruger.test")))
	params := RevokeParams{Client: e.credentials(), RefreshToken: &refreshToken}
	service := NewRevokeService(e.db, e.random, e.clock)
	e.beforeWrite(func() { checkError(t, service.Revoke(t.Context(), params), nil) })
	checkError(t, service.Revoke(t.Context(), params), nil)
	checkEqual(t, "events", len(e.db.events), 1)
}

func TestRevokeWithBrokenDb(t *testing.T) {
	testBrokenDb(t, func(e *testEnv) func() error {
		refreshToken, _ := e.addUserSession(e.addPasskey(e.addUser("ann@bruger.test")))
		return func() error {
			return NewRevokeService(e.db, e.random, e.clock).Revoke(t.Context(), RevokeParams{Client: e.credentials(), RefreshToken: &refreshToken})
		}
	})
}
