package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"crypto/sha256"
	"testing"
	"time"
)

func (e *testEnv) authorizeService() *AuthorizeService {
	return NewAuthorizeService(e.db, e.random, e.clock, 15*time.Minute)
}

func TestAuthorizePrologue(t *testing.T) {
	e := newTestEnv(t)
	tests := []struct {
		name   string
		params AuthorizePrologueParams
		want   error
	}{
		{"valid", AuthorizePrologueParams{e.client.Id, e.client.RedirectUri}, nil},
		{"unknown client", AuthorizePrologueParams{valueobjects.ClientId{9}, e.client.RedirectUri}, AuthorizeErrorUnauthorizedClient},
		{"another redirect URI", AuthorizePrologueParams{e.client.Id, e.client.RedirectUri + "/"}, AuthorizeErrorInvalidRequestUri},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, err := e.authorizeService().AuthorizePrologue(t.Context(), tt.params)
			checkError(t, err, tt.want)
			if tt.want == nil {
				checkEqual(t, "client", client, e.client)
			}
		})
	}
	testBrokenDb(t, func(e *testEnv) func() error {
		return func() error {
			_, err := e.authorizeService().AuthorizePrologue(t.Context(), AuthorizePrologueParams{e.client.Id, e.client.RedirectUri})
			return err
		}
	})
}

func TestAuthorizeBody(t *testing.T) {
	e := newTestEnv(t)
	params := AuthorizeBodyParams{e.client, "state", "nonce", valueobjects.Sha256Hash{1}}
	e.failWrites(1)
	id, challenge, err := e.authorizeService().AuthorizeBody(t.Context(), params)
	checkError(t, err, nil)
	hashedId := sha256.Sum256(id[:])
	checkEqual(t, "sessions", e.db.authorizationSessions, map[valueobjects.Sha256Hash]entities.AuthorizationSession{
		hashedId: {
			HashedId:               hashedId,
			ClientId:               e.client.Id,
			State:                  "state",
			Nonce:                  "nonce",
			CodeChallenge:          valueobjects.Sha256Hash{1},
			AuthenticatorChallenge: challenge,
			CreatedAt:              testNow,
			ExpiresAt:              testNow.Add(15 * time.Minute),
		},
	})

	secondId, secondChallenge, err := e.authorizeService().AuthorizeBody(t.Context(), params)
	checkError(t, err, nil)
	if secondId == id || secondChallenge == challenge {
		t.Error("both sessions have the same ID or challenge")
	}

	e.failWrites(5)
	_, _, err = e.authorizeService().AuthorizeBody(t.Context(), params)
	checkError(t, err, ports.ErrTransactionOutOfRetries)

	testBrokenDb(t, func(e *testEnv) func() error {
		return func() error {
			_, _, err := e.authorizeService().AuthorizeBody(t.Context(), AuthorizeBodyParams{Client: e.client})
			return err
		}
	})
}
