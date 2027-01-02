package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"crypto/sha256"
	"testing"
)

func (e *testEnv) clientService() *ClientService {
	return NewClientService(e.db, e.random, e.clock)
}

func (e *testEnv) checkSecrets(id valueobjects.ClientId, want map[string]bool) {
	e.t.Helper()
	for secret, isValid := range want {
		err := e.db.Connect(e.t.Context(), func(conn ports.DbConnection) error {
			client, err := authenticateClient(e.t.Context(), conn, ClientCredentials{id, secret})
			if (client != nil) != isValid {
				e.t.Errorf("secret %q: got %+v, want valid: %v", secret, client, isValid)
			}
			return err
		})
		checkError(e.t, err, nil)
	}
}

func TestAddClient(t *testing.T) {
	e := newTestEnv(t)
	e.failWrites(1)
	credentials, err := e.clientService().Add(t.Context(), AddClientParams{"Mail", "https://mail.test/callback", []string{"https://mail.test"}})
	checkError(t, err, nil)
	checkEqual(t, "client", e.db.clients[credentials.ClientId], entities.Client{
		Id:            credentials.ClientId,
		Name:          "Mail",
		Audience:      []string{"https://mail.test"},
		HashedSecrets: []valueobjects.Sha256Hash{sha256.Sum256([]byte(credentials.Secret))},
		RedirectUri:   "https://mail.test/callback",
		CreatedAt:     testNow,
	})
	e.checkSecrets(credentials.ClientId, map[string]bool{credentials.Secret: true, testSecret: false, "": false})
	second, err := e.clientService().Add(t.Context(), AddClientParams{Name: "Mail"})
	checkError(t, err, nil)
	if second.ClientId == credentials.ClientId || second.Secret == credentials.Secret {
		t.Error("both clients have the same ID or secret")
	}
}

func TestChangeClientSecrets(t *testing.T) {
	e := newTestEnv(t)
	e.failWrites(1)
	second, err := e.clientService().RotateSecret(t.Context(), e.client.Id)
	checkError(t, err, nil)
	third, err := e.clientService().RotateSecret(t.Context(), e.client.Id)
	checkError(t, err, nil)
	e.checkSecrets(e.client.Id, map[string]bool{testSecret: true, second: true, third: true})

	e.failWrites(1)
	checkError(t, e.clientService().DropOldSecrets(t.Context(), e.client.Id), nil)
	e.checkSecrets(e.client.Id, map[string]bool{testSecret: false, second: false, third: true})
	checkError(t, e.clientService().DropOldSecrets(t.Context(), e.client.Id), nil)
	e.checkSecrets(e.client.Id, map[string]bool{third: true})
}

func TestClientErrors(t *testing.T) {
	actions := map[string]func(e *testEnv, id valueobjects.ClientId) error{
		"rotate": func(e *testEnv, id valueobjects.ClientId) error {
			_, err := e.clientService().RotateSecret(t.Context(), id)
			return err
		},
		"drop": func(e *testEnv, id valueobjects.ClientId) error {
			return e.clientService().DropOldSecrets(t.Context(), id)
		},
	}
	for name, action := range actions {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			checkError(t, action(e, valueobjects.ClientId{9}), ErrClientNotFound)
			accountPage := entities.Client{Id: valueobjects.ClientId{8}}
			e.db.clients[accountPage.Id] = accountPage
			checkError(t, action(e, accountPage.Id), ErrClientHasNoSecret)
			checkEqual(t, "account page", e.db.clients[accountPage.Id], accountPage)
			e.beforeWrite(func() { clear(e.db.clients) })
			checkError(t, action(e, e.client.Id), ErrClientNotFound)
			testBrokenDb(t, func(e *testEnv) func() error {
				return func() error { return action(e, e.client.Id) }
			})
		})
	}
	testBrokenDb(t, func(e *testEnv) func() error {
		return func() error {
			_, err := e.clientService().Add(t.Context(), AddClientParams{})
			return err
		}
	})
}
