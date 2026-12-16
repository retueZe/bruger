package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"context"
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
