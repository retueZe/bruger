package ports

import (
	"context"
	"errors"
)

var ErrInvalidCiphertext = errors.New("invalid ciphertext")

type KmsClient interface {
	GenerateDek(ctx context.Context) (dek []byte, encryptedDek []byte, err error)
	Decrypt(ctx context.Context, encryptedDek []byte) (dek []byte, err error)
	GenerateMac(ctx context.Context, message []byte) (mac []byte, err error)
}
