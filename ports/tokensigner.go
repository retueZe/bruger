package ports

import "context"

type TokenSigner interface {
	Algorithm() string
	KeyId() string
	Sign(ctx context.Context, signingInput []byte) ([]byte, error)
	Verify(signingInput, signature []byte) bool
}
