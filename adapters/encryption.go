package adapters

import (
	"bruger/ports"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"fmt"
)

const aes256KeySize = 32

var (
	errIncompleteEnvelope = errors.New("incomplete envelope")
	errKmsFailed          = errors.New("kms failed")
)

type envelope struct {
	encryptedData []byte
	encryptedDek  []byte
}

func (e envelope) isEmpty() bool {
	return e.encryptedData == nil && e.encryptedDek == nil
}

func sealEnvelope(ctx context.Context, kms ports.KmsClient, aad []byte, data any) (envelope, error) {
	plaintext, err := json.Marshal(data)
	if err != nil {
		return envelope{}, err
	}
	defer clear(plaintext)
	dek, encryptedDek, err := kms.GenerateDek(ctx)
	if err != nil {
		return envelope{}, fmt.Errorf("generating dek: %w", err)
	}
	defer clear(dek)
	aead, err := newAes256Gcm(dek)
	if err != nil {
		return envelope{}, err
	}
	return envelope{
		encryptedData: aead.Seal(nil, nil, plaintext, aad),
		encryptedDek:  encryptedDek,
	}, nil
}

func openEnvelope(ctx context.Context, kms ports.KmsClient, aad []byte, env envelope, data any) error {
	if env.encryptedData == nil || env.encryptedDek == nil {
		return errIncompleteEnvelope
	}
	dek, err := kms.Decrypt(ctx, env.encryptedDek)
	if errors.Is(err, ports.ErrInvalidCiphertext) {
		return fmt.Errorf("decrypting dek: %w", err)
	}
	if err != nil {
		return fmt.Errorf("decrypting dek: %w: %w", errKmsFailed, err)
	}
	defer clear(dek)
	aead, err := newAes256Gcm(dek)
	if err != nil {
		return err
	}
	plaintext, err := aead.Open(nil, nil, env.encryptedData, aad)
	if err != nil {
		return fmt.Errorf("decrypting data: %w", err)
	}
	defer clear(plaintext)
	return json.Unmarshal(plaintext, data)
}

func newAes256Gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != aes256KeySize {
		return nil, fmt.Errorf("key has %d bytes, want %d", len(key), aes256KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func associatedData(table, column string, key []byte) []byte {
	return append([]byte(table+"\x00"+column+"\x00"), key...)
}
