package adapters

import (
	"bruger/ports"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

const (
	TokenAlgorithmEs256 = "ES256"
	TokenAlgorithmRs256 = "RS256"

	es256CoordinateSize = 32
)

var _ ports.TokenSigner = (*AwsKmsTokenSigner)(nil)

type TokenSigningKey struct {
	KeyId    string
	KmsKeyId string
}

// ParseTokenSigningKeys parses a list like "kid=kms-key-id,kid=kms-key-id".
func ParseTokenSigningKeys(list string) ([]TokenSigningKey, error) {
	var keys []TokenSigningKey
	for entry := range strings.SplitSeq(list, ",") {
		keyId, kmsKeyId, _ := strings.Cut(strings.TrimSpace(entry), "=")
		if keyId == "" || kmsKeyId == "" {
			return nil, fmt.Errorf("%q must be written as kid=kms-key-id", entry)
		}
		// an alias can be moved to another key, which would then sign with the same kid
		if strings.Contains(kmsKeyId, "alias/") {
			return nil, fmt.Errorf("%s: must be a key ID or key ARN, not an alias", keyId)
		}
		if slices.ContainsFunc(keys, func(key TokenSigningKey) bool { return key.KeyId == keyId }) {
			return nil, fmt.Errorf("%s is in the list twice", keyId)
		}
		keys = append(keys, TokenSigningKey{keyId, kmsKeyId})
	}
	return keys, nil
}

type TokenPublicKey struct {
	KeyId string
	Key   crypto.PublicKey
}

type AwsKmsTokenSigner struct {
	api              *kms.Client
	activeKey        TokenSigningKey
	algorithm        string
	signingAlgorithm types.SigningAlgorithmSpec
	publicKeys       []TokenPublicKey
}

func NewAwsKmsTokenSigner(ctx context.Context, api *kms.Client, keys []TokenSigningKey, activeKeyId, algorithm string) (*AwsKmsTokenSigner, error) {
	var signingAlgorithm types.SigningAlgorithmSpec
	switch algorithm {
	case TokenAlgorithmEs256:
		signingAlgorithm = types.SigningAlgorithmSpecEcdsaSha256
	case TokenAlgorithmRs256:
		signingAlgorithm = types.SigningAlgorithmSpecRsassaPkcs1V15Sha256
	default:
		return nil, fmt.Errorf("unsupported token algorithm %q", algorithm)
	}
	active := slices.IndexFunc(keys, func(key TokenSigningKey) bool { return key.KeyId == activeKeyId })
	if active < 0 {
		return nil, fmt.Errorf("active token signing key %s is not in the list of keys", activeKeyId)
	}
	publicKeys := make([]TokenPublicKey, 0, len(keys))
	for _, key := range keys {
		out, err := api.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(key.KmsKeyId)})
		if err != nil {
			return nil, fmt.Errorf("getting public key of %s: %w", key.KeyId, err)
		}
		publicKey, err := x509.ParsePKIXPublicKey(out.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("parsing public key of %s: %w", key.KeyId, err)
		}
		if !fitsAlgorithm(publicKey, algorithm) {
			return nil, fmt.Errorf("public key of %s does not fit %s", key.KeyId, algorithm)
		}
		publicKeys = append(publicKeys, TokenPublicKey{key.KeyId, publicKey})
	}
	return &AwsKmsTokenSigner{api, keys[active], algorithm, signingAlgorithm, publicKeys}, nil
}

func fitsAlgorithm(publicKey crypto.PublicKey, algorithm string) bool {
	switch key := publicKey.(type) {
	case *ecdsa.PublicKey:
		return algorithm == TokenAlgorithmEs256 && key.Curve == elliptic.P256()
	case *rsa.PublicKey:
		return algorithm == TokenAlgorithmRs256
	default:
		return false
	}
}

func (s *AwsKmsTokenSigner) Algorithm() string {
	return s.algorithm
}

func (s *AwsKmsTokenSigner) KeyId() string {
	return s.activeKey.KeyId
}

func (s *AwsKmsTokenSigner) PublicKeys() []TokenPublicKey {
	return s.publicKeys
}

func (s *AwsKmsTokenSigner) Sign(ctx context.Context, signingInput []byte) ([]byte, error) {
	digest := sha256.Sum256(signingInput)
	out, err := s.api.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(s.activeKey.KmsKeyId),
		Message:          digest[:],
		MessageType:      types.MessageTypeDigest,
		SigningAlgorithm: s.signingAlgorithm,
	})
	if err != nil {
		return nil, err
	}
	if s.algorithm == TokenAlgorithmEs256 {
		return es256SignatureFromDer(out.Signature)
	}
	return out.Signature, nil
}

func (s *AwsKmsTokenSigner) Verify(keyId string, signingInput, signature []byte) bool {
	i := slices.IndexFunc(s.publicKeys, func(key TokenPublicKey) bool { return key.KeyId == keyId })
	if i < 0 {
		return false
	}
	digest := sha256.Sum256(signingInput)
	switch key := s.publicKeys[i].Key.(type) {
	case *ecdsa.PublicKey:
		if len(signature) != 2*es256CoordinateSize {
			return false
		}
		r := new(big.Int).SetBytes(signature[:es256CoordinateSize])
		v := new(big.Int).SetBytes(signature[es256CoordinateSize:])
		return ecdsa.Verify(key, digest[:], r, v)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) == nil
	default:
		return false
	}
}

func es256SignatureFromDer(der []byte) ([]byte, error) {
	var signature struct {
		R, S *big.Int
	}
	rest, err := asn1.Unmarshal(der, &signature)
	if err != nil {
		return nil, fmt.Errorf("parsing ECDSA signature: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("trailing data after ECDSA signature")
	}
	if !fitsCoordinate(signature.R) || !fitsCoordinate(signature.S) {
		return nil, errors.New("ECDSA signature component out of range")
	}
	raw := make([]byte, 2*es256CoordinateSize)
	signature.R.FillBytes(raw[:es256CoordinateSize])
	signature.S.FillBytes(raw[es256CoordinateSize:])
	return raw, nil
}

func fitsCoordinate(n *big.Int) bool {
	return n.Sign() > 0 && n.BitLen() <= 8*es256CoordinateSize
}
