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

type AwsKmsTokenSigner struct {
	api              *kms.Client
	keyId            string
	jwkKeyId         string
	algorithm        string
	signingAlgorithm types.SigningAlgorithmSpec
	publicKey        crypto.PublicKey
}

func NewAwsKmsTokenSigner(ctx context.Context, api *kms.Client, keyId, jwkKeyId, algorithm string) (*AwsKmsTokenSigner, error) {
	var signingAlgorithm types.SigningAlgorithmSpec
	switch algorithm {
	case TokenAlgorithmEs256:
		signingAlgorithm = types.SigningAlgorithmSpecEcdsaSha256
	case TokenAlgorithmRs256:
		signingAlgorithm = types.SigningAlgorithmSpecRsassaPkcs1V15Sha256
	default:
		return nil, fmt.Errorf("unsupported token algorithm %q", algorithm)
	}
	out, err := api.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(keyId)})
	if err != nil {
		return nil, fmt.Errorf("getting public key of %s: %w", keyId, err)
	}
	publicKey, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("parsing public key of %s: %w", keyId, err)
	}
	if !fitsAlgorithm(publicKey, algorithm) {
		return nil, fmt.Errorf("public key of %s does not fit %s", keyId, algorithm)
	}
	return &AwsKmsTokenSigner{api, keyId, jwkKeyId, algorithm, signingAlgorithm, publicKey}, nil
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
	return s.jwkKeyId
}

func (s *AwsKmsTokenSigner) Sign(ctx context.Context, signingInput []byte) ([]byte, error) {
	digest := sha256.Sum256(signingInput)
	out, err := s.api.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(s.keyId),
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

func (s *AwsKmsTokenSigner) Verify(signingInput, signature []byte) bool {
	digest := sha256.Sum256(signingInput)
	switch key := s.publicKey.(type) {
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
