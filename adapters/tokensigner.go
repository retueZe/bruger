package adapters

import (
	"bruger/ports"
	"context"
	"crypto/sha256"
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
}

func NewAwsKmsTokenSigner(api *kms.Client, keyId, jwkKeyId, algorithm string) (*AwsKmsTokenSigner, error) {
	var signingAlgorithm types.SigningAlgorithmSpec
	switch algorithm {
	case TokenAlgorithmEs256:
		signingAlgorithm = types.SigningAlgorithmSpecEcdsaSha256
	case TokenAlgorithmRs256:
		signingAlgorithm = types.SigningAlgorithmSpecRsassaPkcs1V15Sha256
	default:
		return nil, fmt.Errorf("unsupported token algorithm %q", algorithm)
	}
	return &AwsKmsTokenSigner{api, keyId, jwkKeyId, algorithm, signingAlgorithm}, nil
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
