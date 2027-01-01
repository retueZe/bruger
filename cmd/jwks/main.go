package main

import (
	"bruger/adapters"
	"bruger/utils"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

const (
	objectKey    = "jwks"
	cacheControl = "public, max-age=300"
	runTimeout   = 30 * time.Second
)

func main() {
	utils.InitLogging()
	os.Exit(run())
}

func run() int {
	s, err := loadSettings()
	if err != nil {
		slog.Error("loading settings failed", "error", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	if err := publish(ctx, s); err != nil {
		slog.Error("publishing the key set failed", "error", err)
		return 1
	}
	return 0
}

func publish(ctx context.Context, s settings) error {
	awsConfig, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return fmt.Errorf("loading AWS configuration: %w", err)
	}
	// also fails if the active key is not in the list, so that a key still in use is not taken out of the key set
	signer, err := adapters.NewAwsKmsTokenSigner(ctx, kms.NewFromConfig(awsConfig), s.tokenSigningKeys, s.tokenActiveKeyId, s.tokenSigningAlgorithm)
	if err != nil {
		return err
	}
	var set jwkSet
	var keyIds []string
	for _, publicKey := range signer.PublicKeys() {
		key, err := newJwk(publicKey.Key)
		if err != nil {
			return fmt.Errorf("encoding public key of %s: %w", publicKey.KeyId, err)
		}
		key.KeyId = publicKey.KeyId
		key.Algorithm = signer.Algorithm()
		key.Use = "sig"
		set.Keys = append(set.Keys, key)
		keyIds = append(keyIds, key.KeyId)
	}
	body, err := json.Marshal(set)
	if err != nil {
		return err
	}

	s3Api := s3.NewFromConfig(awsConfig, func(o *s3.Options) {
		// a custom endpoint such as LocalStack has no host name for each bucket
		o.UsePathStyle = o.BaseEndpoint != nil
	})
	_, err = s3Api.PutObject(ctx, &s3.PutObjectInput{
		Bucket:       aws.String(s.bucket),
		Key:          aws.String(objectKey),
		Body:         bytes.NewReader(body),
		ContentType:  aws.String("application/json"),
		CacheControl: aws.String(cacheControl),
	})
	if err != nil {
		return fmt.Errorf("uploading to %s: %w", s.bucket, err)
	}
	slog.Info("published the key set", "kids", keyIds, "active_kid", signer.KeyId())
	return nil
}

type jwkSet struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	KeyType   string `json:"kty"`
	KeyId     string `json:"kid"`
	Algorithm string `json:"alg"`
	Use       string `json:"use"`
	Curve     string `json:"crv,omitempty"`
	X         string `json:"x,omitempty"`
	Y         string `json:"y,omitempty"`
	Modulus   string `json:"n,omitempty"`
	Exponent  string `json:"e,omitempty"`
}

func newJwk(publicKey crypto.PublicKey) (jwk, error) {
	encode := base64.RawURLEncoding.EncodeToString
	switch key := publicKey.(type) {
	case *ecdsa.PublicKey:
		point, err := key.Bytes()
		if err != nil {
			return jwk{}, err
		}
		coordinates := point[1:] // the first byte says that the point is uncompressed
		size := len(coordinates) / 2
		return jwk{KeyType: "EC", Curve: key.Params().Name, X: encode(coordinates[:size]), Y: encode(coordinates[size:])}, nil
	case *rsa.PublicKey:
		return jwk{KeyType: "RSA", Modulus: encode(key.N.Bytes()), Exponent: encode(big.NewInt(int64(key.E)).Bytes())}, nil
	default:
		return jwk{}, fmt.Errorf("unsupported key type %T", publicKey)
	}
}

type settings struct {
	bucket                string
	tokenSigningKeys      []adapters.TokenSigningKey
	tokenActiveKeyId      string
	tokenSigningAlgorithm string
}

func loadSettings() (settings, error) {
	var missing []string
	required := func(name string) string {
		value := os.Getenv(name)
		if value == "" {
			missing = append(missing, name)
		}
		return value
	}
	s := settings{
		bucket:                required("BUCKET"),
		tokenActiveKeyId:      required("TOKEN_ACTIVE_KEY_ID"),
		tokenSigningAlgorithm: os.Getenv("TOKEN_SIGNING_ALGORITHM"),
	}
	tokenSigningKeys := required("TOKEN_SIGNING_KEYS")
	if len(missing) > 0 {
		return settings{}, fmt.Errorf("missing environment variables: %s", strings.Join(missing, ", "))
	}
	if s.tokenSigningAlgorithm == "" {
		s.tokenSigningAlgorithm = adapters.TokenAlgorithmEs256
	}
	var err error
	if s.tokenSigningKeys, err = adapters.ParseTokenSigningKeys(tokenSigningKeys); err != nil {
		return settings{}, fmt.Errorf("TOKEN_SIGNING_KEYS: %w", err)
	}
	return s, nil
}
