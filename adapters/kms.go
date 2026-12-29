package adapters

import (
	"bruger/ports"
	"container/list"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

var _ ports.KmsClient = (*AwsKmsClient)(nil)

type kmsApi interface {
	GenerateDataKey(ctx context.Context, params *kms.GenerateDataKeyInput, optFns ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error)
	Decrypt(ctx context.Context, params *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error)
	GenerateMac(ctx context.Context, params *kms.GenerateMacInput, optFns ...func(*kms.Options)) (*kms.GenerateMacOutput, error)
}

type DekCacheLimits struct {
	MaxAge     time.Duration
	MaxUses    uint32
	MaxEntries int
}

type AwsKmsClient struct {
	api          kmsApi
	dataKeyId    string
	macKeyId     string
	timeProvider ports.TimeProvider
	limits       DekCacheLimits
	generating   chan struct{}

	mu      sync.Mutex
	current *currentDek
	entries map[string]*list.Element
	order   *list.List
}

type currentDek struct {
	dek          []byte
	encryptedDek []byte
	uses         uint32
	expiresAt    time.Time
}

type cachedDek struct {
	encryptedDek string
	dek          []byte
	expiresAt    time.Time
}

func NewAwsKmsClient(api *kms.Client, dataKeyId, macKeyId string, timeProvider ports.TimeProvider, limits DekCacheLimits) (*AwsKmsClient, error) {
	return newAwsKmsClient(api, dataKeyId, macKeyId, timeProvider, limits)
}

func newAwsKmsClient(api kmsApi, dataKeyId, macKeyId string, timeProvider ports.TimeProvider, limits DekCacheLimits) (*AwsKmsClient, error) {
	if limits.MaxAge <= 0 || limits.MaxUses == 0 || limits.MaxEntries <= 0 {
		return nil, errors.New("dek cache limits must be positive")
	}
	return &AwsKmsClient{
		api:          api,
		dataKeyId:    dataKeyId,
		macKeyId:     macKeyId,
		timeProvider: timeProvider,
		limits:       limits,
		generating:   make(chan struct{}, 1),
		entries:      map[string]*list.Element{},
		order:        list.New(),
	}, nil
}

func (c *AwsKmsClient) GenerateDek(ctx context.Context) ([]byte, []byte, error) {
	if dek, encryptedDek, ok := c.useCurrent(); ok {
		return dek, encryptedDek, nil
	}
	select {
	case c.generating <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	defer func() { <-c.generating }()
	if dek, encryptedDek, ok := c.useCurrent(); ok {
		return dek, encryptedDek, nil
	}

	out, err := c.api.GenerateDataKey(ctx, &kms.GenerateDataKeyInput{
		KeyId:   aws.String(c.dataKeyId),
		KeySpec: types.DataKeySpecAes256,
	})
	if err != nil {
		return nil, nil, err
	}
	defer clear(out.Plaintext)

	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.timeProvider.Now()
	c.storeLocked(out.CiphertextBlob, out.Plaintext, now)
	if c.current != nil {
		clear(c.current.dek)
	}
	c.current = &currentDek{
		dek:          slices.Clone(out.Plaintext),
		encryptedDek: slices.Clone(out.CiphertextBlob),
		uses:         1,
		expiresAt:    now.Add(c.limits.MaxAge),
	}
	return slices.Clone(c.current.dek), slices.Clone(c.current.encryptedDek), nil
}

func (c *AwsKmsClient) Decrypt(ctx context.Context, encryptedDek []byte) ([]byte, error) {
	if dek, ok := c.lookup(encryptedDek); ok {
		return dek, nil
	}
	out, err := c.api.Decrypt(ctx, &kms.DecryptInput{
		CiphertextBlob: encryptedDek,
		KeyId:          aws.String(c.dataKeyId),
	})
	if _, ok := errors.AsType[*types.InvalidCiphertextException](err); ok {
		return nil, fmt.Errorf("%w: %w", ports.ErrInvalidCiphertext, err)
	}
	if err != nil {
		return nil, err
	}
	defer clear(out.Plaintext)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.storeLocked(encryptedDek, out.Plaintext, c.timeProvider.Now())
	return slices.Clone(out.Plaintext), nil
}

func (c *AwsKmsClient) GenerateMac(ctx context.Context, message []byte) ([]byte, error) {
	out, err := c.api.GenerateMac(ctx, &kms.GenerateMacInput{
		KeyId:        aws.String(c.macKeyId),
		MacAlgorithm: types.MacAlgorithmSpecHmacSha256,
		Message:      message,
	})
	if err != nil {
		return nil, err
	}
	return out.Mac, nil
}

func (c *AwsKmsClient) useCurrent() ([]byte, []byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	current := c.current
	if current == nil || current.uses >= c.limits.MaxUses || !c.timeProvider.Now().Before(current.expiresAt) {
		return nil, nil, false
	}
	current.uses++
	return slices.Clone(current.dek), slices.Clone(current.encryptedDek), true
}

func (c *AwsKmsClient) lookup(encryptedDek []byte) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.timeProvider.Now()
	c.evictExpiredLocked(now)
	element, ok := c.entries[string(encryptedDek)]
	if !ok {
		return nil, false
	}
	entry := element.Value.(*cachedDek)
	if !now.Before(entry.expiresAt) {
		c.removeLocked(element)
		return nil, false
	}
	return slices.Clone(entry.dek), true
}

func (c *AwsKmsClient) storeLocked(encryptedDek, dek []byte, now time.Time) {
	c.evictExpiredLocked(now)
	if element, ok := c.entries[string(encryptedDek)]; ok {
		c.removeLocked(element)
	}
	entry := &cachedDek{
		encryptedDek: string(encryptedDek),
		dek:          slices.Clone(dek),
		expiresAt:    now.Add(c.limits.MaxAge),
	}
	c.entries[entry.encryptedDek] = c.order.PushFront(entry)
	for c.order.Len() > c.limits.MaxEntries {
		c.removeLocked(c.order.Back())
	}
}

func (c *AwsKmsClient) evictExpiredLocked(now time.Time) {
	for element := c.order.Back(); element != nil && !now.Before(element.Value.(*cachedDek).expiresAt); element = c.order.Back() {
		c.removeLocked(element)
	}
}

func (c *AwsKmsClient) removeLocked(element *list.Element) {
	entry := c.order.Remove(element).(*cachedDek)
	delete(c.entries, entry.encryptedDek)
	clear(entry.dek)
}
