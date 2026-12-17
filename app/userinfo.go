package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

var (
	ErrUserinfoInvalidToken = errors.New("userinfo service: invalid access token")
	ErrUserinfoTokenExpired = errors.New("userinfo service: access token expired")
	ErrUserinfoUserNotFound = errors.New("userinfo service: user not found")
)

type Userinfo struct {
	Subject       string
	Email         string
	EmailVerified bool
}

type UserinfoService struct {
	dbClient     ports.DbClient
	timeProvider ports.TimeProvider
	signer       ports.TokenSigner
	issuer       string
}

func NewUserinfoService(dbClient ports.DbClient, timeProvider ports.TimeProvider, signer ports.TokenSigner, issuer string) *UserinfoService {
	return &UserinfoService{dbClient, timeProvider, signer, issuer}
}

func (s *UserinfoService) Get(ctx context.Context, accessToken string) (*Userinfo, error) {
	claims, err := s.verifyAccessToken(accessToken)
	if err != nil {
		return nil, err
	}
	var userId valueobjects.UserId
	if !decodeJwtBytes(claims.Subject, userId[:]) {
		return nil, ErrUserinfoInvalidToken
	}
	var user *entities.User
	err = s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		var err error
		user, err = conn.User().Get(ctx, userId)
		return err
	})
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserinfoUserNotFound
	}
	return &Userinfo{
		Subject:       jwtEncoding.EncodeToString(user.Id[:]),
		Email:         user.Email,
		EmailVerified: true,
	}, nil
}

func (s *UserinfoService) verifyAccessToken(token string) (*accessTokenClaims, error) {
	header, err := encodeJwtSegment(jwtHeader{Algorithm: s.signer.Algorithm(), KeyId: s.signer.KeyId(), Type: accessTokenType})
	if err != nil {
		return nil, err
	}
	rest, ok := strings.CutPrefix(token, header+".")
	if !ok {
		return nil, ErrUserinfoInvalidToken
	}
	payload, encodedSignature, ok := strings.Cut(rest, ".")
	if !ok || strings.Contains(encodedSignature, ".") {
		return nil, ErrUserinfoInvalidToken
	}
	signature, err := jwtEncoding.DecodeString(encodedSignature)
	if err != nil || !s.signer.Verify([]byte(header+"."+payload), signature) {
		return nil, ErrUserinfoInvalidToken
	}
	rawClaims, err := jwtEncoding.DecodeString(payload)
	if err != nil {
		return nil, ErrUserinfoInvalidToken
	}
	var claims accessTokenClaims
	if err := json.Unmarshal(rawClaims, &claims); err != nil || claims.Issuer != s.issuer || !slices.Contains(claims.Audience, s.issuer) {
		return nil, ErrUserinfoInvalidToken
	}
	if s.timeProvider.Now().Unix() >= claims.Expires {
		return nil, ErrUserinfoTokenExpired
	}
	return &claims, nil
}

func decodeJwtBytes(s string, dst []byte) bool {
	if len(s) != jwtEncoding.EncodedLen(len(dst)) {
		return false
	}
	n, err := jwtEncoding.Decode(dst, []byte(s))
	return err == nil && n == len(dst)
}
