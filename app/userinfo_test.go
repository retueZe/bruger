package app

import (
	"bruger/domain/valueobjects"
	"strings"
	"testing"
	"time"
)

func (e *testEnv) userinfoService() *UserinfoService {
	return NewUserinfoService(e.db, e.clock, e.signer, testOrigin)
}

func TestUserinfo(t *testing.T) {
	e := newTestEnv(t)
	user := e.addUser("ann@bruger.test")
	tokens, err := e.tokenService().sign(t.Context(), e.client, user, "", testNow, testNow)
	checkError(t, err, nil)
	want := &Userinfo{jwtEncoding.EncodeToString(user.Id[:]), "ann@bruger.test", true}

	e.clock.now = testNow.Add(testLifetimes.AccessToken - time.Second)
	userinfo, err := e.userinfoService().Get(t.Context(), tokens.AccessToken)
	checkError(t, err, nil)
	checkEqual(t, "userinfo", userinfo, want)

	e.clock.now = testNow.Add(testLifetimes.AccessToken)
	_, err = e.userinfoService().Get(t.Context(), tokens.AccessToken)
	checkError(t, err, ErrUserinfoTokenExpired)

	e.clock.now = testNow
	delete(e.db.users, user.Id)
	_, err = e.userinfoService().Get(t.Context(), tokens.AccessToken)
	checkError(t, err, ErrUserinfoUserNotFound)

	testBrokenDb(t, func(e *testEnv) func() error {
		tokens, err := e.tokenService().sign(t.Context(), e.client, e.addUser("ann@bruger.test"), "", testNow, testNow)
		checkError(t, err, nil)
		return func() error {
			_, err := e.userinfoService().Get(t.Context(), tokens.AccessToken)
			return err
		}
	})
}

func TestUserinfoInvalidTokens(t *testing.T) {
	e := newTestEnv(t)
	user := e.addUser("ann@bruger.test")
	tokens, err := e.tokenService().sign(t.Context(), e.client, user, "", testNow, testNow)
	checkError(t, err, nil)
	segments := strings.Split(tokens.AccessToken, ".")

	sign := func(header jwtHeader, claims any) string {
		t.Helper()
		first, err := encodeJwtSegment(header)
		checkError(t, err, nil)
		second, err := encodeJwtSegment(claims)
		checkError(t, err, nil)
		signature, _ := e.signer.Sign(t.Context(), []byte(first+"."+second))
		return first + "." + second + "." + jwtEncoding.EncodeToString(signature)
	}
	var validClaims accessTokenClaims
	checkError(t, decodeJwtSegment(segments[1], &validClaims), nil)
	validHeader := jwtHeader{"TEST", "key", "at+jwt"}
	withClaims := func(change func(c *accessTokenClaims)) string {
		claims := validClaims
		change(&claims)
		return sign(validHeader, claims)
	}
	_, err = e.userinfoService().Get(t.Context(), withClaims(func(c *accessTokenClaims) {}))
	checkError(t, err, nil)

	tests := map[string]string{
		"empty":                "",
		"two segments":         segments[0] + "." + segments[1],
		"four segments":        tokens.AccessToken + ".",
		"ID token":             tokens.IdToken,
		"malformed header":     "{." + segments[1] + "." + segments[2],
		"another type":         sign(jwtHeader{"TEST", "key", "JWT"}, validClaims),
		"another algorithm":    sign(jwtHeader{"none", "key", "at+jwt"}, validClaims),
		"unknown key":          sign(jwtHeader{"TEST", "other", "at+jwt"}, validClaims),
		"no signature":         segments[0] + "." + segments[1] + ".",
		"malformed signature":  segments[0] + "." + segments[1] + ".!",
		"another signature":    segments[0] + "." + segments[1] + "." + strings.Split(tokens.IdToken, ".")[2],
		"claims of ID token":   segments[0] + "." + strings.Split(tokens.IdToken, ".")[1] + "." + segments[2],
		"claims aren't JSON":   sign(validHeader, "claims"),
		"another issuer":       withClaims(func(c *accessTokenClaims) { c.Issuer = "https://evil.test" }),
		"another audience":     withClaims(func(c *accessTokenClaims) { c.Audience = c.Audience[:1] }),
		"short subject":        withClaims(func(c *accessTokenClaims) { c.Subject = c.Subject[1:] }),
		"subject isn't Base64": withClaims(func(c *accessTokenClaims) { c.Subject = "!" + c.Subject[1:] }),
	}
	for name, token := range tests {
		t.Run(name, func(t *testing.T) {
			userinfo, err := e.userinfoService().Get(t.Context(), token)
			checkError(t, err, ErrUserinfoInvalidToken)
			if userinfo != nil {
				t.Errorf("got %+v", userinfo)
			}
		})
	}
}

func TestDecodeJwtBytes(t *testing.T) {
	id := valueobjects.UserId{1, 2, 3}
	var got valueobjects.UserId
	if !decodeJwtBytes(jwtEncoding.EncodeToString(id[:]), got[:]) || got != id {
		t.Errorf("got %v", got)
	}
	if decodeJwtBytes(jwtEncoding.EncodeToString(append(id[:], 4)), got[:]) {
		t.Error("accepted too many bytes")
	}
}
