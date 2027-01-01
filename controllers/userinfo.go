package controllers

import (
	"bruger/app"
	"bruger/utils"
	"net/http"
)

type UserinfoController struct {
	service   *app.UserinfoService
	challenge string
}

func NewUserinfoController(service *app.UserinfoService, realm string) *UserinfoController {
	return &UserinfoController{service, bearerChallenge(realm)}
}

type userinfoResponse struct {
	Subject       string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}

func (c *UserinfoController) Post(w http.ResponseWriter, r *http.Request) {
	setTokenHeaders(w)

	accessToken, failure := readBearerToken(r)
	if failure != nil {
		writeBearerError(w, r, c.challenge, failure)
		return
	}
	userinfo, err := c.service.Get(r.Context(), accessToken)
	if err != nil {
		failure := userinfoFailure(err)
		logOAuthFailure(r, "userinfo", failure, err)
		writeBearerError(w, r, c.challenge, failure)
		return
	}
	writeJson(w, r, http.StatusOK, userinfoResponse{
		Subject:       userinfo.Subject,
		Email:         userinfo.Email,
		EmailVerified: userinfo.EmailVerified,
	})
}

func userinfoFailure(err error) *oauthError {
	if utils.IsAny(err, app.ErrUserinfoInvalidToken, app.ErrUserinfoTokenExpired, app.ErrUserinfoUserNotFound) {
		return invalidToken()
	}
	return serverError()
}
