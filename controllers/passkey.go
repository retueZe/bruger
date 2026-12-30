package controllers

import (
	"bruger/app"
	"bruger/components"
	"bruger/domain/valueobjects"
	"bruger/utils"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	unreadablePasskeyMessage = "Your passkey response couldn't be read. Please try again."
	unverifiedPasskeyMessage = "Your passkey couldn't be verified. Please try again."
	userNotVerifiedMessage   = "Your device didn't confirm it's you. Try again and unlock it with your PIN, fingerprint or face."

	// proxies limit the size of response headers, and a sign-in must not fail because of this one
	maxAcceptedPasskeysSize = 2 << 10
)

type acceptedPasskeys struct {
	RpId          string   `json:"rpId"`
	UserId        string   `json:"userId"`
	Name          string   `json:"name"`
	CredentialIds []string `json:"credentialIds"`
}

func newAcceptedPasskeys(rpId string, passkeys *app.AcceptedPasskeys) acceptedPasskeys {
	return acceptedPasskeys{
		RpId:          rpId,
		UserId:        base64Url.EncodeToString(passkeys.UserId[:]),
		Name:          passkeys.Email,
		CredentialIds: encodeCredentialIds(passkeys.CredentialIds),
	}
}

func setAcceptedPasskeysTrigger(w http.ResponseWriter, rpId string, passkeys *app.AcceptedPasskeys) error {
	if passkeys == nil {
		return nil
	}
	value, err := json.Marshal(map[string]acceptedPasskeys{"accepted-passkeys": newAcceptedPasskeys(rpId, passkeys)})
	if err != nil {
		return err
	}
	if header := asciiJson(string(value)); len(header) <= maxAcceptedPasskeysSize {
		w.Header().Set("HX-Trigger", header)
	}
	return nil
}

func asciiJson(value string) string {
	var b strings.Builder
	for _, r := range value {
		if r < 0x7f {
			b.WriteRune(r)
			continue
		}
		for _, unit := range utf16.Encode([]rune{r}) {
			b.WriteString(`\u`)
			hex := strconv.FormatUint(uint64(unit), 16)
			b.WriteString(strings.Repeat("0", 4-len(hex)) + hex)
		}
	}
	return b.String()
}

func encodeCredentialIds(ids [][]byte) []string {
	encoded := make([]string, len(ids))
	for i, id := range ids {
		encoded[i] = base64Url.EncodeToString(id)
	}
	return encoded
}

func passkeyAlgorithms() string {
	methods := valueobjects.PasskeyMethods()
	algorithms := make([]string, len(methods))
	for i, method := range methods {
		algorithms[i] = strconv.Itoa(method.CoseAlgorithm())
	}
	return strings.Join(algorithms, ",")
}

func renderPasskeyError(w http.ResponseWriter, r *http.Request, message string) {
	render(w, r, http.StatusUnprocessableEntity, components.PasskeyError(message))
}

func parseAssertion(form url.Values) (app.PasskeyAssertion, bool) {
	var a app.PasskeyAssertion
	var ok bool
	if a.CredentialId, ok = decodeField(form, "credential_id", true); !ok {
		return app.PasskeyAssertion{}, false
	}
	if a.ClientDataJson, ok = decodeField(form, "client_data_json", true); !ok {
		return app.PasskeyAssertion{}, false
	}
	if a.AuthenticatorData, ok = decodeField(form, "authenticator_data", true); !ok {
		return app.PasskeyAssertion{}, false
	}
	if a.Signature, ok = decodeField(form, "signature", false); !ok {
		return app.PasskeyAssertion{}, false
	}
	userHandle, ok := decodeField(form, "user_handle", false)
	if !ok {
		return app.PasskeyAssertion{}, false
	}
	if userHandle != nil {
		var userId valueobjects.UserId
		if len(userHandle) != len(userId) {
			return app.PasskeyAssertion{}, false
		}
		copy(userId[:], userHandle)
		a.UserId = &userId
	}
	return a, true
}

func parseRegistration(form url.Values, prefix string) (app.PasskeyRegistration, bool) {
	var p app.PasskeyRegistration
	var ok bool
	if p.CredentialId, ok = decodeField(form, prefix+"credential_id", true); !ok {
		return app.PasskeyRegistration{}, false
	}
	if p.ClientDataJson, ok = decodeField(form, prefix+"client_data_json", true); !ok {
		return app.PasskeyRegistration{}, false
	}
	if p.AuthenticatorData, ok = decodeField(form, prefix+"authenticator_data", true); !ok {
		return app.PasskeyRegistration{}, false
	}
	if p.PublicKey, ok = decodeField(form, prefix+"public_key", false); !ok {
		return app.PasskeyRegistration{}, false
	}
	rawAlgorithm, ok := single(form, prefix+"public_key_algorithm")
	if !ok {
		return app.PasskeyRegistration{}, false
	}
	if rawAlgorithm != "" {
		algorithm, err := strconv.Atoi(rawAlgorithm)
		if err != nil {
			return app.PasskeyRegistration{}, false
		}
		if method, ok := valueobjects.PasskeyMethodFromCoseAlgorithm(algorithm); ok {
			p.Method = &method
		}
	}
	return p, true
}

func decodeField(form url.Values, name string, required bool) ([]byte, bool) {
	value, ok := single(form, name)
	if !ok {
		return nil, false
	}
	if value == "" {
		return nil, !required
	}
	data, err := base64Url.DecodeString(value)
	return data, err == nil
}

func isUnverifiedPasskey(err error) bool {
	return utils.IsAny(err,
		app.ErrPasskeyMalformedClientData,
		app.ErrPasskeyMalformedAuthenticatorData,
		app.ErrPasskeyCeremonyMismatch,
		app.ErrPasskeyOriginMismatch,
		app.ErrPasskeyRpIdMismatch,
		app.ErrPasskeyInvalidSignature,
		app.ErrPasskeyIdMismatch,
		app.ErrPasskeyUnsupportedMethod,
		app.ErrPasskeyMethodMismatch,
	)
}
