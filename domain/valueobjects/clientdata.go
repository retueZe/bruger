package valueobjects

import (
	"encoding/base64"
	"encoding/json"
)

type ClientDataType string

const (
	ClientDataTypeGet    ClientDataType = "webauthn.get"
	ClientDataTypeCreate ClientDataType = "webauthn.create"
)

type ClientData struct {
	Type        ClientDataType
	Challenge   []byte
	Origin      string
	CrossOrigin bool
}

func ParseClientData(raw []byte) (ClientData, error) {
	var data struct {
		Type        ClientDataType `json:"type"`
		Challenge   string         `json:"challenge"`
		Origin      string         `json:"origin"`
		CrossOrigin bool           `json:"crossOrigin"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return ClientData{}, err
	}
	challenge, err := base64.RawURLEncoding.Strict().DecodeString(data.Challenge)
	if err != nil {
		return ClientData{}, err
	}
	return ClientData{
		Type:        data.Type,
		Challenge:   challenge,
		Origin:      data.Origin,
		CrossOrigin: data.CrossOrigin,
	}, nil
}
