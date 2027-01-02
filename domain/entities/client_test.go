package entities

import (
	"bruger/domain/valueobjects"
	"crypto/sha256"
	"testing"
)

func TestClientHasSecret(t *testing.T) {
	client := Client{HashedSecrets: []valueobjects.Sha256Hash{sha256.Sum256([]byte("old")), sha256.Sum256([]byte("new"))}}
	for secret, want := range map[string]bool{"old": true, "new": true, "other": false, "": false} {
		if got := client.HasSecret(secret); got != want {
			t.Errorf("HasSecret(%q) = %v, want %v", secret, got, want)
		}
	}
	if (&Client{}).HasSecret("") {
		t.Error("a client without secrets accepts an empty one")
	}
}
