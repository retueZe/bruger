package utils

import "testing"

func TestIsDisplayText(t *testing.T) {
	tests := []struct {
		name string
		text string
		want bool
	}{
		{"words", "My app", true},
		{"other alphabets", "Zażółć 日本語", true},
		{"empty", "", false},
		{"surrounding space", "My app ", false},
		{"only a space", " ", false},
		{"line break", "My\napp", false},
		{"terminal escape", "a\u009b31m", false},
		{"text direction override", "a\u202eb", false},
		{"not UTF-8", "a\xffb", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsDisplayText(tt.text); got != tt.want {
				t.Errorf("IsDisplayText(%q) = %v, want %v", tt.text, got, tt.want)
			}
		})
	}
}
