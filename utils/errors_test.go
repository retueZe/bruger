package utils

import (
	"errors"
	"fmt"
	"testing"
)

func TestIsAny(t *testing.T) {
	first, second, other := errors.New("first"), errors.New("second"), errors.New("other")
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"a target", second, true},
		{"a wrapped target", fmt.Errorf("failed: %w", first), true},
		{"another error", other, false},
		{"no error", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsAny(tt.err, first, second); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
