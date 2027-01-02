package app

import (
	"bruger/ports"
	"errors"
	"fmt"
	"testing"
)

func TestRetryTransaction(t *testing.T) {
	failed, other := fmt.Errorf("wrapped: %w", ports.ErrTransactionFailed), errors.New("other")
	tests := []struct {
		name      string
		results   []error
		want      error
		wantCount int
	}{
		{"saved", []error{nil}, nil, 1},
		{"saved after conflicts", []error{failed, failed, failed, failed, nil}, nil, 5},
		{"other errors aren't retried", []error{failed, other}, other, 2},
		{"too many conflicts", []error{failed, failed, failed, failed, failed, nil}, ports.ErrTransactionOutOfRetries, 5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			count := 0
			err := retryTransaction(func() error {
				count++
				return tt.results[count-1]
			})
			checkError(t, err, tt.want)
			checkEqual(t, "attempts", count, tt.wantCount)
		})
	}
}
