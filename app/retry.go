package app

import (
	"bruger/ports"
	"errors"
)

func retryTransaction(attempt func() error) error {
	for range 5 {
		if err := attempt(); !errors.Is(err, ports.ErrTransactionFailed) {
			return err
		}
	}
	return ports.ErrTransactionOutOfRetries
}
