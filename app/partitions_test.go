package app

import (
	"bruger/ports"
	"testing"
	"time"
)

func month(year int, month time.Month) time.Time {
	return time.Date(year, month, 1, 0, 0, 0, 0, time.UTC)
}

func (e *testEnv) partitionService() *PartitionService {
	return NewPartitionService(e.db, e.clock)
}

func TestRequiredMonths(t *testing.T) {
	tests := []struct {
		name string
		now  time.Time
		want []time.Time
	}{
		{"start of a month", month(2027, 3), []time.Time{month(2027, 3), month(2027, 4), month(2027, 5), month(2027, 6)}},
		{"day that other months don't have", time.Date(2027, 1, 31, 23, 59, 59, 0, time.UTC), []time.Time{month(2027, 1), month(2027, 2), month(2027, 3), month(2027, 4)}},
		{"end of a year", time.Date(2027, 11, 30, 0, 0, 0, 0, time.UTC), []time.Time{month(2027, 11), month(2027, 12), month(2028, 1), month(2028, 2)}},
		{"already next month in UTC", time.Date(2027, 1, 31, 23, 0, 0, 0, time.FixedZone("", -7200)), []time.Time{month(2027, 2), month(2027, 3), month(2027, 4), month(2027, 5)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkEqual(t, "months", requiredMonths(tt.now), tt.want)
		})
	}
}

func TestPartitions(t *testing.T) {
	e := newTestEnv(t)
	result, err := e.partitionService().Run(t.Context())
	checkError(t, err, nil)
	all := []time.Time{month(2027, 1), month(2027, 2), month(2027, 3), month(2027, 4)}
	checkEqual(t, "first run", result, PartitionResult{Created: all, FutureCount: 3})
	checkEqual(t, "months", e.db.months, all)

	result, err = e.partitionService().Run(t.Context())
	checkError(t, err, nil)
	checkEqual(t, "second run", result, PartitionResult{FutureCount: 3})

	// the events of January must be kept for 90 days after its end
	end := month(2027, 2).Add(SecurityEventRetention)
	e.clock.now = end.Add(-1)
	e.failWrites(4)
	result, err = e.partitionService().Run(t.Context())
	checkError(t, err, nil)
	checkEqual(t, "before the end of January's retention", result, PartitionResult{
		Created: []time.Time{month(2027, 5), month(2027, 6), month(2027, 7), month(2027, 8)}, FutureCount: 3,
	})

	e.clock.now = end
	e.failWrites(4)
	result, err = e.partitionService().Run(t.Context())
	checkError(t, err, nil)
	checkEqual(t, "after it", result, PartitionResult{Dropped: []time.Time{month(2027, 1)}, FutureCount: 3})
	checkEqual(t, "January exists", containsMonth(e.db.months, month(2027, 1)), false)
}

func TestPartitionErrors(t *testing.T) {
	t.Run("detached table has the name", func(t *testing.T) {
		e := newTestEnv(t)
		e.db.detachedMonths = []time.Time{month(2027, 3)}
		result, err := e.partitionService().Run(t.Context())
		checkError(t, err, ErrPartitionMissing)
		checkEqual(t, "future partitions", result.FutureCount, 2)
	})
	t.Run("too many conflicts", func(t *testing.T) {
		e := newTestEnv(t)
		e.failWrites(5)
		_, err := e.partitionService().Run(t.Context())
		checkError(t, err, ports.ErrTransactionOutOfRetries)
	})
	testEachBrokenCall(t, func(e *testEnv) func() error {
		e.db.months = []time.Time{month(2026, 1)}
		return func() error {
			_, err := e.partitionService().Run(t.Context())
			return err
		}
	}, func(e *testEnv, broken string, err error) error {
		checkError(t, err, errFakeDb)
		return nil
	})
}

func TestCheckCurrentMonth(t *testing.T) {
	e := newTestEnv(t)
	checkError(t, e.partitionService().CheckCurrentMonth(t.Context()), ErrPartitionMissing)
	e.db.months = []time.Time{month(2026, 12), month(2027, 2)}
	checkError(t, e.partitionService().CheckCurrentMonth(t.Context()), ErrPartitionMissing)
	e.db.months = []time.Time{month(2027, 1)}
	checkError(t, e.partitionService().CheckCurrentMonth(t.Context()), nil)
	testBrokenDb(t, func(e *testEnv) func() error {
		e.db.months = []time.Time{month(2027, 1)}
		return func() error { return e.partitionService().CheckCurrentMonth(t.Context()) }
	})
}
