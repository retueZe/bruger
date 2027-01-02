package app

import (
	"bruger/domain/entities"
	"testing"
	"time"
)

func TestMonitor(t *testing.T) {
	january := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	dead := entities.OutboxEvent{IsDead: true, FiresAt: testNow.Add(-time.Hour)}
	tests := []struct {
		name   string
		outbox []entities.OutboxEvent
		months []time.Time
		want   []string
	}{
		{"nothing", nil, nil, []string{"OutboxMeasured[0s 0]", "FuturePartitionsCounted[0]"}},
		{
			"events due",
			[]entities.OutboxEvent{dead, {FiresAt: testNow.Add(-time.Second)}, {FiresAt: testNow.Add(-time.Minute)}, dead},
			[]time.Time{january.AddDate(0, -1, 0), january, january.AddDate(0, 1, 0), january.AddDate(0, 2, 0)},
			[]string{"OutboxMeasured[1m0s 2]", "FuturePartitionsCounted[2]"},
		},
		{
			"events planned",
			[]entities.OutboxEvent{{FiresAt: testNow.Add(time.Minute)}},
			[]time.Time{testNow},
			[]string{"OutboxMeasured[0s 0]", "FuturePartitionsCounted[0]"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.db.outbox, e.db.months = tt.outbox, tt.months
			checkError(t, NewMonitorService(e.db, e.clock, e.telemetry).Run(t.Context()), nil)
			checkEqual(t, "telemetry", e.telemetry.calls, tt.want)
		})
	}
}

func TestMonitorWithBrokenDb(t *testing.T) {
	outboxFailed := []string{"OutboxNotMeasured[]", "FuturePartitionsCounted[0]"}
	partitionsFailed := []string{"OutboxMeasured[0s 0]", "FuturePartitionsNotCounted[]"}
	wants := [][]string{outboxFailed, outboxFailed, outboxFailed, partitionsFailed, partitionsFailed}
	for i, want := range wants {
		e := newTestEnv(t)
		e.db.brokenCall = i + 1
		checkError(t, NewMonitorService(e.db, e.clock, e.telemetry).Run(t.Context()), errFakeDb)
		checkEqual(t, e.db.calls[i], e.telemetry.calls, want)
	}
}
