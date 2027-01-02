package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"context"
	"errors"
	"net/mail"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

var errTestEmail = errors.New("mailbox is full")

func (e *testEnv) runOutbox(client *fakeEmailClient, limit int, concurrencyLimit int) int64 {
	e.t.Helper()
	count, err := NewOutboxService(e.db, client, e.clock, e.telemetry, limit, concurrencyLimit).Run(e.t.Context())
	checkError(e.t, err, nil)
	return count
}

func (e *testEnv) addOutboxEmail(to string, firesAt time.Time) *entities.OutboxEvent {
	e.db.outbox = append(e.db.outbox, entities.OutboxEvent{
		Id:        e.random.GenerateId(),
		Data:      ports.SendEmailOutboxEventData{Message: ports.EmailMessage{To: mail.Address{Address: to}, SubjectLine: "Hello"}},
		FiresAt:   firesAt,
		CreatedAt: testNow,
	})
	return &e.db.outbox[len(e.db.outbox)-1]
}

func failingEmailClient() *fakeEmailClient {
	return &fakeEmailClient{send: func(ctx context.Context, message *ports.EmailMessage) error { return errTestEmail }}
}

func TestOutboxSendsDueEmails(t *testing.T) {
	e := newTestEnv(t)
	later := *e.addOutboxEmail("later@bruger.test", testNow.Add(1))
	due := *e.addOutboxEmail("ann@bruger.test", testNow)
	dead := *e.addOutboxEmail("dead@bruger.test", testNow)
	dead.IsDead = true
	e.db.outbox[2] = dead
	client := &fakeEmailClient{}
	checkEqual(t, "count", e.runOutbox(client, 10, 4), 1)
	checkEqual(t, "sent", client.sent, []ports.EmailMessage{{
		MessageId: &due.Id, To: mail.Address{Address: "ann@bruger.test"}, SubjectLine: "Hello",
	}})
	checkEqual(t, "outbox", e.db.outbox, []entities.OutboxEvent{later, dead})
	checkEqual(t, "telemetry", e.telemetry.calls, []string{"EmailHandled[sent]"})
	checkEqual(t, "count without due events", e.runOutbox(client, 10, 4), 0)
}

func TestOutboxSendsOldestEmailsFirst(t *testing.T) {
	e := newTestEnv(t)
	for i, to := range []string{"3@bruger.test", "1@bruger.test", "2@bruger.test"} {
		e.addOutboxEmail(to, testNow.Add(-time.Duration([]int{1, 3, 2}[i])*time.Minute))
	}
	client := &fakeEmailClient{}
	checkEqual(t, "count", e.runOutbox(client, 2, 1), 2)
	checkEqual(t, "first", client.sent[0].To.Address, "1@bruger.test")
	checkEqual(t, "second", client.sent[1].To.Address, "2@bruger.test")
	checkEqual(t, "left", len(e.db.outbox), 1)
}

func TestOutboxRetriesEmails(t *testing.T) {
	checkLogs := captureLogs(t)
	e := newTestEnv(t)
	e.addOutboxEmail("ann@bruger.test", testNow)
	for i, backoff := range []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 12 * time.Hour} {
		checkEqual(t, "count", e.runOutbox(failingEmailClient(), 10, 1), 1)
		event := e.db.outbox[0]
		checkEqual(t, "attempts", event.AttemptCount, uint8(i+1))
		checkEqual(t, "next attempt", event.FiresAt, e.clock.now.Add(backoff))
		checkEqual(t, "dead", event.IsDead, false)
		checkLogs("WARN outbox event will be retried: mailbox is full")
		e.clock.now = event.FiresAt
	}
	e.runOutbox(failingEmailClient(), 10, 1)
	checkLogs("ERROR outbox event is dead: mailbox is full")
	checkEqual(t, "dead", e.db.outbox[0].IsDead, true)
	checkEqual(t, "attempts", e.db.outbox[0].AttemptCount, 6)
	want := append(slices.Repeat([]string{"EmailHandled[retried]"}, 5), "EmailHandled[dead]")
	checkEqual(t, "telemetry", e.telemetry.calls, want)
}

func TestOutboxDropsExpiredEmails(t *testing.T) {
	tests := []struct {
		name      string
		client    *fakeEmailClient
		expiresIn time.Duration
		wantLeft  int
		want      string
		wantLogs  []string
	}{
		{"expired", &fakeEmailClient{}, 0, 0, "EmailHandled[dropped]", []string{"WARN outbox event is dropped: expired before it was sent"}},
		{"almost expired", &fakeEmailClient{}, 1, 0, "EmailHandled[sent]", nil},
		{"expires before the next attempt", failingEmailClient(), time.Minute, 0, "EmailHandled[dropped]", []string{"WARN outbox event is dropped: mailbox is full"}},
		{"expires after the next attempt", failingEmailClient(), time.Minute + 1, 1, "EmailHandled[retried]", []string{"WARN outbox event will be retried: mailbox is full"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkLogs := captureLogs(t)
			e := newTestEnv(t)
			event := e.addOutboxEmail("ann@bruger.test", testNow)
			expiresAt := testNow.Add(tt.expiresIn)
			event.Data = ports.SendEmailOutboxEventData{ExpiresAt: &expiresAt}
			checkEqual(t, "count", e.runOutbox(tt.client, 10, 1), 1)
			checkEqual(t, "left", len(e.db.outbox), tt.wantLeft)
			checkEqual(t, "telemetry", e.telemetry.calls, []string{tt.want})
			checkLogs(tt.wantLogs...)
		})
	}
}

func TestOutboxKeepsUnreadableEvents(t *testing.T) {
	checkLogs := captureLogs(t)
	e := newTestEnv(t)
	for _, data := range []entities.OutboxEventData{ports.InvalidOutboxEventData{Error: errors.New("malformed")}, "text"} {
		e.db.outbox = append(e.db.outbox, entities.OutboxEvent{Id: e.random.GenerateId(), Data: data, FiresAt: testNow})
	}
	checkEqual(t, "count", e.runOutbox(&fakeEmailClient{}, 10, 1), 2)
	for _, event := range e.db.outbox {
		checkEqual(t, "dead", event.IsDead, true)
	}
	checkLogs("ERROR outbox event is dead: malformed", "ERROR outbox event is dead: unknown outbox event data string")
	checkEqual(t, "telemetry", len(e.telemetry.calls), 0)
}

func TestOutboxSendsEmailsAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		for range 20 {
			e.addOutboxEmail("ann@bruger.test", testNow)
		}
		client := &fakeEmailClient{send: func(ctx context.Context, message *ports.EmailMessage) error {
			time.Sleep(time.Second)
			return nil
		}}
		start := time.Now()
		checkEqual(t, "count", e.runOutbox(client, 20, 4), 20)
		checkEqual(t, "duration with 4 at a time", time.Since(start), 5*time.Second)
		ids := map[valueobjects.RandomId]bool{}
		for _, message := range client.sent {
			ids[*message.MessageId] = true
		}
		checkEqual(t, "different emails", len(ids), 20)
	})
}

func TestOutboxDoesNotWaitForever(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv(t)
		e.addOutboxEmail("ann@bruger.test", testNow)
		client := &fakeEmailClient{send: func(ctx context.Context, message *ports.EmailMessage) error {
			<-ctx.Done()
			return ctx.Err()
		}}
		start := time.Now()
		e.runOutbox(client, 1, 1)
		checkEqual(t, "duration", time.Since(start), emailTimeout)
		checkEqual(t, "telemetry", e.telemetry.calls, []string{"EmailHandled[retried]"})
	})
}

func TestOutboxStopsWhenCancelled(t *testing.T) {
	e := newTestEnv(t)
	for range 50 {
		e.addOutboxEmail("ann@bruger.test", testNow)
	}
	ctx, cancel := context.WithCancel(t.Context())
	client := &fakeEmailClient{send: func(ctx context.Context, message *ports.EmailMessage) error {
		cancel()
		return ctx.Err() // the email that is being sent isn't interrupted
	}}
	count, err := NewOutboxService(e.db, client, e.clock, e.telemetry, 50, 1).Run(ctx)
	checkError(t, err, nil)
	checkEqual(t, "count", count, int64(len(client.sent)))
	if len(client.sent) == 0 || len(client.sent) == 50 {
		t.Errorf("sent %d emails of 50", len(client.sent))
	}
	checkEqual(t, "left", len(e.db.outbox), 50-len(client.sent))
	for _, event := range e.db.outbox {
		checkEqual(t, "attempts", event.AttemptCount, 0)
	}
}

func TestOutboxWithBrokenDb(t *testing.T) {
	for brokenCall, want := range []error{nil, errFakeDb, errFakeDb} {
		e := newTestEnv(t)
		e.addOutboxEmail("ann@bruger.test", testNow)
		e.db.brokenCall = brokenCall
		_, err := NewOutboxService(e.db, &fakeEmailClient{}, e.clock, e.telemetry, 1, 1).Run(t.Context())
		checkError(t, err, want)
	}
}
