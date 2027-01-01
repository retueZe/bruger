package ports

import "time"

type LoginOutcome string

const (
	LoginSucceeded       LoginOutcome = "success"
	LoginRegistered      LoginOutcome = "registered"
	LoginPasskeyNotFound LoginOutcome = "credential_not_found"
	LoginPasskeyRejected LoginOutcome = "rejected"
	LoginPasskeyInvalid  LoginOutcome = "invalid"
	LoginSessionExpired  LoginOutcome = "session_expired"
	LoginRefused         LoginOutcome = "refused" // the email or the account doesn't allow it
	LoginFailed          LoginOutcome = "failed"  // our fault
)

type EmailOutcome string

const (
	EmailSent    EmailOutcome = "sent"
	EmailRetried EmailOutcome = "retried"
	EmailDropped EmailOutcome = "dropped"
	EmailDead    EmailOutcome = "dead"
)

type EmailRefusal string

const (
	EmailRefusedByBudget         EmailRefusal = "budget"
	EmailRefusedByRecipientLimit EmailRefusal = "recipient_limit"
)

type Telemetry interface {
	AuthorizeRequestFailed(code string)
	LoginFinished(outcome LoginOutcome)
	TokensIssued(grantType string, keyId string)
	TokenRequestFailed(code string)
	CodeReplayed()
	EmailRefused(reason EmailRefusal)
	EmailHandled(outcome EmailOutcome)
	OutboxMeasured(oldestDue time.Duration, deadCount int64)
	OutboxNotMeasured()
	FuturePartitionsCounted(count int)
	FuturePartitionsNotCounted()
}
