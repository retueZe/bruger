package valueobjects

type SecurityEventType string

const (
	SecurityEventAccountCreated       SecurityEventType = "account.created"
	SecurityEventAccountChangesUndone SecurityEventType = "account.changes_undone"
	SecurityEventPasskeysReset        SecurityEventType = "account.passkeys_reset"
	SecurityEventEmailChanged         SecurityEventType = "email.changed"
	SecurityEventPasskeyRegistered    SecurityEventType = "passkey.registered"
	SecurityEventPasskeyDeleted       SecurityEventType = "passkey.deleted"
	SecurityEventLoginSucceeded       SecurityEventType = "login.succeeded"
	SecurityEventLoginRejected        SecurityEventType = "login.rejected"
	SecurityEventSessionCreated       SecurityEventType = "session.created"
	SecurityEventSessionRevoked       SecurityEventType = "session.revoked"
	SecurityEventTokenCodeReplayed    SecurityEventType = "token.code_replayed"
)
