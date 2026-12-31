CREATE TABLE client (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 12),
    name TEXT NOT NULL,
    audience TEXT[] NOT NULL DEFAULT '{}',
    hashed_secrets BYTEA[] NOT NULL DEFAULT '{}',
    redirect_uri TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE "user" (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 12),
    email_mac BYTEA NOT NULL UNIQUE CHECK (octet_length(email_mac) = 32),
    encrypted_data BYTEA NOT NULL,
    encrypted_dek BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    undone_at TIMESTAMPTZ
);

CREATE TABLE credential (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) BETWEEN 1 AND 1023),
    user_id BYTEA NOT NULL REFERENCES "user" (id) ON DELETE CASCADE,
    method TEXT NOT NULL,
    public_key BYTEA NOT NULL,
    aaguid BYTEA NOT NULL CHECK (octet_length(aaguid) = 16),
    sign_count BIGINT NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
    backup_eligible BOOLEAN NOT NULL,
    backed_up BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ NOT NULL,
    restricted_until TIMESTAMPTZ
);

CREATE TABLE user_session (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 12),
    user_id BYTEA NOT NULL REFERENCES "user" (id) ON DELETE CASCADE,
    client_id BYTEA NOT NULL REFERENCES client (id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL REFERENCES credential (id) ON DELETE CASCADE,
    hashed_refresh_token BYTEA NOT NULL UNIQUE CHECK (octet_length(hashed_refresh_token) = 32),
    authenticated_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE authorization_code (
    hashed_value BYTEA PRIMARY KEY CHECK (octet_length(hashed_value) = 32),
    user_id BYTEA NOT NULL REFERENCES "user" (id) ON DELETE CASCADE,
    client_id BYTEA NOT NULL REFERENCES client (id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL REFERENCES credential (id) ON DELETE CASCADE,
    user_session_id BYTEA CHECK (octet_length(user_session_id) = 12),
    encrypted_data BYTEA NOT NULL,
    encrypted_dek BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE authorization_session (
    hashed_id BYTEA PRIMARY KEY CHECK (octet_length(hashed_id) = 32),
    encrypted_data BYTEA NOT NULL,
    encrypted_dek BYTEA NOT NULL,
    email_encrypted_data BYTEA,
    email_encrypted_dek BYTEA,
    user_id BYTEA CHECK (octet_length(user_id) = 12),
    hashed_email_code BYTEA CHECK (octet_length(hashed_email_code) = 32),
    email_code_activation_attempt_count SMALLINT NOT NULL DEFAULT 0 CHECK (email_code_activation_attempt_count >= 0),
    authenticator_challenge BYTEA NOT NULL CHECK (octet_length(authenticator_challenge) = 32),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    CHECK ((email_encrypted_data IS NULL) = (email_encrypted_dek IS NULL))
);

CREATE TABLE email_verification_window (
    hashed_recipient BYTEA NOT NULL CHECK (octet_length(hashed_recipient) = 32),
    window_seconds INTEGER NOT NULL CHECK (window_seconds > 0),
    window_start TIMESTAMPTZ NOT NULL,
    send_count SMALLINT NOT NULL CHECK (send_count >= 1),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (hashed_recipient, window_seconds, window_start)
);

CREATE TABLE account_session (
    hashed_id BYTEA PRIMARY KEY CHECK (octet_length(hashed_id) = 32),
    user_id BYTEA NOT NULL REFERENCES "user" (id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL REFERENCES credential (id) ON DELETE CASCADE,
    authenticator_challenge BYTEA NOT NULL CHECK (octet_length(authenticator_challenge) = 32),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE email_change (
    user_id BYTEA PRIMARY KEY REFERENCES "user" (id) ON DELETE CASCADE,
    hashed_code BYTEA NOT NULL UNIQUE CHECK (octet_length(hashed_code) = 32),
    encrypted_data BYTEA NOT NULL,
    encrypted_dek BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE account_undo (
    hashed_code BYTEA PRIMARY KEY CHECK (octet_length(hashed_code) = 32),
    user_id BYTEA NOT NULL REFERENCES "user" (id) ON DELETE CASCADE,
    email_mac BYTEA NOT NULL CHECK (octet_length(email_mac) = 32),
    encrypted_data BYTEA NOT NULL,
    encrypted_dek BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

-- cmd/partitions creates and drops its monthly partitions
CREATE TABLE security_event (
    user_id BYTEA NOT NULL REFERENCES "user" (id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL,
    id BYTEA NOT NULL CHECK (octet_length(id) = 12),
    type TEXT NOT NULL,
    client_id BYTEA REFERENCES client (id) ON DELETE SET NULL,
    credential_id BYTEA,
    encrypted_data BYTEA NOT NULL,
    encrypted_dek BYTEA NOT NULL,
    PRIMARY KEY ((user_id) HASH, created_at DESC, id DESC)
) PARTITION BY RANGE (created_at);

CREATE TABLE outbox_event (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 12),
    type TEXT NOT NULL,
    raw_data JSON, -- not JSONB because not processed in the DB
    encrypted_data BYTEA,
    encrypted_dek BYTEA,
    dead BOOLEAN NOT NULL DEFAULT false,
    attempt_count SMALLINT NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    fires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CHECK ((raw_data IS NULL) != (encrypted_data IS NULL)),
    CHECK ((encrypted_data IS NULL) = (encrypted_dek IS NULL))
);

CREATE UNIQUE INDEX authorization_session_hashed_email_code_key
    ON authorization_session (hashed_email_code)
    WHERE hashed_email_code IS NOT NULL;

CREATE INDEX credential_user_id_idx ON credential (user_id);

CREATE INDEX user_session_user_id_idx ON user_session (user_id);

CREATE INDEX user_session_credential_id_idx ON user_session (credential_id);

CREATE INDEX user_session_expires_at_idx ON user_session (expires_at ASC);

CREATE INDEX authorization_code_expires_at_idx ON authorization_code (expires_at ASC);

CREATE INDEX authorization_session_expires_at_idx ON authorization_session (expires_at ASC);

CREATE INDEX email_verification_window_expires_at_idx ON email_verification_window (expires_at ASC);

CREATE INDEX account_session_expires_at_idx ON account_session (expires_at ASC);

CREATE INDEX email_change_expires_at_idx ON email_change (expires_at ASC);

CREATE INDEX account_undo_user_id_idx ON account_undo (user_id);

CREATE INDEX account_undo_email_mac_idx ON account_undo (email_mac);

CREATE INDEX account_undo_expires_at_idx ON account_undo (expires_at ASC);

CREATE INDEX outbox_event_dead_fires_at_idx ON outbox_event (dead, fires_at ASC);
