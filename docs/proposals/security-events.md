# Proposal: security event log

## Problem

The service keeps no record of security-relevant actions. After an incident we couldn't answer:

- When was this passkey registered, and from where?
- Was this account signed into from an unfamiliar device last week?
- Which sessions were revoked because an authorization code was replayed?

Users can't see their own account activity either. An account page with "recent activity" and notification emails ("a passkey was added to your account") both need a durable record. Logs (see [observability.md](observability.md)) are the wrong store for this: they are for operators, they get rotated, and they must not contain personal data.

## Goals

- **One row per security-relevant action,** written atomically with the action itself.
- **Queryable per user,** newest first, for the account page and for investigations.
- **Personal data encrypted,** with the same envelope encryption as the rest of the schema.
- **Cheap retention.** Rows are never updated, and they expire in bulk after a retention period without per-row deletes.
- **No new denial-of-service path:** unauthenticated traffic must not be able to write rows freely.

## Events

| Type | Written when | Where |
|---|---|---|
| `account.created` | First passkey registered after email verification | [app/login.go](../../app/login.go), next to `tx.User().Create` |
| `passkey.registered` | Any new credential | same transaction, next to `tx.Credential().Create` |
| `login.succeeded` | Assertion verified and authorization code created | same transaction, next to `tx.AuthorizationCode().Create` |
| `login.rejected` | Assertion for a **known** credential fails, e.g. the signature counter went backwards (a possible cloned authenticator) or the signature is invalid | separate insert, see "Failures" |
| `token.code_replayed` | A redeemed code is presented again and its session is revoked | [app/token.go](../../app/token.go), `ErrTokenCodeRedeemed` path |
| `session.revoked` | `/revoke` deletes a user session | [app/revoke.go](../../app/revoke.go) |
| `session.created` | Code exchanged for tokens | `ExchangeCode` transaction |

Once the account page exists, these are added too: `passkey.deleted`, `passkey.renamed`, `email.changed`, `account.deletion_requested`, `account.deleted`.

Refreshes are left out on purpose. Each user generates them every few minutes, and the counts belong in metrics.

Every event belongs to a user. Anonymous failures are not recorded (see "Failures"). That lets `user_id` be part of the primary key.

## Data model

```sql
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

CREATE TABLE security_event_2027_01 PARTITION OF security_event
    FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2027-02-01 00:00:00+00');
```

- **The primary key is the per-user index.** In YugabyteDB the primary key decides how rows are stored. `user_id HASH` puts all of a user's events on one tablet, and `created_at DESC, id DESC` stores them newest first. "The last 20 events for this user" is therefore a range scan of the key, with no secondary index.

  Each event is one write. With a random `id` key plus a per-user index, each event would be a write to three separate DocDB tables, each with its own Raft group.
- **`id`** is 12 random bytes. It breaks ties between events of the same user with the same `created_at`. `account.created` and `passkey.registered` are written in one transaction with the same `now`, so such ties really happen.
- **`user_id` is `NOT NULL`,** because it's part of the key. Deleting an account deletes its history through `ON DELETE CASCADE`, across all partitions. Rows can't be kept pseudonymously with `user_id` set to NULL. If some events must outlive the account for legal reasons, they belong in a separate, append-only audit trail (see "Open questions").
- **Monthly range partitions on `created_at`.** Each partition is its own DocDB table. Expiry drops a whole partition instead of deleting rows (see "Partition maintenance"). There is no `expires_at` column and no index on it.
- **`encrypted_data`** holds the request context:
  - the client IP;
  - the User-Agent, cut to 256 bytes;
  - event-specific details, such as the reason for a `login.rejected`.

  It is sealed with the same `sealEnvelope` used for `user` and `authorization_session`, with associated data bound to `security_event`, `encrypted_data` and the row's `id`.
- **The client IP** comes from the **last** `X-Forwarded-For` entry, the one nginx appends. Earlier entries are supplied by the client and can't be trusted.

### Reading

```sql
SELECT created_at, id, type, client_id, credential_id, encrypted_data, encrypted_dek
FROM security_event
WHERE user_id = $1
  AND created_at > $2
  AND created_at <= $3
  AND (created_at, id) < ($3, $4)
ORDER BY created_at DESC, id DESC
LIMIT $5;
```

- **`$2`** is the start of the retention period, `now() - 90 days`. Partitions are dropped a whole month at a time, so a partition can hold rows that are already past retention. This condition hides them, so the retention users see is exact even though storage keeps rows up to a month longer.
- **`$3`, `$4`** are the cursor: the `created_at` and `id` of the last row on the previous page. `created_at <= $3` gives the scan its range on the key, and the row comparison skips ties already shown. The first page leaves both conditions out.
- **The plan** is one key scan per partition, merged in order (`Merge Append`), with the limit applied after the merge. With four live partitions, 20 rows took 1.3 ms in the measurement under "Storage". A single secondary index took 0.7 ms.

## Partition maintenance

The cleanup worker ([cmd/cleanup](../../cmd/cleanup/main.go), every minute through ofelia) gets a partition step instead of a batched `DELETE` for this table. Each run:

1. **Reads the existing partitions** from the catalog (`pg_inherits` joined with `pg_class`). This is a cheap read, and it decides whether any DDL is needed.
2. **Creates missing partitions** for the current month and the next three: `CREATE TABLE IF NOT EXISTS security_event_YYYY_MM PARTITION OF security_event FOR VALUES FROM (…) TO (…)`.
3. **Drops partitions whose upper bound is older than the retention period:** `DROP TABLE security_event_YYYY_MM`. With 90 days' retention, a month is dropped once its last day is 90 days old. Rows are therefore stored for between 90 and about 121 days.
4. **Logs the result** in the run's structured line: the partitions created and dropped, and how many future partitions exist.

In practice DDL runs about twice a month, one create and one drop. All other runs only read the catalog.

**A missing partition breaks logins.** An insert with no matching partition fails with "no partition of relation found for row". The event is written in the same transaction as the login, so the login fails too. Safeguards:

- **Three months ahead.** The worker would have to fail for two months before a partition was actually missing.
- **An alert** when fewer than two future partitions exist. The backend reports the count as the `security_event_future_partitions` gauge, because a log line from the worker can't show that the worker stopped running. The alert is in the table in [observability.md](observability.md).
- **A startup check.** The backend refuses to start if the current month's partition is missing, so a broken deployment shows up on deploy and not at the first login.
- **No `DEFAULT` partition.** It would accept rows that match no partition. But creating the real partition then fails ("updated partition constraint for default partition would be violated") until those rows are moved by hand. It turns a loud failure into a silent one followed by manual repair.

**DDL and in-flight transactions.** DDL in YugabyteDB bumps the catalog version. Transactions running at that moment can fail with a retryable error. The transactions in `app` already retry on `ErrTransactionFailed`. During implementation, check that this error arrives as SQLSTATE 40001, which `transactionError` in [adapters/db.go](../../adapters/db.go) already maps. Otherwise, add its code there.

**Weekly instead of monthly.** If 90 days is a legal maximum rather than a target, use weekly partitions. Stored rows then outlive retention by at most a week. The cost is about 14 live partitions instead of 4: more DocDB tables, more tablets, and more scans merged per read.

## Code changes

- `domain/entities/securityevent.go`: the entity, plus a `SecurityEventType` value object with the allowed types.
- [ports/db.go](../../ports/db.go):
  - `Transaction.SecurityEvent()` returns a write repository with `Create(event)`;
  - `DbConnection.SecurityEvent()` returns a read repository with `ListByUser(ctx, userId, since time.Time, cursor *SecurityEventCursor, limit int)`;
  - a partition repository for the cleanup worker: `ListPartitions`, `CreatePartition(start, end)`, `DropPartition(name)`.
- [adapters/db.go](../../adapters/db.go): an envelope-encrypted insert inside the existing statement batch, the keyset select above, and the catalog query and DDL for partitions. Partition names are built from the month, never from input. DDL can't take bind parameters, so the bounds are formatted from `time.Time` values.
- [app/cleanup.go](../../app/cleanup.go): the partition step, with the retention period and the months-ahead count as settings.
- [db/schema.sql](../../db/schema.sql): the parent table only. The partitions come from the worker.
- [deploy/compose.yaml](../../deploy/compose.yaml): Compose already runs the `cleanup` service once on `up`, after `seed`. The backend gets `depends_on: cleanup: condition: service_completed_successfully`, so a fresh stack has partitions before the backend's startup check runs.
- A request-context value, set by a middleware, carries IP and User-Agent from the controllers into the services. The services pass it into the event without reading it.
- `app` services add the `Create` call to the transaction they already run. Because `Transact` batches statements and applies them all or none, an event exists exactly when its action happened.

## Failures

Failed attempts are where an attacker controls the volume. So:

- **No row for anonymous failures** such as unknown credential IDs, malformed requests or expired sessions. They are counted in metrics only.
- **A row for a failure on a known credential** (`login.rejected`). It is evidence that this user's passkey is being attacked or was cloned. Writing it is bounded by the nginx `login` rate limit. It's also bounded by the fact that a well-formed assertion is needed to get far enough to identify the credential.

## Readers

1. **Account page, "recent activity":** the last 20 events with type, time, client name, a coarse device description from the User-Agent, and the IP.
2. **Notification emails:** after `passkey.registered` (when it isn't the first passkey), `email.changed` and `account.deletion_requested`, send "If this wasn't you…" to the account email through the existing relay. If someone with a stolen, unlocked device changes the account, this tells the owner right away. They can then use email recovery to remove that device's passkey.
3. **Investigations:** query by `user_id` and time range. Decrypt the details only in a controlled tool, not by hand in SQL.
4. **SIEM export (optional):** also emit each event as a structured log line, without the encrypted fields.

## Storage

Measured in a throwaway YugabyteDB 2025.2 container, with Snappy compression and packed rows (the defaults). It held 200,000 synthetic events from 10,000 users over 90 days, each with 300 bytes of `encrypted_data`. Sizes are SST files after flush and compaction, on one replica.

| | Random `id` key, per-user and `expires_at` indexes | This proposal |
|---|---|---|
| On disk | 119.6 MB (102.7 table + 16.9 indexes) | 81.7 MB |
| Per row | ~600 B | ~410 B |
| Bulk insert of 200,000 rows | 6.6 s | 3.9 s |
| Last 20 events of one user | 0.7 ms | 1.3 ms |
| Expiry | `DELETE`: tombstones in three tables, removed later by compaction | `DROP TABLE` of one month: 1.1 s |

The random bytes alone (ciphertext and `id`) take 312 B per row. No storage engine can compress them. This layout stores about 100 B per row on top of that.

For scale: 10,000 sign-ins a day, with about three events each, keep about 2.7 million rows for 90 days. That's 1.1 GB per replica, or about 3.3 GB with three replicas.

Writing an event needs one envelope seal. The data-key cache in [adapters/kms.go](../../adapters/kms.go) makes that a local AES operation, not a KMS call.

## Alternatives considered

- **A time-series database** (TimescaleDB, InfluxDB, Prometheus):
  - **Atomicity is lost.** The event can no longer be written in the same transaction as its action, so it needs an outbox table in YugabyteDB anyway.
  - **The data doesn't fit.** Time-series databases are built for numeric samples with few labels. Here every row needs `user_id` and holds an opaque blob, so their compression has little to work on: at most part of the 100 B per row above the random bytes.
  - **Deletion and operations get harder.** Deleting one user's history needs delete predicates instead of a foreign key, and it's one more stateful service to run.
  - TimescaleDB can't be loaded into YugabyteDB, so it would mean a separate Postgres server.
- **A random `id` primary key with secondary indexes,** as in the first draft: the left column of the table under "Storage".
- **Storing each data key once** in a separate table referenced from each row. It saved 42 B per row (about 10%), because Snappy already compresses most of the repeated `encrypted_dek` values within a block. It isn't worth the extra join or the lifecycle of the key table.
- **Counts and spikes** ("are `login.rejected` events rising?") are not this table's job. They are Prometheus counters labeled by event type, with no `user_id`, as in [observability.md](observability.md).

## Open questions

- **Retention:** 90 days, or longer? Is it a target (monthly partitions) or a legal maximum (weekly partitions)?
- **On account deletion:** delete everything (proposed), or keep some events? Keeping them can't happen in this table, because `user_id` is part of the key. It would need a separate append-only audit trail with pseudonymous events, outside the main database's trust boundary: for example, an outbox drained to S3 with Object Lock, which an attacker with database access couldn't erase.
- Should users be able to see IP addresses on the activity page, or only a coarse location? A location would need a GeoIP database.
