# Proposal: one account per email, and recovery through email

## Problem

Every completed email verification creates a new user: [app/create.go](../../app/create.go) assigns `valueobjects.UserId(s.random.GenerateId())` without checking whether the email already belongs to an account. The `user` table has no column that could answer that question: it holds only `id`, the encrypted email and `created_at`.

As a result:

- **A lost passkey means a lost account.** The only way back in is to verify the email again, and that creates a second account with a different `sub`. Data that relying applications keep under the old `sub` becomes unreachable.
- **Accounts split.** A user who signs up again on a new device, instead of syncing or adding a passkey, ends up with two accounts.
- **The passkey picker shows duplicates.** Every account uses the email as the WebAuthn user name, so the picker lists several entries with the same label and no way to tell them apart.

## Trust model

An email address identifies one person. Whoever controls the inbox controls the account. Every "forgot password" flow works this way, and passkeys don't change it while email recovery exists. The sections below keep that model explicit and add notifications so that a takeover through email doesn't go unnoticed.

## Goals

- **At most one account per email address.** Verifying an email that already has an account leads to that account.
- **Recovery adds a passkey to the existing account:** the same `sub`, and nothing changes for relying applications.
- **Nothing to look up in plaintext.** The email stays envelope-encrypted. The lookup value is a keyed MAC whose key never leaves KMS, so a database dump can't be tested against a list of addresses.
- **No account enumeration.** Anonymous requests can't learn whether an email has an account.

## Lookup value

`email_mac = HMAC-SHA-256(K, normalize(email))`, computed by KMS `GenerateMac` with an `HMAC_256` key (`KeyUsage = GENERATE_VERIFY_MAC`).

- **Why keyed.** Emails have little entropy. An unkeyed hash, like the one in `email_verification_window`, lets anyone with a dump check any address list against the table. That's tolerable for a window that expires after a day, but not for a permanent table. With the key held in KMS, the check needs KMS access as well.
- **Why KMS and not a local key.** A local key would be one more secret on the host. The point of using KMS is that key material stays inside it.
- **Cost.** One `GenerateMac` call per first click on a verification link. Later clicks on the same link reuse the stored result. The email budget and the per-recipient limits already bound how many links can exist, so this adds no new anonymous path to KMS. LocalStack Community supports `HMAC_256` keys with `GenerateMac` and `VerifyMac`, and its MACs are deterministic.

### Normalization

`normalize` trims whitespace, lowercases the whole address and converts the domain to its IDNA ASCII form. It does **not** use `utils.CanonicalEmail`:

- **CanonicalEmail over-merges on purpose.** It drops `+tags`, and for Gmail it also drops dots. That suits rate limiting: wrongly treating two addresses as one only makes the limit stricter. For identity, it would attach `me+work@` and `me+home@` to one account, which some people separate deliberately. Wrongly merging accounts is irreversible. Keeping them separate is harmless.
- **The rules must be frozen.** CanonicalEmail may learn new providers over time. Any change to `normalize` changes the MACs of existing rows and needs the same re-MAC job as key rotation (see below).

Lowercasing the local part goes beyond RFC 5321, which lets it be case-sensitive. No mainstream provider treats it that way, and not lowercasing would create `John@` and `john@` accounts.

The stored, encrypted email keeps the form the user typed, for display and for sending.

## Where the lookup happens

**At email verification**, in `CreateService.Create`, before the registration page is rendered. It can't happen later.

The WebAuthn user handle is written into the passkey when `navigator.credentials.create` runs. When the user signs in later, the authenticator returns that handle, and [app/login.go](../../app/login.go) requires `credential.UserId` to match it. So the user ID has to be decided before the registration page is rendered. A credential that was created under one ID can't be moved to another account later.

The lookup also can't happen earlier, at `POST /email`. That request is anonymous, and its response must not depend on whether the account exists. After the link is clicked, the person has proven they control the inbox, so the registration page may say which case applies.

### Flow

1. `POST /email`: unchanged. The email text is neutral, along the lines of "Use this link to continue signing in with a passkey."
2. `GET /create?code=…`, on the first activation:
   1. `macs := mac.Sum(ctx, normalize(email))`. This returns the MAC under the current key first, then the MACs under keys still being retired.
   2. `user := conn.User().GetByEmailMac(ctx, macs)`.
   3. If a user is found, `userId = user.Id`. Otherwise `userId = random`.
   4. `ActivateEmailCode` stores the user ID, the challenge **and the current-key MAC** in `authorization_session`. Registration then needs no second KMS call, and it uses exactly the value that was looked up.
3. The registration page:
   - **Heading.** For an existing account: "Add a passkey to your account". For a new one: "Create your account".
   - **`excludeCredentials`** lists the account's credential IDs. If this authenticator already holds one, it refuses with `InvalidStateError`, and the page says "This device already has a passkey for this account. Sign in instead."

     Without the list, the WebAuthn spec has the authenticator **replace** its existing discoverable credential for the same RP ID and user handle. The server would keep a row for a credential that no longer exists anywhere.
4. `POST /login` (registration):
   - **If `user` exists for `session.UserId`:**
     - Check that `user.EmailMac` still equals the session's MAC. Once email change exists, the account's email may have changed between steps 2 and 4. A mismatch is rejected: the verified address no longer belongs to this account.
     - Insert only the credential. There is no `tx.User().Create`.
   - **Otherwise:** insert the user, with `email_mac` and `email_mac_key_id`, and the credential, as today.

### Race: two first-time verifications of the same address

Two tabs or two devices can each verify the same new address before either has registered. Both lookups find nothing, and both sessions get different random IDs.

- The first registration wins.
- The second fails on the unique `email_mac` index. The adapter maps SQLSTATE 23505 to `ErrTransactionFailed`.
- The retry path in `Login` currently checks only whether a user with the same ID exists. It also has to check `GetByEmailMac`. If a different user holds the MAC, it returns a new error, `ErrLoginAccountCreatedConcurrently`. The page then says: "An account for this email was just created. Sign in, or open a new email link to add this device."

The passkey that the losing tab just created carries a user handle that no account will ever have. The next time it's used, `PublicKeyCredential.signalUnknownCredential` removes it from the device; [passkey-ux.md](passkey-ux.md) covers that. This only happens when one person races themselves, so an error is acceptable.

## Data model

```sql
CREATE TABLE "user" (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 12),
    email_mac BYTEA NOT NULL UNIQUE CHECK (octet_length(email_mac) = 32),
    email_mac_key_id TEXT NOT NULL,
    encrypted_data BYTEA NOT NULL,
    encrypted_dek BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

ALTER TABLE authorization_session
    ADD COLUMN email_mac BYTEA CHECK (octet_length(email_mac) = 32),
    ADD COLUMN email_mac_key_id TEXT,
    ADD CHECK ((email_mac IS NULL) = (email_mac_key_id IS NULL));
```

- **`email_mac_key_id`** records which KMS key produced the MAC, for rotation.
- **`email_mac` is `NOT NULL`** if no deployment holds users yet. Then the schema change is a reset of the local volume. Remember that `seed.sh` applies `schema.sql` only when the `client` table is missing, so an existing volume needs `docker compose down -v`.

  If real users exist, the column starts nullable. See "Migration".

## Code changes

**Ports:**
- `ports.EmailMac`: `Sum(ctx, message []byte) ([]valueobjects.EmailMac, error)`. The current key comes first. Each value carries the MAC and its key ID.
- [ports/db.go](../../ports/db.go):
  - `UserReadRepository.GetByEmailMac(ctx, macs)`;
  - `CredentialReadRepository.ListIdsByUser(ctx, userId)`, for `excludeCredentials`;
  - `ActivateEmailCode` also takes the MAC.

**Adapters:**
- `adapters/kmsmac.go`: calls `GenerateMac` for every configured key. During rotation it makes the calls in parallel.
- [adapters/db.go](../../adapters/db.go):
  - `SELECT ... FROM "user" WHERE email_mac = ANY($1)`;
  - the new columns in the user and session inserts and reads.

**Domain and utils:**
- [utils/email.go](../../utils/email.go): `NormalizeEmail`, next to `CanonicalEmail`. "Normalization" above says why there are two.
- Domain: `User.EmailMac` and `AuthorizationSession.EmailMac`.

**Services:**
- [app/create.go](../../app/create.go): the lookup inside the activation branch. Return whether the account exists and its credential IDs.
- [app/login.go](../../app/login.go):
  - the attach-or-create decision;
  - the MAC equality check;
  - `ErrLoginAccountCreatedConcurrently` in the retry path.

**Controllers, pages and client:**
- [controllers/create.go](../../controllers/create.go) and the create page: the heading and `excludeCredentials`.
- [components/passkey.js](../../components/passkey.js): turn `InvalidStateError` into the "already has a passkey" message.
- [controllers/login.go](../../controllers/login.go): messages for the new errors.

**Configuration:**
- [main.go](../../main.go): `EMAIL_MAC_KEY_IDS`, a comma-separated list with the current key first.
- [deploy/init.sh](../../deploy/init.sh): `ensure_key "$KMS_EMAIL_MAC_KEY_ID" ... --key-spec HMAC_256 --key-usage GENERATE_VERIFY_MAC`, with a fixed `_custom_id_` like the other keys.
- [deploy/compose.yaml](../../deploy/compose.yaml): the key ID in the `x-aws` anchor.

## Key rotation

KMS can't rotate HMAC keys automatically. Rotation is rarely needed, because the key never leaves KMS. It is there for compliance, or for when a key policy turns out to have been too broad. The procedure:

1. Create a new `HMAC_256` key.
2. Deploy `EMAIL_MAC_KEY_IDS=new,old`. Lookups compute both MACs and match on either. New rows get the new MAC.
3. A background job walks rows where `email_mac_key_id = old`:
   - decrypts the email;
   - computes the new MAC;
   - updates `email_mac` and `email_mac_key_id` with a condition on the old values, so a concurrent change wins.
4. When no rows use the old key, deploy `EMAIL_MAC_KEY_IDS=new`. Disable the old key, and schedule its deletion later.

While the two keys overlap, the unique index can't stop one row with the old MAC and a new row with the new MAC for the same address. The lookup in step 2 checks both MACs, so this needs the race above to coincide with the rotation window. The job reports such pairs instead of overwriting either one.

## Migration, if users already exist

1. Add the columns as nullable and deploy the code. New users and recovered accounts get a MAC.
2. Run a one-off command, `cmd/backfill-email-mac`. It decrypts each user's email, normalizes it and computes the MAC. The data-key cache keeps KMS `Decrypt` calls to one per distinct data key.
3. Duplicates, meaning several users with the same address:
   - **The primary** is the user whose credential has the most recent `last_used_at`. It gets the MAC, so email recovery leads to it.
   - **The others** keep `NULL`. Their passkeys still work. They can't be recovered, and they can't be merged: relying applications key their data by `sub`, and a merge would need their cooperation.
4. Once no `NULL` remains for single-account addresses, decide whether to keep the leftover duplicates or delete them, then set `NOT NULL` if nothing is left.

## Safeguards

- **Notification on attach.** When a passkey is added to an existing account, the account address receives "A passkey was added to your account from <device>. If this wasn't you, …". This needs the event log in [security-events.md](security-events.md). It is what makes an inbox-based takeover visible.
- **Email change, once the account page exists:**
  - requires a fresh passkey assertion;
  - verifies the new address before it takes effect;
  - updates `email_mac` in the same transaction;
  - sends the old address an undo link that stays valid for several days.

  Without the undo link, someone using a stolen, unlocked device could move the account to their own inbox and remove the only way back. Taking a new address that belongs to another account fails on the unique index. Only someone who has just proven they control that inbox sees the failure.
- **No enumeration at the anonymous step.** `POST /email` does no lookup and responds the same way in both cases.
- **Optional delay for recovery:** see the open questions. A passkey added through email to an account that already has passkeys would become usable only after a delay.

## Rejected alternatives

- **Derive the user ID from the email** (for example, use the MAC as the ID). Then `sub` would change whenever the email changes, and every relying application would see a new user.
- **Let relying applications merge by the `email` claim.** Every client would have to solve the same problem, and differently. OIDC defines `iss` plus `sub` as the stable identifier, not `email`.
- **An unkeyed hash, or the email in plaintext with a unique index.** Either lets someone holding a dump test addresses, and plaintext breaks the rule that personal data is envelope-encrypted.
- **Look up at `POST /email`.** It adds a KMS call to the anonymous path. Tailoring the email text to account existence is the only gain, and the notification on attach already covers that.
- **Attach the credential at registration to whichever account holds the email.** The user handle inside the new passkey would point at the wrong ID (see "Where the lookup happens").

## Tests

- **Recovery.** Verify an address that has an account. The create page carries the existing user ID and its credential IDs. Registration adds a credential, the user count is unchanged, and the ID token has the same `sub`.
- **New address.** Unchanged behavior, plus a MAC on the user row.
- **Normalization.** `Me@Example.COM ` finds `me@example.com`. `me+x@` doesn't find `me@`.
- **The race.** Two sessions verify the same new address, and both register. Exactly one user exists, and the second registration gets `ErrLoginAccountCreatedConcurrently`.
- **Email changed between verification and registration.** Rejected, and nothing is written.
- **Rotation.** With two keys configured, a row under the old key is found. The job moves it to the new key. With only the new key configured, the row is still found.
- **`excludeCredentials`.** Covered in a browser test with a virtual authenticator (Chrome DevTools Protocol `WebAuthn.addVirtualAuthenticator`). Registering twice on the same authenticator shows the "already has a passkey" message.

## Order

1. `NormalizeEmail`, the MAC port and its adapter, and the LocalStack key.
2. The schema, the lookup in `Create`, and attach-or-create in `Login`. This step alone fixes recovery.
3. `excludeCredentials` and the page wording.
4. The notification on attach, after the event log exists.
5. The rotation job, written when the first rotation is due.

## Open questions

- **Recovery delay.** Should a passkey added through email to an account that already has passkeys work only after, say, 24 hours, with the notification giving the owner time to react? It slows an inbox-based takeover, but it also delays a genuine user who has lost their device.
- **Normalization.** Should known providers' aliases (Gmail dots, `+tags`) be merged for identity too? The proposal says no, because a wrong merge can't be undone.
- **Duplicates, if real users exist:** which account is the primary, and whether to tell the owners of the others.
- **Rate limiting.** Should `email_verification_window` switch to the same keyed MAC? That would add a KMS call to `POST /email`, so it can wait.
