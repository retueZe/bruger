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

`email_mac = HMAC-SHA-256(K, associatedData("user", "email_mac", normalize(email)))`, computed by KMS `GenerateMac` with an `HMAC_256` key (`KeyUsage = GENERATE_VERIFY_MAC`).

`associatedData` is the existing helper in [adapters/encryption.go](../../adapters/encryption.go) that prefixes a value with its table and column. With the prefix, the same key can serve another table later, and the same email gives unrelated MACs in the two tables.

- **Why keyed.** Emails have little entropy. An unkeyed hash, like the one in `email_verification_window`, lets anyone with a dump check any address list against the table. That's tolerable for a window that expires after a day, but not for a permanent table. With the key held in KMS, the check needs KMS access as well.
- **Why KMS and not a local key.** A local key would be one more secret on the host. The point of using KMS is that key material stays inside it.
- **Why a single key.** An email must always give the same MAC, or the lookup misses. See "One MAC key".
- **Cost.** One `GenerateMac` call on the first click on a verification link, and one more when an account is created. Later clicks on the same link reuse the user ID stored in the session. The email budget and the per-recipient limits already bound how many links can exist, so this adds no new anonymous path to KMS. LocalStack Community supports `HMAC_256` keys with `GenerateMac` and `VerifyMac`, and its MACs are deterministic.

### Normalization

`normalize` trims whitespace, lowercases the whole address and converts the domain to its IDNA ASCII form. It does **not** use `utils.CanonicalEmail`:

- **CanonicalEmail over-merges on purpose.** It drops `+tags`, and for Gmail it also drops dots. That suits rate limiting: wrongly treating two addresses as one only makes the limit stricter. For identity, it would attach `me+work@` and `me+home@` to one account, which some people separate deliberately. Wrongly merging accounts is irreversible. Keeping them separate is harmless.
- **The rules must be frozen.** CanonicalEmail may learn new providers over time. Any change to `normalize` changes the MACs of existing rows and needs the same procedure as replacing the key (see "One MAC key").

Lowercasing the local part goes beyond RFC 5321, which lets it be case-sensitive. No mainstream provider treats it that way, and not lowercasing would create `John@` and `john@` accounts.

The stored, encrypted email keeps the form the user typed, for display and for sending.

## Where the lookup happens

**At email verification**, in `CreateService.Create`, before the registration page is rendered. It can't happen later.

The WebAuthn user handle is written into the passkey when `navigator.credentials.create` runs. When the user signs in later, the authenticator returns that handle, and [app/login.go](../../app/login.go) requires `credential.UserId` to match it. So the user ID has to be decided before the registration page is rendered. A credential that was created under one ID can't be moved to another account later.

The lookup also can't happen earlier, at `POST /email`. That request is anonymous, and its response must not depend on whether the account exists. After the link is clicked, the person has proven they control the inbox, so the registration page may say which case applies.

### Flow

1. `POST /email`: unchanged. The email text is neutral, along the lines of "Use this link to continue signing in with a passkey."
2. `GET /create?code=…`, on the first activation:
   1. `user := conn.User().GetByEmail(ctx, email)`. The adapter normalizes the email, computes its MAC and selects the row by it.
   2. If a user is found, `userId = user.Id`. Otherwise `userId = random`.
   3. `ActivateEmailCode` stores the user ID and the challenge in `authorization_session`, as today.
3. The registration page:
   - **Heading.** For an existing account: "Add a passkey to your account". For a new one: "Create your account".
   - **`excludeCredentials`** lists the account's credential IDs. If this authenticator already holds one, it refuses with `InvalidStateError`, and the page says "This device already has a passkey for this account. Sign in instead."

     Without the list, the WebAuthn spec has the authenticator **replace** its existing discoverable credential for the same RP ID and user handle. The server would keep a row for a credential that no longer exists anywhere.
4. `POST /login` (registration):
   - **If `user` exists for `session.UserId`:**
     - Check that `normalize(user.Email)` still equals `normalize(session.Email)`. Once email change exists, the account's email may have changed between steps 2 and 4. A mismatch is rejected: the verified address no longer belongs to this account.
     - Insert only the credential. There is no `tx.User().Create`.
   - **Otherwise:** insert the user and the credential, as today. The adapter computes `email_mac` while it prepares the insert. `Transact` prepares all statements before it opens the transaction, so no transaction waits on KMS.

### Race: two first-time verifications of the same address

Two tabs or two devices can each verify the same new address before either has registered. Both lookups find nothing, and both sessions get different random IDs.

- The first registration wins.
- The second fails on the unique `email_mac` index. The adapter maps SQLSTATE 23505 to `ErrTransactionFailed`.
- The retry path in `Login` currently checks only whether a user with the same ID exists. It also has to check `GetByEmail`. If a different user holds the email, it returns a new error, `ErrLoginAccountCreatedConcurrently`. The page then says: "An account for this email was just created. Sign in, or open a new email link to add this device."

The passkey that the losing tab just created carries a user handle that no account will ever have. The next time it's used, `PublicKeyCredential.signalUnknownCredential` removes it from the device; [passkey-ux.md](passkey-ux.md) covers that. This only happens when one person races themselves, so an error is acceptable.

## Data model

```sql
CREATE TABLE "user" (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 12),
    email_mac BYTEA NOT NULL UNIQUE CHECK (octet_length(email_mac) = 32),
    encrypted_data BYTEA NOT NULL,
    encrypted_dek BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
```

- **`email_mac` is `NOT NULL` from the start.** No deployment has real users yet, so there is nothing to backfill and no duplicate accounts to sort out. This has to ship before the first real user registers.
- **Local databases need a reset.** `seed.sh` applies `schema.sql` only when the `client` table is missing, so an existing volume needs `docker compose down -v`.
- **There is no key ID column,** because there is only one MAC key. See "One MAC key".
- **`authorization_session` doesn't change.** It already holds the encrypted email and the user ID.

## Code changes

**Ports:**
- [ports/kms.go](../../ports/kms.go): `KmsClient.GenerateMac(ctx, message []byte) (mac []byte, err error)`. `KmsClient` is already the port through which the database adapter uses KMS, and the database adapter is the only caller here too.
- [ports/db.go](../../ports/db.go):
  - `UserReadRepository.GetByEmail(ctx, email)`;
  - `CredentialReadRepository.ListIdsByUser(ctx, userId)`, for `excludeCredentials`.

**Adapters:**
- [adapters/kms.go](../../adapters/kms.go): `AwsKmsClient` gets the MAC key ID and `GenerateMac`.
- [adapters/db.go](../../adapters/db.go):
  - one function that turns an email into its MAC, used by both `GetByEmail` and `Create`. Services never see a MAC, just as they never see an envelope;
  - `SELECT ... FROM "user" WHERE email_mac = $1`;
  - `email_mac` in the user insert;
  - `YsqlClient.CheckEmailMac(ctx)`, the startup check described in "One MAC key".

**Domain and utils:**
- [utils/email.go](../../utils/email.go): `NormalizeEmail`, next to `CanonicalEmail`. "Normalization" above says why there are two.
- The entities don't change.

**Services:**
- [app/create.go](../../app/create.go): the lookup inside the activation branch. Return whether the account exists and its credential IDs.
- [app/login.go](../../app/login.go):
  - the attach-or-create decision;
  - the check that the account still has the verified email;
  - `ErrLoginAccountCreatedConcurrently` in the retry path.

**Controllers, pages and client:**
- [controllers/create.go](../../controllers/create.go) and the create page: the heading and `excludeCredentials`.
- [components/passkey.js](../../components/passkey.js): turn `InvalidStateError` into the "already has a passkey" message.
- [controllers/login.go](../../controllers/login.go): messages for the new errors.

**Configuration:**
- [main.go](../../main.go): `KMS_MAC_KEY_ID`, required, and a call to `CheckEmailMac` at startup.
- [deploy/init.sh](../../deploy/init.sh): `ensure_key "$KMS_MAC_KEY_ID" ... --key-spec HMAC_256 --key-usage GENERATE_VERIFY_MAC`, with a fixed `_custom_id_` **and a fixed `_custom_key_material_`**, like the data key.
- [deploy/compose.yaml](../../deploy/compose.yaml): the key ID in the `x-keys` anchor, and `MAC_KEY_MATERIAL` on `init`, next to `DATA_KEY_MATERIAL`.

## One MAC key

The service has exactly one MAC key, and rotating it is not planned.

**Why not several.** With two keys in use, one email has two valid MACs:

- **An existing user isn't found.** A row written under one key is invisible to a lookup under the other. The person gets a second account, which is the problem this proposal is meant to fix.
- **The unique index doesn't help,** because the two MACs differ.
- **An orderly rollout doesn't help either.** While instances with the new key are writing rows, instances still running the old configuration can't find them.

The opposite case, different keys giving the same MAC, is not a practical risk with 256-bit values.

**Why rotation isn't needed.** The key material never leaves KMS. KMS doesn't rotate HMAC keys, either automatically or on demand, so a key ID gives the same MACs for as long as the key exists.

**Changing the key by accident** has the same effect: every existing user stops being found, without any error. Three safeguards:

- **A startup check.** The backend reads one user, decrypts the email, computes the MAC and compares it with `email_mac`. If they differ, it refuses to start. If there are no users, the check passes.
- **A key ID or key ARN, never an alias.** An alias can be pointed at another key without a deploy.
- **Fixed key material in LocalStack.** The database has a volume and LocalStack doesn't. With random material, a recreated LocalStack container would have a new key under the same ID, and existing local accounts would no longer be found.

**If the key ever has to be replaced,** for example because a key policy was too broad, every row still holds its encrypted email. All MACs can be recomputed then, and nothing needs to be recorded for it now. The new MACs go into a second column, so that each column only ever has one key:

1. Add `new_email_mac`, nullable and `UNIQUE`. Deploy code that writes both columns and still looks up by `email_mac`.
2. When every instance writes both, backfill the rows where `new_email_mac` is `NULL`. Each update is conditional on the old `email_mac`, so a concurrent email change wins. Then set `NOT NULL`.
3. Deploy code that looks up by `new_email_mac` and still writes both.
4. When every instance looks up by the new column, make `email_mac` nullable, deploy code that no longer writes it, then drop it and disable the old key.

At every step, lookups use a column that is complete and unique, so no duplicate account can appear.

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
- **A key ID next to each MAC, with several keys active at once,** as in the first draft. The key ID was only there to tell a rotation job which rows were left. Having two active keys is what lets an existing user be missed, and a second column replaces a key without that risk. See "One MAC key".
- **A separate port for the MAC,** as in the first draft. It adds an interface and its wiring for one KMS call, and it brings MACs into the services and entities, which otherwise don't need them.
- **Look up at `POST /email`.** It adds a KMS call to the anonymous path. Tailoring the email text to account existence is the only gain, and the notification on attach already covers that.
- **Attach the credential at registration to whichever account holds the email.** The user handle inside the new passkey would point at the wrong ID (see "Where the lookup happens").

## Tests

- **Recovery.** Verify an address that has an account. The create page carries the existing user ID and its credential IDs. Registration adds a credential, the user count is unchanged, and the ID token has the same `sub`.
- **New address.** Unchanged behavior, plus a MAC on the user row.
- **Normalization.** `Me@Example.COM ` finds `me@example.com`. `me+x@` doesn't find `me@`.
- **The race.** Two sessions verify the same new address, and both register. Exactly one user exists, and the second registration gets `ErrLoginAccountCreatedConcurrently`.
- **Email changed between verification and registration.** Rejected, and nothing is written.
- **Wrong key.** With a user in the database and a different `KMS_MAC_KEY_ID`, the backend refuses to start. With an empty `user` table it starts.
- **`excludeCredentials`.** Covered in a browser test with a virtual authenticator (Chrome DevTools Protocol `WebAuthn.addVirtualAuthenticator`). Registering twice on the same authenticator shows the "already has a passkey" message.

## Order

1. `NormalizeEmail`, `KmsClient.GenerateMac` and the LocalStack key.
2. The schema, the startup check, the lookup in `Create`, and attach-or-create in `Login`. This step alone fixes recovery.
3. `excludeCredentials` and the page wording.
4. The notification on attach, after the event log exists.

## Open questions

- **Recovery delay.** Should a passkey added through email to an account that already has passkeys work only after, say, 24 hours, with the notification giving the owner time to react? It slows an inbox-based takeover, but it also delays a genuine user who has lost their device.
- **Normalization.** Should known providers' aliases (Gmail dots, `+tags`) be merged for identity too? The proposal says no, because a wrong merge can't be undone.
- **Rate limiting.** Should `email_verification_window` switch to a keyed MAC too, with the same key and its own `associatedData` prefix? That would add a KMS call to `POST /email`, so it can wait.
