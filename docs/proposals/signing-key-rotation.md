# Proposal: signing key rotation

## Problem

Tokens are signed with exactly one key, and nothing in the system can hold a second one:

- `KMS_SIGNING_KEY_ID` names one KMS key and `TOKEN_KEY_ID` names its `kid` ([deploy/compose.yaml](../../deploy/compose.yaml)).
- `deploy/init.sh` builds `jwks.json` from that single key and uploads it to S3 with `Cache-Control: public, max-age=300`.
- `UserinfoService.verifyAccessToken` ([app/userinfo.go](../../app/userinfo.go)) only accepts a token whose header is byte-for-byte the current `alg` and `kid`. Any token signed with another key is rejected.

So changing the key today invalidates every outstanding access token and ID token at once. Relying parties (RPs) that cached the old key set also reject new tokens until they fetch the key set again.

AWS KMS can't help here: automatic and on-demand rotation exist only for symmetric keys. Asymmetric signing keys such as `ECC_NIST_P256` have to be rotated by hand: create a new key and switch to it.

## Goals

- **Planned rotation** with no failed requests at RPs and no forced re-login.
- **Emergency rotation**, after a suspected compromise, that stops trusting the old key within minutes.
- **Refresh tokens are unaffected.** They are random values stored in the database, not signed tokens, so they survive any rotation.

## Design

### Key states

Each signing key moves through four states:

| State | In the published key set | Signs new tokens | Accepted by `/userinfo` |
|---|---|---|---|
| `next` | yes | no | yes |
| `active` | yes | yes | yes |
| `retired` | yes | no | yes |
| removed | no | no | no |

Exactly one key is `active`.

### Configuration

Replace `KMS_SIGNING_KEY_ID` and `TOKEN_KEY_ID` with an ordered list:

```
TOKEN_SIGNING_KEYS=es256-2026-12=arn:aws:kms:...:key/aaa:next,es256-2026-06=arn:aws:kms:...:key/bbb:active
```

Each entry is `kid=kms-key-id:state`. Startup fails unless exactly one entry is `active`. Keeping the list in configuration means a rotation step is a redeploy, and every instance agrees on the key set as soon as it's rolled out.

A database table would allow switching without a redeploy, but then instances would have to poll for changes and could briefly disagree about which key is active. That's not worth it for an operation done a few times a year.

### Code changes

- **[ports/tokensigner.go](../../ports/tokensigner.go):**
  - `Sign` keeps signing with the active key, and `KeyId()` returns the active `kid`.
  - `Verify(signingInput, signature)` becomes `Verify(kid, signingInput, signature) bool`. It looks the key up among the non-removed keys.
  - New `PublicKeys() []PublicKey` with `kid`, `alg` and key, for building the key set.
- **[adapters/tokensigner.go](../../adapters/tokensigner.go):** `NewAwsKmsTokenSigner` takes the list. It fetches every public key with `GetPublicKey` at startup and checks each fits ES256, as it already does for the single key. The startup self-test signs with the active key.
- **[app/userinfo.go](../../app/userinfo.go):** replace the exact header-prefix check with parsing the header JSON:
  - reject anything but `typ` = the access-token type;
  - look up `kid`; an unknown `kid` is rejected;
  - require `alg` to equal that key's algorithm, so a token can't pick its own algorithm;
  - verify with that key.
- **Key-set publishing:** replace the shell key-set code in `init.sh`, which currently cuts the x and y coordinates out of the DER bytes with `tail` and `head`, with a small Go command, `cmd/jwks`. It reads the same `TOKEN_SIGNING_KEYS`, calls `GetPublicKey` for every non-removed key, and uploads `jwks.json`. `init.sh` calls it.

  Keep serving `/jwks` from S3 through nginx, as today. Every instance and every RP then sees one published set, written once per deploy.
- **Metrics** (see [observability.md](observability.md)): `tokens_signed_total{kid}`, so a switchover is visible.

## Procedures

### Planned rotation

1. Create the new key: `aws kms create-key --key-spec ECC_NIST_P256 --key-usage SIGN_VERIFY`. Tag it with its future `kid`.
2. Add it as `next` and deploy. The key set now contains both keys.
3. Wait for caches to expire. S3 serves the key set with a 5-minute max-age, but RP libraries keep their own caches, and some cache for a day. Wait 24 hours. Most libraries also fetch the key set again when they see an unknown `kid`, so this wait is a safety margin rather than a hard requirement.
4. Make the new key `active` and the old one `retired`, then deploy. New tokens carry the new `kid`. Tokens signed with the old key keep working at RPs and at `/userinfo`.
5. Wait at least the longest token lifetime plus clock skew: 10 minutes for access and ID tokens today, so 15 minutes.
6. Remove the old key from the list and deploy. Disable it in KMS (`disable-key`). Keep it disabled, not deleted, for as long as you might need to check old signatures. KMS deletion has a 7–30 day waiting period and can't be undone.

### Emergency rotation

1. Create the new key, then deploy with it `active` and the compromised key removed, in a single step.
2. Effects:
   - Every outstanding token signed with the old key stops working at `/userinfo` immediately, and at RPs once they fetch the key set again.
   - RPs holding a cached key set reject the new tokens until they fetch it again. Libraries that refetch on an unknown `kid` recover at once. Others may fail for up to their cache lifetime.
   - Users stay signed in, because refresh tokens don't depend on the signing key. Clients get new tokens on their next refresh.
3. Disable the compromised key in KMS, and use CloudTrail to review what was signed with it.

## Local development

LocalStack already creates the signing key with a fixed ID in `init.sh` (`ensure_key`). For local tests, add a second `ensure_key` call with its own ID and put both into `TOKEN_SIGNING_KEYS`. Unit tests can run against in-memory ECDSA keys behind the same port.

## Testing

- `/userinfo` accepts a token from a `retired` key and rejects one from a removed key.
- It rejects an unknown `kid`, a `kid` paired with the wrong `alg`, and a token whose header was altered after signing.
- Startup fails with zero or two `active` keys.
- `cmd/jwks` output contains exactly the non-removed keys, each with the right `kid`, `alg` and `use`.
- End to end: get a token, rotate to a new active key, and check that the old token still works at `/userinfo` until the old key is removed.

## Open questions

- **Rotation schedule:** yearly, or only on events such as staff changes or a suspected leak?
- **Who can make a key `active`?** The KMS key policy can restrict `kms:Sign` on the new key until it's activated.
