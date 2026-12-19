# Proposal: passkey UX

## Current state

- **The authorize page** ([pages/authorize.templ](../../pages/authorize.templ)) has two paths:
  - an email field (`autocomplete="email"`) that starts sign-up through a verification email;
  - a "sign in with a passkey" button. It opens the browser's passkey dialog with `navigator.credentials.get`, with `userVerification: 'required'` and no `allowCredentials`, so passkeys are discoverable ([components/passkey.js](../../components/passkey.js)).
- **The create page** registers a passkey with `residentKey: 'required'` and `attestation: 'none'`.
- **When a passkey is used that the server doesn't know,** `/login` shows "unknown passkey" (`ErrLoginCredentialNotFound` in [controllers/login.go](../../controllers/login.go)). The passkey stays in the user's password manager and keeps being offered.

## Proposal

### 1. Passkeys in autofill

Show saved passkeys in the email field's autofill dropdown, using conditional mediation. A returning user focuses the field, picks their passkey and is signed in. A new user types their email as today. One field covers both paths, and the separate button stays for browsers without autofill support.

Changes:

- **The email input** changes from `autocomplete="email"` to `autocomplete="username webauthn"`.
  - The value must be exactly that. Browsers don't show the passkey dropdown if other tokens, such as `email`, are added.
  - The input stays `type="email"`, so validation and mobile keyboards don't change.
- **On page load,** `passkey.js` checks `PublicKeyCredential.isConditionalMediationAvailable()`. If it's available, it calls `navigator.credentials.get({ mediation: 'conditional', publicKey: {...}, signal })`:
  - the challenge and `rpId` come from the same `data-challenge` and `data-rp-id` the button uses;
  - when the promise resolves, the result is submitted to `/login` exactly like the button flow.
- **A click on the button** first aborts the pending autofill request through its `AbortController`. Browsers allow only one WebAuthn request at a time.
- **The challenge stays single-use.** Autofill and the button share the authorization session's challenge, and only one of them can finish a login.
- **When HTMX replaces the email form** after "Send email", the new input still carries the token. Test that browsers keep offering passkeys in the replaced input. If not, start a new autofill request in an `htmx:afterSwap` handler.

This step doesn't depend on any other change.

### 2. Signal API: keep passkey managers in sync with the server

The WebAuthn Signal API lets the page tell the user's passkey manager which passkeys are still valid. It's supported in Chrome and Edge 132+ and Safari 26, but not in Firefox. Every call is feature-detected and does nothing where it's missing.

| Call | When | Effect | Depends on |
|---|---|---|---|
| `PublicKeyCredential.signalUnknownCredential({ rpId, credentialId })` | `/login` answers "unknown passkey" | The password manager hides or removes a passkey the server no longer has | nothing |
| `signalAllAcceptedCredentials({ rpId, userId, allAcceptedCredentialIds })` | after a successful login | Removes this user's passkeys that were deleted on the account page | account page |
| `signalCurrentUserDetails({ rpId, userId, name, displayName })` | after a login, and after an email change | Updates the email shown in the passkey picker | account page, email change |

How each call is wired:

- **`signalUnknownCredential`:** the `/login` error response for `ErrLoginCredentialNotFound` adds an `HX-Trigger` event carrying the credential ID the browser just sent, and `passkey.js` makes the call. Only scripts on our origin can signal for our `rpId`, and the CSP blocks third-party scripts, so an attacker can't hide someone else's passkeys this way. This is useful already today: after a local `docker compose down -v`, every passkey from the old database is orphaned and keeps showing up.
- **`signalAllAcceptedCredentials`:** the list must be **complete**. Any passkey missing from it gets hidden. So the server sends the list straight from the `credential` table for that user, never a cached or partial one.

### 3. Registration

- **`excludeCredentials`:** pass the user's existing credential IDs to `navigator.credentials.create`, so the same password manager can't register a second passkey for one account. Today each email verification creates a new user, so the list would always be empty. This only pays off once one email maps to one account.
- **Store the AAGUID** from the attested credential data when registering. It identifies the passkey provider: iCloud Keychain, Google Password Manager, 1Password and so on. The account page can then show "iCloud Keychain, added 3 May" instead of an opaque ID, using the community-maintained AAGUID-to-name list. Some providers send an all-zero AAGUID with `attestation: 'none'`; show "Passkey" for those.
- **`hints`** (`['client-device']`, `['security-key']`, `['hybrid']`) only shape the browser's dialog. Leave them out unless users get confused.

### 4. Error messages

- **`NotAllowedError`** covers "the user cancelled", "timed out" and "no passkey for this site on this device". The current message ("cancelled or timed out") is misleading in the third case. Change it to "No passkey was used. If you don't have one on this device, continue with your email." That also points users without a passkey to the email path.
- **"Unknown passkey"** should be followed by the same hint, and by the signal from step 2.

## Not proposed

- **Related origin requests:** only needed if the same passkeys must work on several domains.
- **Automatic passkey upgrades** (conditional `create`): these follow a password login, and this service has no passwords.
- **Immediate mediation:** experimental in Chrome. Worth checking again once it's standardized.

## Testing

- **Automated:** Chrome DevTools' WebAuthn panel, or the WebDriver virtual-authenticator API, can run the autofill and button flows in CI with a software authenticator, including "unknown credential".
- **Manual:**
  - Chrome on desktop and Android, Safari on macOS and iOS, Firefox. In Firefox the Signal API is a no-op and autofill support depends on the version.
  - In each, check: autofill offered on focus; autofill aborted by a button click; sign-up still works by typing an email; an orphaned passkey is hidden after "unknown passkey".

## Order

1. Autofill (step 1) and `signalUnknownCredential`: both independent and both visible to users.
2. Better error messages (step 4).
3. Once the account page and one-account-per-email exist: `excludeCredentials`, AAGUID display, and the other two signals.
