# bruger

An OpenID Connect identity provider with passkeys instead of passwords. Signing up and recovering from a lost passkey work through a link sent by email.

Single logout is not a goal. Each app keeps its own session and ends it itself.

## Run it locally

You need Docker and [mkcert](https://github.com/FiloSottile/mkcert).

1. Add this line to your hosts file:

```
127.0.0.1 bruger.test
```

2. Create the certificates. This also makes your browser trust them.

```sh
mkcert -install
mkcert -cert-file deploy/cert.pem -key-file deploy/key.pem bruger.test
cp "$(mkcert -CAROOT)/rootCA.pem" deploy/ca.pem
```

Do this before the first start. If the files are missing, Docker creates directories with their names, and you have to delete those first.

3. Start everything:

```sh
docker compose -f deploy/compose.yaml up -d --build
```

| Address | What it is |
|---|---|
| https://bruger.test:8000/account | account page |
| http://localhost:8001 | Mailpit, which catches all emails |
| http://localhost:8002 | Grafana dashboard |

To send real emails instead, copy `deploy/.env.example` to `deploy/.env` and fill in the SMTP settings.

Compose is for local development only.

## Try a sign-in

The scripts in `tests/` act as an app. They need Bash, curl and OpenSSL.

1. Run `tests/authorize.sh` and open the address it prints.
2. Sign in. The browser then shows an error, because nothing runs at the test app's address. Copy `code` from the address bar.
3. Exchange it within 5 minutes: `tests/token.sh <code>`.
4. Use the tokens from the response: `tests/userinfo.sh <access token>`, `tests/refresh.sh <refresh token>`, `tests/revoke.sh <refresh token>`.

## Connect an app

The app needs a row in the `client` table. [deploy/seed.sql](deploy/seed.sql) has an example.

- **`id`** is 12 bytes. The app sends it as `client_id` in base64url: `local-client` becomes `bG9jYWwtY2xpZW50`.
- **`hashed_secrets`** are SHA-256 hashes, so use long random secrets. Several can be valid at once, which lets you replace one without downtime.
- **`redirect_uri`** has to match exactly.
- **`audience`** lists the APIs that accept the app's access tokens.

Everything else is in `/.well-known/openid-configuration`. What apps should know:

- Only the authorization code flow is supported, with PKCE (`S256`) and a client secret.
- The scope has to include `openid email`. Other scopes are ignored.
- Every sign-in asks for a passkey, so `prompt=none` always fails with `login_required`.
- Access and ID tokens last 10 minutes. Each refresh returns a new refresh token, and the old one stops working.

## Programs

| Program | When it runs |
|---|---|
| `bruger` | always |
| `cmd/outboxrelay` | always; sends the emails |
| `cmd/cleanup` | on a schedule; deletes expired rows |
| `cmd/partitions` | daily, and before the first start; creates and drops the monthly partitions of `security_event` |
| `cmd/jwks` | after every change to the signing keys; publishes the public keys to S3 |

They are configured with environment variables and say which ones are missing. [deploy/compose.yaml](deploy/compose.yaml) sets all the required ones.

The proxy in front has to do what [deploy/nginx.conf](deploy/nginx.conf) does: limit requests per IP address, add the client's address to the end of `X-Forwarded-For`, and serve the static files, the public keys and the discovery document from S3. Locally, [deploy/init.sh](deploy/init.sh) uploads them.

## Work on the code

You need the Go version from [go.mod](go.mod). Some files are generated and not in git, so run this first, and again after changing a `.templ`, `.css` or `.js` file:

```sh
go generate .
```

The Docker build does this itself.

| Directory | Contents |
|---|---|
| `domain/` | entities and value objects |
| `app/` | the use cases |
| `ports/` | interfaces to everything outside |
| `adapters/` | their implementations: database, KMS, email, metrics |
| `controllers/` | HTTP handlers |
| `pages/`, `layouts/`, `components/` | HTML templates with their styles and scripts |
| `db/` | database schema |
| `deploy/` | local environment, alerts and dashboard |
