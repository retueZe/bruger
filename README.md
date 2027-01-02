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

```sh
docker compose -f deploy/compose.yaml exec backend ./admin client add -name "My app" -redirect-uri https://my-app.test/callback
```

This prints the client ID and the client secret. Copy the secret, because it can't be shown again.

- **`-name`** is what users see when they sign in.
- **`-redirect-uri`** has to be exactly what the app sends.
- **`-audience`** names an API that accepts the app's access tokens. It is optional, and you can repeat it.

To replace a secret without downtime, run `client rotate-secret`, give the app the new secret, then run `client drop-old-secrets`.

The account page is a client too, but without a secret. Every environment needs its row before the first start, as in [deploy/seed.sql](deploy/seed.sql).

Everything else is in `/.well-known/openid-configuration`. What apps should know:

- Only the authorization code flow is supported, with PKCE (`S256`) and a client secret.
- The scope has to include `openid email`. Other scopes are ignored.
- Every sign-in asks for a passkey, so `prompt=none` always fails with `login_required`.
- Access and ID tokens last 10 minutes. Each refresh returns a new refresh token, and the old one stops working.

## Admin commands

Start them in the running backend:

```sh
docker compose -f deploy/compose.yaml exec backend ./admin user show
```

With Kubernetes, use `kubectl exec -it <backend pod> -- ./admin user show`.

| Command | What it does |
|---|---|
| `user show` | asks for an email address, then shows the account with its passkeys and recent activity |
| `user show <account ID>` | the same for an ID, which apps know as `sub` |
| `user reset-passkeys <account ID>` | removes all passkeys, revokes all refresh tokens and emails the owner, who then creates a new passkey |
| `client add` | connects an app |
| `client rotate-secret <client ID>` | creates another secret; the old ones keep working |
| `client drop-old-secrets <client ID>` | makes every secret but the newest stop working |

After a reset, reading the owner's email is enough to take over the account. So first check that `user show` fits what the person asking for it says. Apps with their own sessions stay signed in.

The commands don't check who runs them. Limit who may run programs in the backend.

## Programs

| Program | When it runs |
|---|---|
| `bruger` | always |
| `cmd/outboxrelay` | always; sends the emails |
| `cmd/admin` | by hand; see above |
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

Run the unit tests with `go test ./...`. They don't need a database or any other service.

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
