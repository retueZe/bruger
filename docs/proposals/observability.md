# Proposal: observability

## Problem

Today the only signal from the backend is about 30 free-text `log.Printf` lines. Questions that matter in production can't be answered:

- How many verification emails failed today, and why?
- Is the email relay filling up? Is the send budget running out?
- Did failed logins jump in the last hour?
- Are code-replay detections happening, which would point to stolen codes?
- Is KMS slow or throttling?

Some events need someone to react to them, such as "send budget exhausted". Right now they are log lines nobody watches.

## Goals

- **One structured log line per event,** with a request ID linking nginx and the backend.
- **Metrics** for traffic, errors, email delivery, logins, tokens, KMS and the database.
- **A small set of alerts** someone acts on.
- **No personal data** in logs or metrics: no email addresses, tokens, codes, session IDs or raw IP addresses in the backend.

## Design

### 1. Structured logs with `log/slog`

Use the standard library's `log/slog`, so there's no new dependency:

- `main` installs `slog.NewJSONHandler(os.Stdout, ...)` as the default logger. Existing `log.Printf` calls become `slog.Error` or `slog.Info` with attributes, for example `slog.Error("email send failed", "error", err)`.
- Every line from a request carries `request_id`, read from the request context (see 2).
- **Allowed fields:**
  - `route` (the matched pattern from `r.Pattern`, not the raw URL, which can contain codes);
  - `status`, `duration_ms`, `error`;
  - `client_id` (public);
  - `user_id` (a random ID, but still personal data, so only at debug level).
- **Never logged:** emails, tokens, codes, cookies, passkey signatures, query strings.
- One access-log line per request from a middleware: route, method, status, duration.

### 2. Request IDs

- In nginx, add `proxy_set_header X-Request-Id $request_id;` in `location /` and add `$request_id` to the access log format.
- A backend middleware takes `X-Request-Id`, accepting it only if it is 32 hex characters. Otherwise it generates one. It stores the ID in the request context and returns it in the `X-Request-Id` response header.
- Error pages can show it ("Reference: …"), so a support request can be traced through nginx and backend logs.

### 3. Metrics

Use Prometheus `client_golang` (one new dependency). Serve it on a separate plain-HTTP listener (`METRICS_ADDR`, for example `:9100`). That listener is reachable only on the internal network and is never proxied by nginx.

| Metric | Labels | Source |
|---|---|---|
| `http_requests_total` | `route`, `method`, `status` | middleware |
| `http_request_duration_seconds` (histogram) | `route` | middleware |
| `email_sends_total` | `result` = `sent`/`failed`/`timeout` | relay callback in [app/email.go](../../app/email.go) |
| `email_send_duration_seconds` (histogram) | | relay callback |
| `email_refusals_total` | `reason` = `relay_full`/`budget`/`recipient_limit` | `EmailService.Set` |
| `email_relay_pending` (gauge) | | new `Relay.Pending()`, which returns `len(pending)` |
| `email_budget_tokens` (gauge) | | new `TokenBucket.Available()` |
| `logins_total` | `result` = `success`/`registered`/`credential_not_found`/`rejected`/`invalid`/`session_expired` | `PasskeyController`, mapped from the errors `loginErrorMessage` already sorts |
| `tokens_issued_total` | `grant_type`, `kid` | `TokenService` |
| `token_errors_total` | `error` | `TokenController` |
| `code_replays_total` | | `ErrTokenCodeRedeemed` path |
| `kms_requests_total` | `operation`, `result` | KMS adapters |
| `kms_request_duration_seconds` (histogram) | `operation` | KMS adapters |
| `db_transaction_retries_total` | `operation` | wherever `ErrTransactionFailed` is retried |
| `security_event_future_partitions` (gauge) | | backend, every 10 minutes: counts `security_event` partitions that start after the current month, using the catalog query from the cleanup worker ([security-events.md](security-events.md)) |
| Go runtime and process metrics | | default collectors |

Every label value comes from a fixed list, so the number of series stays bounded. Never put user IDs, client IDs or IP addresses in labels.

**Where to instrument.** To keep `app` free of a metrics library, add a port with a few methods named after domain events:

```go
type Telemetry interface {
	EmailSent(result string, duration time.Duration)
	EmailRefused(reason string)
	LoginFinished(result string)
	TokenIssued(grantType, kid string)
	CodeReplayed()
}
```

`adapters/prometheus.go` implements it, and tests use a no-op or recording fake. HTTP and KMS metrics stay in middleware and adapters, which already sit at the edges.

**Cleanup job.** It runs as a one-shot container, so there's nothing to scrape. It logs one structured line per run instead, with rows deleted per table, `security_event` partitions created and dropped, and the duration.

The partition alert below doesn't use that line. If the job stops running, there's no line to alert on, and a stopped job is exactly how partitions run out. So the backend measures the partitions themselves.

### 4. Alerts

Start with alerts that someone has to act on:

| Alert | Condition | Meaning |
|---|---|---|
| Send budget exhausted | `increase(email_refusals_total{reason="budget"}[5m]) > 0` | abuse, or the budget is too small |
| Relay saturated | `email_relay_pending / capacity > 0.8` for 5m | SMTP or SES is slow or down |
| Email failures | failed / all sends > 10% over 15m | provider problem or bad credentials |
| Code replay | `increase(code_replays_total[15m]) > 0` | possible stolen authorization code |
| Login failure spike | `rejected` + `invalid` logins over 10× the weekly baseline | credential stuffing or a broken client |
| KMS errors | error ratio > 1% over 5m | throttling or permissions |
| Server errors | 5xx share > 1% over 5m | |
| Backend unhealthy | the `/health` probe fails | database unreachable |
| Event partitions running out | `security_event_future_partitions < 2` | the cleanup job stopped creating partitions at least a month ago. Normally 3 exist. Logins fail once the current month has no partition, about two months after the alert. |

### 5. Tracing

Not now. With a single backend and one database, request IDs plus logs are enough. Add OpenTelemetry tracing once more services take part in a request.

## Alternative: CloudWatch instead of Prometheus

Production already runs on AWS (KMS, and SES later). CloudWatch's *embedded metric format* reads metrics out of the same JSON log lines, so you don't run a Prometheus server or a separate metrics listener. In that case the `Telemetry` adapter writes EMF log records instead. The trade-offs:

- **CloudWatch:** less infrastructure, with a cost per metric and per alarm.
- **Prometheus:** free to run locally and in any environment, but needs a server and dashboards (Grafana).

The port above keeps this decision reversible.

## Local development

Add `prometheus` and `grafana` services to `deploy/compose.yaml` under a profile (`docker compose --profile observability up`), with a scrape config and a starter dashboard. They stay off by default.

## Rollout

1. `slog`, request IDs and access logs. No new dependency, and debugging improves right away.
2. The `Telemetry` port, the Prometheus adapter and the metrics listener.
3. Dashboards and alert rules, once production monitoring is chosen.

## Open questions

- Prometheus/Grafana or CloudWatch in production?
- Where do alerts go (email, Slack, a pager)?
- Should nginx access logs keep full client IPs, and for how long? They are personal data. The backend never needs them for metrics.
