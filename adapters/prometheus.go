package adapters

import (
	"bruger/ports"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/smithy-go/middleware"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var _ ports.Telemetry = (*PrometheusMetrics)(nil)

type PrometheusMetrics struct {
	registry *prometheus.Registry

	httpRequests        *prometheus.CounterVec
	httpDuration        *prometheus.HistogramVec
	authorizeErrors     *prometheus.CounterVec
	logins              *prometheus.CounterVec
	tokensIssued        *prometheus.CounterVec
	tokenErrors         *prometheus.CounterVec
	codeReplays         prometheus.Counter
	emailRefusals       *prometheus.CounterVec
	emailSends          *prometheus.CounterVec
	emailDuration       prometheus.Histogram
	kmsRequests         *prometheus.CounterVec
	kmsDuration         *prometheus.HistogramVec
	transactionFailures *prometheus.CounterVec

	// vectors without labels, because a plain gauge would report a number even when nothing was measured
	outboxOldestDue  *prometheus.GaugeVec
	outboxDeadEvents *prometheus.GaugeVec
	futurePartitions *prometheus.GaugeVec
}

func NewPrometheusMetrics() *PrometheusMetrics {
	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	factory := promauto.With(registry)
	counter := func(name, help string, labels ...string) *prometheus.CounterVec {
		return factory.NewCounterVec(prometheus.CounterOpts{Name: name, Help: help}, labels)
	}
	gauge := func(name, help string) *prometheus.GaugeVec {
		return factory.NewGaugeVec(prometheus.GaugeOpts{Name: name, Help: help}, nil)
	}
	m := &PrometheusMetrics{
		registry: registry,

		httpRequests: counter("http_requests_total", "HTTP requests.", "route", "status"),
		httpDuration: factory.NewHistogramVec(prometheus.HistogramOpts{
			Name: "http_request_duration_seconds",
			Help: "Time to handle an HTTP request.",
		}, []string{"route"}),
		authorizeErrors: counter("authorize_errors_total", "Authorization requests answered by sending an error to the client.", "error"),
		logins:          counter("logins_total", "Finished sign-in and sign-up attempts.", "result"),
		tokensIssued:    counter("tokens_issued_total", "Successful token requests.", "grant_type", "kid"),
		tokenErrors:     counter("token_errors_total", "Failed token requests.", "error"),
		codeReplays:     factory.NewCounter(prometheus.CounterOpts{Name: "code_replays_total", Help: "Authorization codes used more than once."}),
		emailRefusals:   counter("email_refusals_total", "Emails that weren't accepted for sending.", "reason"),
		emailSends:      counter("email_sends_total", "Attempts to send an email.", "result"),
		emailDuration: factory.NewHistogram(prometheus.HistogramOpts{
			Name:    "email_send_duration_seconds",
			Help:    "Time to hand an email over to the SMTP server.",
			Buckets: []float64{.05, .1, .25, .5, 1, 2.5, 5, 10, 15},
		}),
		kmsRequests: counter("kms_requests_total", "Attempts to call KMS.", "operation", "result"),
		kmsDuration: factory.NewHistogramVec(prometheus.HistogramOpts{
			Name: "kms_request_duration_seconds",
			Help: "Time of one attempt to call KMS.",
		}, []string{"operation"}),
		transactionFailures: counter("db_transaction_failures_total", "Database transactions that another request got in the way of.", "reason"),

		outboxOldestDue:  gauge("outbox_oldest_due_seconds", "How long the oldest outbox event has been due."),
		outboxDeadEvents: gauge("outbox_dead_events", "Outbox events that won't be tried again."),
		futurePartitions: gauge("security_event_future_partitions", "Partitions of security events for the months after this one."),
	}

	// increase() misses the first event of a series that doesn't start at 0
	for _, code := range []string{"invalid_request", "invalid_scope", "login_required", "request_not_supported", "request_uri_not_supported", "server_error", "unsupported_response_type"} {
		m.authorizeErrors.WithLabelValues(code)
	}
	for _, code := range []string{"invalid_client", "invalid_grant", "invalid_request", "server_error", "unsupported_grant_type"} {
		m.tokenErrors.WithLabelValues(code)
	}
	for _, outcome := range []ports.LoginOutcome{
		ports.LoginSucceeded, ports.LoginRegistered, ports.LoginPasskeyNotFound, ports.LoginPasskeyRejected,
		ports.LoginPasskeyInvalid, ports.LoginSessionExpired, ports.LoginRefused, ports.LoginFailed,
	} {
		m.logins.WithLabelValues(string(outcome))
	}
	for _, reason := range []ports.EmailRefusal{ports.EmailRefusedByBudget, ports.EmailRefusedByRecipientLimit} {
		m.emailRefusals.WithLabelValues(string(reason))
	}
	for _, outcome := range []ports.EmailOutcome{ports.EmailSent, ports.EmailRetried, ports.EmailDropped, ports.EmailDead} {
		m.emailSends.WithLabelValues(string(outcome))
	}
	return m
}

// Listen serves the metrics until the process ends.
func (m *PrometheusMetrics) Listen(addr string) error {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{}))
	sv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		slog.Error("serving metrics failed", "error", sv.Serve(listener))
	}()
	return nil
}

func (m *PrometheusMetrics) HttpRequestFinished(route string, status int, duration time.Duration) {
	m.httpRequests.WithLabelValues(route, strconv.Itoa(status)).Inc()
	m.httpDuration.WithLabelValues(route).Observe(duration.Seconds())
}

func (m *PrometheusMetrics) AuthorizeRequestFailed(code string) {
	m.authorizeErrors.WithLabelValues(code).Inc()
}

func (m *PrometheusMetrics) LoginFinished(outcome ports.LoginOutcome) {
	m.logins.WithLabelValues(string(outcome)).Inc()
}

func (m *PrometheusMetrics) TokensIssued(grantType string, keyId string) {
	m.tokensIssued.WithLabelValues(grantType, keyId).Inc()
}

func (m *PrometheusMetrics) TokenRequestFailed(code string) {
	m.tokenErrors.WithLabelValues(code).Inc()
}

func (m *PrometheusMetrics) CodeReplayed() {
	m.codeReplays.Inc()
}

func (m *PrometheusMetrics) EmailRefused(reason ports.EmailRefusal) {
	m.emailRefusals.WithLabelValues(string(reason)).Inc()
}

func (m *PrometheusMetrics) EmailHandled(outcome ports.EmailOutcome) {
	m.emailSends.WithLabelValues(string(outcome)).Inc()
}

func (m *PrometheusMetrics) OutboxMeasured(oldestDue time.Duration, deadCount int64) {
	m.outboxOldestDue.WithLabelValues().Set(oldestDue.Seconds())
	m.outboxDeadEvents.WithLabelValues().Set(float64(deadCount))
}

// OutboxNotMeasured removes the gauges, because their last values would hide that something is wrong.
func (m *PrometheusMetrics) OutboxNotMeasured() {
	m.outboxOldestDue.Reset()
	m.outboxDeadEvents.Reset()
}

func (m *PrometheusMetrics) FuturePartitionsCounted(count int) {
	m.futurePartitions.WithLabelValues().Set(float64(count))
}

func (m *PrometheusMetrics) FuturePartitionsNotCounted() {
	m.futurePartitions.Reset()
}

func (m *PrometheusMetrics) ReportEmailBudget(available func() float64) {
	promauto.With(m.registry).NewGaugeFunc(prometheus.GaugeOpts{
		Name: "email_budget_tokens",
		Help: "Verification emails that can be sent right now.",
	}, available)
}

// InstrumentKms is an option of the KMS client. It counts every attempt, so failures are visible before the SDK stops
// retrying, and also when a retry succeeds.
func (m *PrometheusMetrics) InstrumentKms(o *kms.Options) {
	o.APIOptions = append(o.APIOptions, func(stack *middleware.Stack) error {
		return stack.Finalize.Insert(middleware.FinalizeMiddlewareFunc("Metrics", m.observeKms), "Retry", middleware.After)
	})
}

func (m *PrometheusMetrics) observeKms(ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler) (middleware.FinalizeOutput, middleware.Metadata, error) {
	start := time.Now()
	out, metadata, err := next.HandleFinalize(ctx, in)
	result := "ok"
	if err != nil {
		result = "error"
		if errors.Is(ctx.Err(), context.Canceled) {
			result = "canceled" // the client is gone, which says nothing about KMS
		}
	}
	operation := middleware.GetOperationName(ctx)
	m.kmsRequests.WithLabelValues(operation, result).Inc()
	m.kmsDuration.WithLabelValues(operation).Observe(time.Since(start).Seconds())
	return out, metadata, err
}

func (m *PrometheusMetrics) InstrumentEmailClient(client ports.EmailClient) ports.EmailClient {
	return instrumentedEmailClient{client, m.emailDuration}
}

type instrumentedEmailClient struct {
	ports.EmailClient
	duration prometheus.Histogram
}

func (c instrumentedEmailClient) Send(ctx context.Context, message *ports.EmailMessage) error {
	start := time.Now()
	err := c.EmailClient.Send(ctx, message)
	c.duration.Observe(time.Since(start).Seconds())
	return err
}

func (m *PrometheusMetrics) InstrumentDbClient(client ports.DbClient) ports.DbClient {
	return instrumentedDbClient{client, m.transactionFailures}
}

type instrumentedDbClient struct {
	ports.DbClient
	failures *prometheus.CounterVec
}

func (c instrumentedDbClient) Connect(ctx context.Context, cb func(conn ports.DbConnection) error) error {
	return c.DbClient.Connect(ctx, func(conn ports.DbConnection) error {
		return cb(instrumentedDbConnection{conn, c.failures})
	})
}

type instrumentedDbConnection struct {
	ports.DbConnection
	failures *prometheus.CounterVec
}

func (c instrumentedDbConnection) Transact(ctx context.Context, cb func(tx ports.Transaction)) (int64, error) {
	rowsAffected, err := c.DbConnection.Transact(ctx, cb)
	if errors.Is(err, ports.ErrTransactionFailed) {
		c.failures.WithLabelValues(transactionFailureReason(err)).Inc()
	}
	return rowsAffected, err
}

func transactionFailureReason(err error) string {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	switch {
	case !ok:
		return "no_rows" // another request has already changed or deleted the row
	case pgErr.Code == "23505":
		return "duplicate"
	default:
		return "conflict"
	}
}
