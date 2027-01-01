package main

import (
	"bruger/adapters"
	"bruger/app"
	"bruger/utils"
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	batchSize         = 32
	concurrencyLimit  = 8
	connectTimeout    = 30 * time.Second
	runTimeout        = 2 * time.Minute
	pollInterval      = time.Second
	errorInterval     = 10 * time.Second
	awsRequestTimeout = 3 * time.Second // without it, requests wait for as long as the user does when KMS cannot be reached
)

func main() {
	utils.InitLogging()
	os.Exit(run())
}

func run() int {
	s, err := loadSettings()
	if err != nil {
		slog.Error("loading settings failed", "error", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := connect(ctx, s.databaseUrl)
	if err != nil {
		slog.Error("connecting to the database failed", "error", err)
		return 1
	}
	defer pool.Close()

	timeProvider := adapters.NewSystemTimeProvider()
	awsConfig, err := config.LoadDefaultConfig(ctx, config.WithHTTPClient(awshttp.NewBuildableClient().WithTimeout(awsRequestTimeout)))
	if err != nil {
		slog.Error("loading the AWS configuration failed", "error", err)
		return 1
	}
	metrics := adapters.NewPrometheusMetrics()
	// no MAC key: the relay only decrypts events
	kmsClient, err := adapters.NewAwsKmsClient(kms.NewFromConfig(awsConfig, metrics.InstrumentKms), s.kmsDataKeyId, "", timeProvider, adapters.DekCacheLimits{
		MaxAge:     5 * time.Minute,
		MaxUses:    1 << 20,
		MaxEntries: 1000,
	})
	if err != nil {
		slog.Error("initializing the KMS client failed", "error", err)
		return 1
	}

	if err := metrics.Listen(s.metricsAddr); err != nil {
		slog.Error("serving metrics failed", "error", err)
		return 1
	}

	service := app.NewOutboxService(adapters.NewYsqlClient(pool, kmsClient), metrics.InstrumentEmailClient(newEmailClient(s)), timeProvider, metrics, batchSize, concurrencyLimit)
	slog.Info("outbox relay started")
	relay(ctx, service)
	slog.Info("outbox relay stopped")
	return 0
}

func relay(ctx context.Context, service *app.OutboxService) {
	for {
		count, err := runBatch(ctx, service)
		var delay time.Duration
		if err != nil {
			slog.Error("handling outbox events failed", "error", err)
			delay = errorInterval
		} else if count == 0 {
			delay = pollInterval
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func runBatch(ctx context.Context, service *app.OutboxService) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	return service.Run(ctx)
}

type settings struct {
	databaseUrl  string
	metricsAddr  string
	kmsDataKeyId string
	smtpAddr     string
	smtpHost     string
	smtpUsername string
	smtpPassword string
	smtpStartTls bool
}

func loadSettings() (settings, error) {
	var missing []string
	required := func(name string) string {
		value := os.Getenv(name)
		if value == "" {
			missing = append(missing, name)
		}
		return value
	}
	s := settings{
		databaseUrl:  required("DATABASE_URL"),
		metricsAddr:  required("METRICS_ADDR"),
		kmsDataKeyId: required("KMS_DATA_KEY_ID"),
		smtpAddr:     required("SMTP_ADDR"),
		smtpUsername: os.Getenv("SMTP_USERNAME"),
		smtpPassword: os.Getenv("SMTP_PASSWORD"),
		smtpStartTls: true,
	}
	if len(missing) > 0 {
		return settings{}, fmt.Errorf("missing environment variables: %s", strings.Join(missing, ", "))
	}
	host, _, err := net.SplitHostPort(s.smtpAddr)
	if err != nil {
		return settings{}, fmt.Errorf("SMTP_ADDR: %w", err)
	}
	s.smtpHost = host
	if value := os.Getenv("SMTP_STARTTLS"); value != "" {
		if s.smtpStartTls, err = strconv.ParseBool(value); err != nil {
			return settings{}, fmt.Errorf("SMTP_STARTTLS: %w", err)
		}
	}
	return s, nil
}

func newEmailClient(s settings) *adapters.SmtpEmailClient {
	var auth smtp.Auth
	if s.smtpUsername != "" {
		auth = smtp.PlainAuth("", s.smtpUsername, s.smtpPassword, s.smtpHost)
	}
	var tlsConfig *tls.Config
	if s.smtpStartTls {
		tlsConfig = &tls.Config{ServerName: s.smtpHost, MinVersion: tls.VersionTLS12}
	}
	return adapters.NewSmtpEmailClient(s.smtpAddr, auth, tlsConfig)
}

func connect(ctx context.Context, databaseUrl string) (*pgxpool.Pool, error) {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()

	pool, err := pgxpool.New(ctx, databaseUrl)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}
