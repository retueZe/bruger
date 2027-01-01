package main

import (
	"bruger/adapters"
	"bruger/app"
	"bruger/utils"
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	grace          = time.Minute
	batchSize      = 1000
	connectTimeout = 30 * time.Second
	runTimeout     = 10 * time.Minute
)

func main() {
	utils.InitLogging()
	os.Exit(run())
}

func run() int {
	start := time.Now()
	databaseUrl := os.Getenv("DATABASE_URL")
	if databaseUrl == "" {
		slog.Error("loading settings failed", "error", "missing environment variables: DATABASE_URL")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := connect(ctx, databaseUrl)
	if err != nil {
		slog.Error("connecting to the database failed", "error", err)
		return 1
	}
	defer pool.Close()

	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	service := app.NewCleanupService(adapters.NewYsqlClient(pool, nil), adapters.NewSystemTimeProvider(), grace, batchSize)
	result, err := service.Run(ctx)
	attrs := []any{
		"duration_ms", time.Since(start).Milliseconds(),
		"authorization_sessions", result.AuthorizationSessions,
		"authorization_codes", result.AuthorizationCodes,
		"user_sessions", result.UserSessions,
		"email_verification_windows", result.EmailVerificationWindows,
		"account_sessions", result.AccountSessions,
		"email_changes", result.EmailChanges,
		"account_undos", result.AccountUndos,
	}
	if err != nil {
		slog.Error("cleanup failed", append(attrs, "error", err)...)
		return 1
	}
	slog.Info("cleanup finished", attrs...)
	return 0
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
