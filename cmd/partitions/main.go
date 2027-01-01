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

	service := app.NewPartitionService(adapters.NewYsqlClient(pool, nil), adapters.NewSystemTimeProvider())
	result, err := service.Run(ctx)
	attrs := []any{
		"duration_ms", time.Since(start).Milliseconds(),
		"created", len(result.Created),
		"dropped", len(result.Dropped),
		"future", result.FutureCount,
	}
	if err != nil {
		slog.Error("maintaining partitions failed", append(attrs, "error", err)...)
		return 1
	}
	slog.Info("maintaining partitions finished", attrs...)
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
