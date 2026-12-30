package main

import (
	"bruger/adapters"
	"bruger/app"
	"context"
	"log"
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
	os.Exit(run())
}

func run() int {
	databaseUrl := os.Getenv("DATABASE_URL")
	if databaseUrl == "" {
		log.Print("loading settings error: missing environment variables: DATABASE_URL")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := connect(ctx, databaseUrl)
	if err != nil {
		log.Print("connecting to database error: ", err)
		return 1
	}
	defer pool.Close()

	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	service := app.NewCleanupService(adapters.NewYsqlClient(pool, nil), adapters.NewSystemTimeProvider(), grace, batchSize)
	result, err := service.Run(ctx)
	if result.Total() > 0 {
		log.Printf("deleted %d authorization sessions, %d authorization codes, %d user sessions, %d email verification windows, %d account sessions, %d email changes, %d account undos",
			result.AuthorizationSessions, result.AuthorizationCodes, result.UserSessions, result.EmailVerificationWindows,
			result.AccountSessions, result.EmailChanges, result.AccountUndos)
	}
	if err != nil {
		log.Print("cleanup error: ", err)
		return 1
	}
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
