package storage

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

//go:embed migrations/*.sql
var migrations embed.FS

func Open(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	return open(ctx, dsn, false)
}

// OpenAtStartup waits for a verified PostgreSQL endpoint up to the caller's deadline.
func OpenAtStartup(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	return open(ctx, dsn, true)
}

func open(ctx context.Context, dsn string, startup bool) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("invalid database configuration")
	}
	if cfg.ConnConfig.TLSConfig == nil || cfg.ConnConfig.TLSConfig.InsecureSkipVerify ||
		len(cfg.ConnConfig.Fallbacks) != 0 {
		return nil, fmt.Errorf("database connection requires sslmode=verify-full and a single endpoint")
	}
	cfg.MaxConns = 12
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if startup {
		err = waitForDatabase(ctx, pool.Ping, time.Second)
	} else {
		err = pool.Ping(ctx)
	}
	if err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

func waitForDatabase(ctx context.Context, ping func(context.Context) error, interval time.Duration) error {
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := ping(attempt)
		cancel()
		if err == nil || !transientDatabaseStartupError(err) {
			return err
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return ctx.Err()
}

func transientDatabaseStartupError(err error) bool {
	var server *pgconn.PgError
	if errors.As(err, &server) {
		return server.Code == "57P03" // cannot_connect_now, including PostgreSQL recovery at startup
	}
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ETIMEDOUT) || errors.Is(err, context.DeadlineExceeded)
}

// Migrate holds the same session lock for the entire migration run on every replica.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	lock, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer func() {
		// Closing the dedicated session releases the advisory lock on every exit.
		lock.Hijack().Close(context.Background())
	}()
	if _, err := lock.Exec(ctx, "SELECT pg_advisory_lock(6800149135249)"); err != nil {
		return err
	}
	db := stdlib.OpenDBFromPool(pool)
	defer db.Close()
	return migrate(ctx, db)
}

func migrate(ctx context.Context, db *sql.DB) error {
	goose.SetBaseFS(migrations)
	if err := goose.SetDialect("postgres"); err != nil {
		return err
	}
	return goose.UpContext(ctx, db, "migrations")
}

func Rollback(tx pgx.Tx) {
	_ = tx.Rollback(context.Background())
}
