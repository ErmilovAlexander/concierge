package storage

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestWaitForDatabaseRetriesStartupWithoutDisablingTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	errorsByAttempt := []error{syscall.ECONNREFUSED, &pgconn.PgError{Code: "57P03"}, nil}
	calls := 0
	err := waitForDatabase(ctx, func(context.Context) error {
		err := errorsByAttempt[calls]
		calls++
		if err != nil {
			return fmt.Errorf("connect: %w", err)
		}
		return nil
	}, time.Millisecond)
	if err != nil || calls != 3 {
		t.Fatalf("expected PostgreSQL startup recovery, got %d attempts and %v", calls, err)
	}

	for _, invalid := range []error{x509.UnknownAuthorityError{}, &pgconn.PgError{Code: "28P01"}} {
		calls = 0
		err = waitForDatabase(ctx, func(context.Context) error {
			calls++
			return invalid
		}, time.Millisecond)
		if err != invalid || calls != 1 {
			t.Fatalf("permanent failure retried: %d attempts and %v", calls, err)
		}
	}
}

func TestWaitForDatabaseStopsWhenStartupIsCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := waitForDatabase(ctx, func(context.Context) error {
		cancel()
		return &pgconn.PgError{Code: "57P03"}
	}, time.Hour)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}
