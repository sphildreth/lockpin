// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"os"
	"testing"

	"github.com/sphildreth/lockpin/internal/storage"
	"github.com/sphildreth/lockpin/internal/storage/contracttest"
)

func TestPostgresContract(t *testing.T) {
	dsn := os.Getenv("LOCKPIN_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("LOCKPIN_TEST_POSTGRES_DSN not set; run with a PostgreSQL instance to execute contract tests")
	}

	contracttest.Run(t, func(t *testing.T) storage.Provider {
		t.Helper()
		ctx := context.Background()
		s, err := OpenRaw(ctx, dsn, 15)
		if err != nil {
			t.Fatalf("OpenRaw postgres: %v", err)
		}
		// Reset public schema for isolated subtest state.
		if _, err := s.db.ExecContext(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
			_ = s.Close()
			t.Fatalf("reset schema: %v", err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	})
}
