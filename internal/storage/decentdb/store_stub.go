// SPDX-License-Identifier: Apache-2.0
//go:build nodecentdb

// Package decentdb is compiled out when building with -tags nodecentdb.
package decentdb

import (
	"context"

	"github.com/sphildreth/lockpin/internal/storage"
)

// Open returns ErrDecentDBDisabled in nodecentdb builds.
func Open(ctx context.Context, dbPath string) (storage.Provider, error) {
	return nil, storage.ErrDecentDBDisabled
}

// OpenRaw returns ErrDecentDBDisabled in nodecentdb builds.
func OpenRaw(ctx context.Context, dbPath string) (storage.Provider, error) {
	return nil, storage.ErrDecentDBDisabled
}
