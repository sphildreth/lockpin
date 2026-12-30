// SPDX-License-Identifier: Apache-2.0
//go:build nodecentdb

// Package decentdb is compiled out when building with -tags nodecentdb.
package decentdb

import (
	"context"

	"github.com/sphildreth/lockpin/internal/storage"
)

// OpenOptions configures optional DecentDB engine parameters.
type OpenOptions struct {
	EncryptionKeyHex string
}

// Open returns ErrDecentDBDisabled in nodecentdb builds.
func Open(ctx context.Context, dbPath string) (storage.Provider, error) {
	return nil, storage.ErrDecentDBDisabled
}

// OpenWithOptions returns ErrDecentDBDisabled in nodecentdb builds.
func OpenWithOptions(ctx context.Context, dbPath string, opts OpenOptions) (storage.Provider, error) {
	return nil, storage.ErrDecentDBDisabled
}

// OpenRaw returns ErrDecentDBDisabled in nodecentdb builds.
func OpenRaw(ctx context.Context, dbPath string) (storage.Provider, error) {
	return nil, storage.ErrDecentDBDisabled
}

// OpenRawWithOptions returns ErrDecentDBDisabled in nodecentdb builds.
func OpenRawWithOptions(ctx context.Context, dbPath string, opts OpenOptions) (storage.Provider, error) {
	return nil, storage.ErrDecentDBDisabled
}
