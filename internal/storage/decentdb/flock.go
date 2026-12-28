// SPDX-License-Identifier: Apache-2.0
//go:build !nodecentdb

package decentdb

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/sphildreth/lockpin/internal/storage"
)

func acquireVolumeLock(dbPath string) (*os.File, error) {
	lockPath := dbPath + ".lock"
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("create decentdb directory: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open decentdb lock file %q: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, storage.ErrVolumeLocked
		}
		return nil, fmt.Errorf("lock decentdb volume %q: %w", lockPath, err)
	}
	return f, nil
}
