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

func ensurePrivateDir(dir string) error {
	fi, err := os.Lstat(dir)
	switch {
	case err == nil:
		if !fi.IsDir() {
			return fmt.Errorf("path %q must be a dedicated directory", dir)
		}
		clean := filepath.Clean(dir)
		switch clean {
		case "/", "/tmp", "/var", "/var/lib", "/var/run", "/run", "/etc", "/usr", "/home", "/root", "/srv", "/opt":
			if fi.Mode().Perm()&0o077 != 0 {
				return fmt.Errorf("directory %q is a shared system directory; use a dedicated 0700 directory", dir)
			}
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("directory %q has mode %04o; group/world-writable directories are not allowed", dir, fi.Mode().Perm())
		}
		if fi.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(dir, 0o700); err != nil {
				return fmt.Errorf("directory %q requires 0700: %w", dir, err)
			}
		}
		return nil
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create private directory %q: %w", dir, err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("chmod new private directory %q: %w", dir, err)
		}
		return nil
	default:
		return fmt.Errorf("stat private directory %q: %w", dir, err)
	}
}

func acquireVolumeLock(dbPath string) (*os.File, error) {
	lockPath := dbPath + ".lock"
	dir := filepath.Dir(lockPath)
	if err := ensurePrivateDir(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open decentdb lock file %q: %w", lockPath, err)
	}
	_ = os.Chmod(lockPath, 0o600)
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, storage.ErrVolumeLocked
		}
		return nil, fmt.Errorf("lock decentdb volume %q: %w", lockPath, err)
	}
	return f, nil
}
