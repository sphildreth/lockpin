// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/sphildreth/lockpin/internal/storage"
	"github.com/sphildreth/lockpin/internal/web"
)

const (
	maxLockdownCTLBodyBytes = 64 << 10
	maxLockdownCTLConns     = 16
	maxLockdownCTLOpLen     = 32
	maxLockdownCTLReasonLen = 512
	maxLockdownCTLActorLen  = 128
	maxLockdownCTLSourceLen = 128
)

type lockdownCTLRequest struct {
	Op             string `json:"op"` // status | freeze | evacuate | lift
	Reason         string `json:"reason,omitempty"`
	Actor          string `json:"actor,omitempty"`
	Source         string `json:"source,omitempty"`
	Confirm        string `json:"confirm,omitempty"`
	RevokeSessions bool   `json:"revoke_sessions,omitempty"`
}

type lockdownCTLResponse struct {
	OK     bool                       `json:"ok"`
	Error  string                     `json:"error,omitempty"`
	Status *lockdownStatusOutput      `json:"status,omitempty"`
	Result *storage.SetLockdownResult `json:"result,omitempty"`
}

type lockdownStatusOutput struct {
	Mode                string     `json:"mode"`
	Reason              string     `json:"reason"`
	Actor               string     `json:"actor"`
	Source              string     `json:"source"`
	EngagedAt           *time.Time `json:"engaged_at,omitempty"`
	UpdatedAt           time.Time  `json:"updated_at"`
	BootOverrideActive  bool       `json:"boot_override_active"`
	ActiveSessions      int        `json:"active_sessions"`
	ActiveRefreshGrants int        `json:"active_refresh_grants"`
	ActiveKIDs          []string   `json:"active_kids"`
}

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

func startLockdownControlSocket(ctx context.Context, sockPath string, store storage.Provider, lm *web.LockdownManager, legacyRS256 bool) (func(), error) {
	if sockPath == "" {
		return func() {}, nil
	}
	dir := filepath.Dir(sockPath)
	if err := ensurePrivateDir(dir); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(sockPath); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to remove non-socket file at control socket path %q", sockPath)
		}
		if err := os.Remove(sockPath); err != nil {
			return nil, fmt.Errorf("remove stale control socket %q: %w", sockPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat control socket path %q: %w", sockPath, err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen on control socket %q: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod control socket %q: %w", sockPath, err)
	}

	sem := make(chan struct{}, maxLockdownCTLConns)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
					return
				}
				continue
			}
			select {
			case sem <- struct{}{}:
				go func(c net.Conn) {
					defer func() { <-sem }()
					handleLockdownCTLConn(ctx, c, store, lm, legacyRS256)
				}(conn)
			default:
				_ = conn.SetDeadline(time.Now().Add(time.Second))
				_ = json.NewEncoder(conn).Encode(lockdownCTLResponse{OK: false, Error: "control socket busy"})
				_ = conn.Close()
			}
		}
	}()

	cleanup := func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		<-done
	}
	return cleanup, nil
}

func handleLockdownCTLConn(parent context.Context, conn net.Conn, store storage.Provider, lm *web.LockdownManager, legacyRS256 bool) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	uid, err := peerUID(conn)
	if err != nil || (uid != uint32(os.Geteuid()) && uid != 0) {
		_ = json.NewEncoder(conn).Encode(lockdownCTLResponse{OK: false, Error: "unauthorized control socket peer"})
		return
	}

	var req lockdownCTLRequest
	dec := json.NewDecoder(io.LimitReader(conn, maxLockdownCTLBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		_ = json.NewEncoder(conn).Encode(lockdownCTLResponse{OK: false, Error: "invalid control request"})
		return
	}
	if buffered, err := io.ReadAll(dec.Buffered()); err == nil && len(bytes.TrimSpace(buffered)) > 0 {
		_ = json.NewEncoder(conn).Encode(lockdownCTLResponse{OK: false, Error: "invalid control request: unexpected trailing data"})
		return
	}
	if len(req.Op) > maxLockdownCTLOpLen || len(req.Reason) > maxLockdownCTLReasonLen ||
		len(req.Actor) > maxLockdownCTLActorLen || len(req.Source) > maxLockdownCTLSourceLen {
		_ = json.NewEncoder(conn).Encode(lockdownCTLResponse{OK: false, Error: "invalid control request: field length exceeded"})
		return
	}

	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()

	var resp lockdownCTLResponse
	switch req.Op {
	case "status":
		status, err := buildLockdownStatus(ctx, store, lm, legacyRS256)
		if err != nil {
			resp = lockdownCTLResponse{OK: false, Error: err.Error()}
		} else {
			resp = lockdownCTLResponse{OK: true, Status: &status}
		}
	case "freeze", "evacuate", "lift":
		if req.Op == "evacuate" && req.Confirm != "EVACUATE" {
			resp = lockdownCTLResponse{OK: false, Error: "evacuate requires server-side confirmation (confirm: \"EVACUATE\")"}
			break
		}
		mode := req.Op
		if mode == "lift" {
			mode = storage.LockdownNormal
		}
		actor := fmt.Sprintf("control_socket:uid=%d", uid)
		res, err := lm.Transition(ctx, web.LockdownTransitionRequest{
			Mode:           mode,
			Reason:         req.Reason,
			Actor:          actor,
			Source:         "control_socket",
			RevokeSessions: req.RevokeSessions,
		})
		if err != nil {
			resp = lockdownCTLResponse{OK: false, Error: err.Error()}
		} else {
			resp = lockdownCTLResponse{OK: true, Result: &res}
		}
	default:
		resp = lockdownCTLResponse{OK: false, Error: fmt.Sprintf("unknown op %q", req.Op)}
	}
	_ = json.NewEncoder(conn).Encode(resp)
}

func callLockdownControlSocket(sockPath string, req lockdownCTLRequest) (*lockdownCTLResponse, bool) {
	if sockPath == "" {
		return nil, false
	}
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		return nil, false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, false
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}
	var resp lockdownCTLResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return nil, false
	}
	return &resp, true
}

func buildLockdownStatus(ctx context.Context, store storage.Provider, lm *web.LockdownManager, legacyRS256 bool) (lockdownStatusOutput, error) {
	st, err := store.GetLockdownState(ctx)
	if err != nil {
		return lockdownStatusOutput{}, err
	}
	stats, err := store.GetLockdownStats(ctx, time.Now().UTC())
	if err != nil {
		return lockdownStatusOutput{}, err
	}
	keys, err := store.ListSigningKeys(ctx)
	if err != nil {
		return lockdownStatusOutput{}, err
	}
	activeKIDs := make([]string, 0, len(keys))
	for _, k := range keys {
		if k.Status == storage.KeyStatusActive {
			if k.Alg == "RS256" && !legacyRS256 {
				continue
			}
			activeKIDs = append(activeKIDs, k.KID)
		}
	}
	bootOverride := false
	if lm != nil {
		bootOverride = lm.BootOverrideActive()
	}
	return lockdownStatusOutput{
		Mode:                st.Mode,
		Reason:              st.Reason,
		Actor:               st.Actor,
		Source:              st.Source,
		EngagedAt:           st.EngagedAt,
		UpdatedAt:           st.UpdatedAt,
		BootOverrideActive:  bootOverride,
		ActiveSessions:      stats.ActiveSessions,
		ActiveRefreshGrants: stats.ActiveRefreshGrants,
		ActiveKIDs:          activeKIDs,
	}, nil
}
