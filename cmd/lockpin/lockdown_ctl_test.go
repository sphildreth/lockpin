// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sphildreth/lockpin/internal/web"
)

func TestLockdownCTLSocketLimits(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "lockpin.ctl.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	lm := web.NewLockdownManager(nil, nil, nil, nil, nil, nil)
	cleanup, err := startLockdownControlSocket(ctx, sockPath, nil, lm, false)
	if err != nil {
		t.Fatalf("startLockdownControlSocket: %v", err)
	}
	defer cleanup()

	cases := []struct {
		name    string
		payload string
	}{
		{
			name:    "oversized json body",
			payload: `{"op":"freeze","reason":"` + strings.Repeat("A", 128<<10) + `"}`,
		},
		{
			name:    "trailing json token",
			payload: `{"op":"status"}{"op":"freeze"}`,
		},
		{
			name:    "oversized reason field",
			payload: `{"op":"freeze","reason":"` + strings.Repeat("B", maxLockdownCTLReasonLen+1) + `"}`,
		},
		{
			name:    "oversized op field",
			payload: `{"op":"` + strings.Repeat("x", maxLockdownCTLOpLen+1) + `"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
			if err != nil {
				t.Fatalf("dial unix socket: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = conn.Write([]byte(tc.payload))
			var resp lockdownCTLResponse
			if err := json.NewDecoder(conn).Decode(&resp); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if resp.OK {
				t.Fatalf("expected error response for %s, got ok=true", tc.name)
			}
		})
	}
}
