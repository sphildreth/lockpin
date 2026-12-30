// SPDX-License-Identifier: Apache-2.0
//go:build !linux

package main

import (
	"errors"
	"net"
)

func peerUID(conn net.Conn) (uint32, error) {
	return 0, errors.New("peer credential inspection unsupported on this platform")
}
