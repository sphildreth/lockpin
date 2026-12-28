// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

var (
	uuidMu     sync.Mutex
	uuidLastMS int64
	uuidSeq    uint16
)

// NewUUIDv7 generates a monotonically ordered RFC 9562 UUIDv7 string.
func NewUUIDv7() string {
	var b [16]byte
	if _, err := rand.Read(b[6:]); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}

	uuidMu.Lock()
	nowMS := time.Now().UnixMilli()
	if nowMS <= uuidLastMS {
		uuidSeq = (uuidSeq + 1) & 0x0fff
		if uuidSeq == 0 {
			uuidLastMS++
		}
		nowMS = uuidLastMS
	} else {
		uuidLastMS = nowMS
		uuidSeq = uint16(b[6]&0x0f)<<8 | uint16(b[7])
	}
	seq := uuidSeq
	uuidMu.Unlock()

	// 48-bit Unix epoch milliseconds.
	b[0] = byte(nowMS >> 40)
	b[1] = byte(nowMS >> 32)
	b[2] = byte(nowMS >> 24)
	b[3] = byte(nowMS >> 16)
	b[4] = byte(nowMS >> 8)
	b[5] = byte(nowMS)

	// Version 7 (0111) + 12-bit monotonic sequence.
	b[6] = 0x70 | byte((seq>>8)&0x0f)
	b[7] = byte(seq)

	// Variant RFC 4122/9562 (10xx).
	b[8] = (b[8] & 0x3f) | 0x80

	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], b[10:16])
	return string(out[:])
}

// IsValidUUID reports whether s is a canonical hyphenated 36-character hex UUID.
func IsValidUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			c := s[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}
