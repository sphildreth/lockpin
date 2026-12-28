// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"strings"

	"golang.org/x/text/unicode/norm"
)

// NormalizeUsername canonicalizes a username via Unicode NFKC normalization,
// surrounding whitespace trimming, and lowercasing for case-insensitive uniqueness.
func NormalizeUsername(raw string) string {
	return strings.ToLower(strings.TrimSpace(norm.NFKC.String(raw)))
}
