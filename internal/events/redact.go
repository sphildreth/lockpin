// SPDX-License-Identifier: Apache-2.0

package events

import (
	"encoding/json"
	"strings"

	"github.com/sphildreth/lockpin/internal/storage"
)

const RedactedValue = "[REDACTED]"

var sensitiveSubstrings = []string{
	"password",
	"secret",
	"token",
	"auth_code",
	"recovery_code",
	"totp",
	"private_key",
	"master_key",
	"authorization",
	"cookie",
	"credential",
	"client_secret",
}

func isSensitiveKey(key string) bool {
	lower := strings.ToLower(key)
	if lower == "code" || lower == "otp" || lower == "nonce" {
		return true
	}
	for _, sub := range sensitiveSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// RedactMap recursively replaces sensitive field values with "[REDACTED]".
func RedactMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if isSensitiveKey(k) {
			out[k] = RedactedValue
			continue
		}
		out[k] = redactValue(v)
	}
	return out
}

func redactValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return RedactMap(x)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactValue(item)
		}
		return out
	default:
		return v
	}
}

// RedactJSON parses a JSON object string and redacts any sensitive keys.
func RedactJSON(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return "{}"
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return "{}"
	}
	b, err := json.Marshal(RedactMap(m))
	if err != nil {
		return "{}"
	}
	return string(b)
}

// SanitizeAuditEvent scrubs sensitive keys from ev.MetadataJSON before storage or export.
func SanitizeAuditEvent(ev storage.AuditEvent) storage.AuditEvent {
	ev.MetadataJSON = RedactJSON(ev.MetadataJSON)
	return ev
}
