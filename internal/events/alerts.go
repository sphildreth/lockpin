// SPDX-License-Identifier: Apache-2.0

package events

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
)

const maxDedupEntries = 1024

// OutboxEnqueuer is the narrow interface used by AlertEnqueuer to queue alerts.
type OutboxEnqueuer interface {
	EnqueueOutbox(ctx context.Context, msg storage.OutboxMessage) error
}

// AlertEnqueuer filters alertable security events against the configured allowlist,
// suppresses duplicates within the dedup window, and enqueues alert.security rows
// into the transactional outbox.
type AlertEnqueuer struct {
	store       OutboxEnqueuer
	enabled     bool
	issuer      string
	dedupWindow time.Duration
	allowed     map[string]struct{}
	logger      *slog.Logger
	nowFunc     func() time.Time

	mu      sync.Mutex
	entries map[string]*dedupEntry
}

type dedupEntry struct {
	expiresAt  time.Time
	suppressed int
}

// NewAlertEnqueuer constructs an AlertEnqueuer for Telegram security alerts.
func NewAlertEnqueuer(store OutboxEnqueuer, cfg config.TelegramConfig, issuer string, logger *slog.Logger) *AlertEnqueuer {
	if logger == nil {
		logger = slog.Default()
	}
	allowed := make(map[string]struct{}, len(cfg.Events))
	for _, ev := range cfg.Events {
		ev = strings.TrimSpace(ev)
		if ev != "" {
			allowed[ev] = struct{}{}
		}
	}
	return &AlertEnqueuer{
		store:       store,
		enabled:     cfg.Enabled,
		issuer:      issuer,
		dedupWindow: cfg.DedupWindow.Std(),
		allowed:     allowed,
		logger:      logger,
		nowFunc:     func() time.Time { return time.Now().UTC() },
		entries:     make(map[string]*dedupEntry),
	}
}

// Notify enqueues an alert.security outbox message if enabled, allowlisted, and not
// suppressed by the dedup cooldown. Failures are logged and never fail the caller.
func (a *AlertEnqueuer) Notify(ctx context.Context, alert AlertPayload) {
	if a == nil || !a.enabled || a.store == nil {
		return
	}
	evType := strings.TrimSpace(alert.EventType)
	if evType == "" {
		return
	}
	if _, ok := a.allowed[evType]; !ok {
		return
	}

	now := a.nowFunc()
	if alert.OccurredAt.IsZero() {
		alert.OccurredAt = now
	}
	if alert.Issuer == "" {
		alert.Issuer = a.issuer
	}

	suppressed, send := a.checkDedup(evType, alert.Target, alert.IPAddr, now)
	if !send {
		return
	}
	alert.SuppressedCount = suppressed

	raw, err := json.Marshal(alert)
	if err != nil {
		a.logger.Warn("failed to marshal security alert", "event_type", evType, "err", err)
		return
	}
	msg := storage.OutboxMessage{
		ID:            crypto.NewUUIDv7(),
		Topic:         "alert.security",
		PayloadJSON:   string(raw),
		NextAttemptAt: now,
	}
	if err := a.store.EnqueueOutbox(ctx, msg); err != nil {
		a.logger.Warn("failed to enqueue security alert", "event_type", evType, "err", err)
	}
}

func (a *AlertEnqueuer) checkDedup(eventType, target, ipAddr string, now time.Time) (suppressed int, send bool) {
	if a.dedupWindow <= 0 {
		return 0, true
	}
	key := eventType + "|" + target + "|" + ipAddr

	a.mu.Lock()
	defer a.mu.Unlock()

	if e, ok := a.entries[key]; ok {
		if now.Before(e.expiresAt) {
			e.suppressed++
			return 0, false
		}
		suppressed = e.suppressed
	}

	if len(a.entries) >= maxDedupEntries {
		for k, e := range a.entries {
			if !now.Before(e.expiresAt) {
				delete(a.entries, k)
			}
		}
		if len(a.entries) >= maxDedupEntries {
			var oldestKey string
			var oldestTime time.Time
			first := true
			for k, e := range a.entries {
				if first || e.expiresAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = e.expiresAt
					first = false
				}
			}
			if !first {
				delete(a.entries, oldestKey)
			}
		}
	}

	a.entries[key] = &dedupEntry{
		expiresAt:  now.Add(a.dedupWindow),
		suppressed: 0,
	}
	return suppressed, true
}
