// SPDX-License-Identifier: Apache-2.0

package events

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
)

// OutboxStore is the narrow persistence contract used by OutboxWorker.
type OutboxStore interface {
	ClaimOutboxMessages(ctx context.Context, limit int, now, lockUntil time.Time) ([]storage.OutboxMessage, error)
	MarkOutboxDelivered(ctx context.Context, id string, deliveredAt time.Time) error
	MarkOutboxFailed(ctx context.Context, id string, attempts int, nextAttemptAt time.Time, lastErr string) error
}

// Dispatcher delivers a single claimed outbox message strictly outside any DB transaction.
type Dispatcher interface {
	Dispatch(ctx context.Context, msg storage.OutboxMessage) error
}

// SMTPDispatcher sends email.* outbox topics via SMTP when enabled.
type SMTPDispatcher struct {
	cfg      config.SMTPConfig
	password string
	env      *crypto.Envelope
	logger   *slog.Logger
}

// NewSMTPDispatcher constructs an SMTPDispatcher.
func NewSMTPDispatcher(cfg config.SMTPConfig, password string, logger *slog.Logger) *SMTPDispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	return &SMTPDispatcher{cfg: cfg, password: password, logger: logger}
}

// SetEnvelope attaches the master-key Envelope used to decrypt encrypted email payloads.
func (d *SMTPDispatcher) SetEnvelope(env *crypto.Envelope) {
	d.env = env
}

func (d *SMTPDispatcher) Dispatch(_ context.Context, msg storage.OutboxMessage) error {
	if !d.cfg.Enabled {
		d.logger.Info("outbox skipped (smtp disabled)", "topic", msg.Topic, "id", msg.ID)
		return nil
	}
	if msg.Topic != "email.invite" && msg.Topic != "email.recovery" {
		return nil
	}
	rawPayload := []byte(msg.PayloadJSON)
	if strings.HasPrefix(msg.PayloadJSON, crypto.OutboxEncryptedPrefix) {
		if d.env == nil {
			return fmt.Errorf("outbox message %s is encrypted but no envelope is configured", msg.ID)
		}
		var err error
		rawPayload, err = d.env.DecryptOutboxPayload(msg.ID, msg.PayloadJSON)
		if err != nil {
			return fmt.Errorf("decrypt email payload: %w", err)
		}
	}
	var payload map[string]string
	if err := json.Unmarshal(rawPayload, &payload); err != nil {
		return fmt.Errorf("invalid email payload: %w", err)
	}
	to := payload["to"]
	if to == "" {
		return fmt.Errorf("missing recipient in outbox message %s", msg.ID)
	}
	subject := "LockPin Invitation"
	body := fmt.Sprintf("You have been invited to LockPin.\n\nEnrollment link: %s\nExpires at: %s\n", payload["enroll_url"], payload["expires_at"])
	if msg.Topic == "email.recovery" {
		subject = "LockPin Account Recovery"
		body = fmt.Sprintf("Use this one-time link to recover your LockPin account:\n\n%s\n", payload["recovery_url"])
	}
	raw := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s",
		d.cfg.From, to, subject, body)
	addr := net.JoinHostPort(d.cfg.Host, strconv.Itoa(d.cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, 15*time.Second)
	if err != nil {
		return fmt.Errorf("smtp dial failed: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	c, err := smtp.NewClient(conn, d.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp client init failed: %w", err)
	}
	defer func() { _ = c.Close() }()
	if d.cfg.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", d.cfg.Username, d.password, d.cfg.Host)); err != nil {
			return fmt.Errorf("smtp auth failed: %w", err)
		}
	}
	if err := c.Mail(d.cfg.From); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	wc, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := wc.Write([]byte(raw)); err != nil {
		_ = wc.Close()
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// TopicRouterDispatcher routes email.* topics to SMTPDispatcher and alert.* topics
// to TelegramDispatcher. Nil/disabled targets are logged and skipped cleanly.
type TopicRouterDispatcher struct {
	smtp     Dispatcher
	telegram Dispatcher
	logger   *slog.Logger
}

// NewTopicRouterDispatcher constructs a TopicRouterDispatcher.
func NewTopicRouterDispatcher(smtpDispatcher, telegramDispatcher Dispatcher, logger *slog.Logger) *TopicRouterDispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	return &TopicRouterDispatcher{
		smtp:     smtpDispatcher,
		telegram: telegramDispatcher,
		logger:   logger,
	}
}

func (r *TopicRouterDispatcher) Dispatch(ctx context.Context, msg storage.OutboxMessage) error {
	switch {
	case strings.HasPrefix(msg.Topic, "email."):
		if r.smtp == nil {
			r.logger.Info("outbox skipped (no email dispatcher)", "topic", msg.Topic, "id", msg.ID)
			return nil
		}
		return r.smtp.Dispatch(ctx, msg)
	case strings.HasPrefix(msg.Topic, "alert."):
		if r.telegram == nil {
			r.logger.Info("outbox skipped (no alert dispatcher)", "topic", msg.Topic, "id", msg.ID)
			return nil
		}
		return r.telegram.Dispatch(ctx, msg)
	default:
		r.logger.Info("outbox skipped (unrouted topic)", "topic", msg.Topic, "id", msg.ID)
		return nil
	}
}

// OutboxWorker polls outbox_messages and dispatches outside database transactions.
type OutboxWorker struct {
	store       OutboxStore
	dispatcher  Dispatcher
	logger      *slog.Logger
	interval    time.Duration
	batchSize   int
	lockTTL     time.Duration
	maxAttempts int
}

// NewOutboxWorker constructs an OutboxWorker with safe defaults.
func NewOutboxWorker(store OutboxStore, dispatcher Dispatcher, logger *slog.Logger) *OutboxWorker {
	if logger == nil {
		logger = slog.Default()
	}
	return &OutboxWorker{
		store:       store,
		dispatcher:  dispatcher,
		logger:      logger,
		interval:    2 * time.Second,
		batchSize:   20,
		lockTTL:     30 * time.Second,
		maxAttempts: 10,
	}
}

// Run polls continuously until ctx is cancelled.
func (w *OutboxWorker) Run(ctx context.Context) {
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	for {
		if _, err := w.ProcessOnce(ctx, time.Now().UTC()); err != nil && ctx.Err() == nil {
			w.logger.Error("outbox poll failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ProcessOnce claims up to batchSize messages and dispatches each outside the DB transaction.
func (w *OutboxWorker) ProcessOnce(ctx context.Context, now time.Time) (int, error) {
	msgs, err := w.store.ClaimOutboxMessages(ctx, w.batchSize, now, now.Add(w.lockTTL))
	if err != nil {
		return 0, err
	}
	delivered := 0
	for _, m := range msgs {
		if err := w.dispatcher.Dispatch(ctx, m); err != nil {
			attempts := m.Attempts + 1
			if w.maxAttempts > 0 && attempts >= w.maxAttempts {
				_ = w.store.MarkOutboxFailed(ctx, m.ID, attempts, now, err.Error())
				_ = w.store.MarkOutboxDelivered(ctx, m.ID, now)
				w.logger.Error("outbox dead-lettered after max attempts", "id", m.ID, "topic", m.Topic, "attempts", attempts, "err", err)
				continue
			}
			backoff := time.Duration(1<<min(attempts, 10)) * 5 * time.Second
			if backoff > time.Hour {
				backoff = time.Hour
			}
			_ = w.store.MarkOutboxFailed(ctx, m.ID, attempts, now.Add(backoff), err.Error())
			w.logger.Warn("outbox dispatch failed", "id", m.ID, "topic", m.Topic, "attempts", attempts, "err", err)
			continue
		}
		if err := w.store.MarkOutboxDelivered(ctx, m.ID, now); err != nil {
			w.logger.Error("outbox mark delivered failed", "id", m.ID, "err", err)
			continue
		}
		delivered++
	}
	return delivered, nil
}
