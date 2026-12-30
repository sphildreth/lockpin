// SPDX-License-Identifier: Apache-2.0

package events

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/storage"
)

// AlertPayload describes a sanitized security or system alert sent via Telegram.
// Never include passwords, tokens, session IDs, or private keys in any field.
type AlertPayload struct {
	Severity        string    `json:"severity"`
	Issuer          string    `json:"issuer"`
	EventType       string    `json:"event_type"`
	ReasonCode      string    `json:"reason_code,omitempty"`
	Target          string    `json:"target,omitempty"`
	IPAddr          string    `json:"ip_addr,omitempty"`
	Detail          string    `json:"detail,omitempty"`
	OccurredAt      time.Time `json:"occurred_at"`
	SuppressedCount int       `json:"suppressed_count,omitempty"`
}

// TelegramDispatcher delivers alert.* outbox messages via the Telegram Bot API.
type TelegramDispatcher struct {
	cfg      config.TelegramConfig
	botToken string
	client   *http.Client
	logger   *slog.Logger
}

// NewTelegramDispatcher constructs a TelegramDispatcher using stdlib net/http.
func NewTelegramDispatcher(cfg config.TelegramConfig, botToken string, logger *slog.Logger) *TelegramDispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	timeout := cfg.Timeout.Std()
	if timeout <= 0 {
		timeout = config.DefaultTelegramTimeout
	}
	if cfg.APIBaseURL == "" {
		cfg.APIBaseURL = config.DefaultTelegramAPIBaseURL
	}
	cfg.APIBaseURL = strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")
	return &TelegramDispatcher{
		cfg:      cfg,
		botToken: strings.TrimSpace(botToken),
		client:   &http.Client{Timeout: timeout},
		logger:   logger,
	}
}

// Enabled reports whether the dispatcher is configured to deliver messages.
func (d *TelegramDispatcher) Enabled() bool {
	return d != nil && d.cfg.Enabled && d.botToken != "" && strings.TrimSpace(d.cfg.ChatID) != ""
}

// Dispatch processes alert.* outbox messages strictly outside DB transactions.
func (d *TelegramDispatcher) Dispatch(ctx context.Context, msg storage.OutboxMessage) error {
	if msg.Topic != "alert.security" && msg.Topic != "alert.test" {
		return nil
	}
	if !d.Enabled() {
		d.logger.Info("outbox skipped (telegram disabled)", "topic", msg.Topic, "id", msg.ID)
		return nil
	}
	var payload AlertPayload
	if err := json.Unmarshal([]byte(msg.PayloadJSON), &payload); err != nil {
		return fmt.Errorf("invalid telegram alert payload: %w", err)
	}
	return d.SendDirect(ctx, payload)
}

type telegramSendMessageRequest struct {
	ChatID                string `json:"chat_id"`
	MessageThreadID       int64  `json:"message_thread_id,omitempty"`
	Text                  string `json:"text"`
	ParseMode             string `json:"parse_mode"`
	DisableWebPagePreview bool   `json:"disable_web_page_preview"`
}

// SendDirect sends a formatted HTML alert directly to the configured Telegram chat.
// Any error returned has the bot token scrubbed so it can never leak into logs or DB rows.
func (d *TelegramDispatcher) SendDirect(ctx context.Context, alert AlertPayload) error {
	if !d.Enabled() {
		return fmt.Errorf("telegram notifications are not enabled")
	}
	reqBody := telegramSendMessageRequest{
		ChatID:                strings.TrimSpace(d.cfg.ChatID),
		MessageThreadID:       d.cfg.ThreadID,
		Text:                  formatTelegramAlert(alert),
		ParseMode:             "HTML",
		DisableWebPagePreview: true,
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshal telegram payload: %w", err)
	}

	endpoint := d.cfg.APIBaseURL + "/bot" + d.botToken + "/sendMessage"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("build telegram request: %s", redactToken(err.Error(), d.botToken))
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("telegram send failed: %s", redactToken(err.Error(), d.botToken))
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}

	desc := extractTelegramDescription(body)
	if desc != "" {
		desc = redactToken(desc, d.botToken)
		return fmt.Errorf("telegram API error (status %d): %s", resp.StatusCode, desc)
	}
	return fmt.Errorf("telegram API error (status %d)", resp.StatusCode)
}

func formatTelegramAlert(a AlertPayload) string {
	sev := strings.ToUpper(strings.TrimSpace(a.Severity))
	if sev == "" {
		sev = "WARNING"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<b>[%s] LockPin Alert</b>\n", html.EscapeString(sev))
	if a.EventType != "" {
		fmt.Fprintf(&b, "<b>Event:</b> <code>%s</code>\n", html.EscapeString(a.EventType))
	}
	if a.Issuer != "" {
		fmt.Fprintf(&b, "<b>Issuer:</b> <code>%s</code>\n", html.EscapeString(a.Issuer))
	}
	if a.ReasonCode != "" {
		fmt.Fprintf(&b, "<b>Reason:</b> <code>%s</code>\n", html.EscapeString(a.ReasonCode))
	}
	if a.Target != "" {
		fmt.Fprintf(&b, "<b>Target:</b> <code>%s</code>\n", html.EscapeString(a.Target))
	}
	if a.IPAddr != "" {
		fmt.Fprintf(&b, "<b>IP:</b> <code>%s</code>\n", html.EscapeString(a.IPAddr))
	}
	if a.Detail != "" {
		fmt.Fprintf(&b, "<b>Detail:</b> %s\n", html.EscapeString(a.Detail))
	}
	if a.SuppressedCount > 0 {
		fmt.Fprintf(&b, "<b>Suppressed (prev window):</b> %d\n", a.SuppressedCount)
	}
	ts := a.OccurredAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	fmt.Fprintf(&b, "<b>Time:</b> %s", html.EscapeString(ts.UTC().Format(time.RFC3339)))
	return b.String()
}

func extractTelegramDescription(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var parsed struct {
		Description string `json:"description"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ""
	}
	return strings.TrimSpace(parsed.Description)
}

func redactToken(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, RedactedValue)
}
