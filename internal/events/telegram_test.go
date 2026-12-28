// SPDX-License-Identifier: Apache-2.0

package events

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sphildreth/lockpin/internal/config"
	"github.com/sphildreth/lockpin/internal/storage"
)

func TestTelegramDispatcherSendAndEscape(t *testing.T) {
	const secretToken = "123456:super-secret-bot-token"
	var gotPath string
	var gotReq telegramSendMessageRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	d := NewTelegramDispatcher(config.TelegramConfig{
		Enabled:    true,
		ChatID:     "-100999888",
		ThreadID:   42,
		APIBaseURL: srv.URL,
		Timeout:    config.Duration(5 * time.Second),
	}, secretToken, nil)

	err := d.SendDirect(context.Background(), AlertPayload{
		Severity:        "critical",
		Issuer:          "https://auth.example.com",
		EventType:       "auth.rate_limited",
		ReasonCode:      "account_locked",
		Target:          "alice<script>&\"x",
		IPAddr:          "203.0.113.5",
		Detail:          "Too many <failed> logins & probes",
		OccurredAt:      time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		SuppressedCount: 3,
	})
	if err != nil {
		t.Fatalf("SendDirect failed: %v", err)
	}
	if gotPath != "/bot"+secretToken+"/sendMessage" {
		t.Fatalf("unexpected path: %q", gotPath)
	}
	if gotReq.ChatID != "-100999888" || gotReq.MessageThreadID != 42 || gotReq.ParseMode != "HTML" || !gotReq.DisableWebPagePreview {
		t.Fatalf("unexpected request payload: %+v", gotReq)
	}
	if strings.Contains(gotReq.Text, "<script>") || !strings.Contains(gotReq.Text, "&lt;script&gt;&amp;&#34;x") {
		t.Fatalf("expected HTML-escaped target, got: %s", gotReq.Text)
	}
	if !strings.Contains(gotReq.Text, "Suppressed (prev window):</b> 3") {
		t.Fatalf("expected suppressed count in message, got: %s", gotReq.Text)
	}

	// Verify thread_id is omitted when zero.
	var rawBody map[string]any
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&rawBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv2.Close()
	d2 := NewTelegramDispatcher(config.TelegramConfig{
		Enabled:    true,
		ChatID:     "-100999888",
		APIBaseURL: srv2.URL,
	}, secretToken, nil)
	if err := d2.SendDirect(context.Background(), AlertPayload{EventType: "alert.test"}); err != nil {
		t.Fatalf("SendDirect without thread_id failed: %v", err)
	}
	if _, exists := rawBody["message_thread_id"]; exists {
		t.Fatalf("expected message_thread_id omitted when 0, got %v", rawBody)
	}
}

func TestTelegramDispatcherErrorsAndTokenRedaction(t *testing.T) {
	const secretToken = "999888:TOPSECRET-XYZ"

	for _, status := range []int{http.StatusTooManyRequests, http.StatusInternalServerError} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"ok":false,"description":"upstream failed for ` + secretToken + `"}`))
		}))
		d := NewTelegramDispatcher(config.TelegramConfig{
			Enabled:    true,
			ChatID:     "-1001",
			APIBaseURL: srv.URL,
		}, secretToken, nil)
		err := d.SendDirect(context.Background(), AlertPayload{EventType: "auth.rate_limited"})
		srv.Close()
		if err == nil {
			t.Fatalf("expected error for HTTP %d", status)
		}
		if strings.Contains(err.Error(), secretToken) {
			t.Fatalf("bot token leaked in HTTP %d error: %s", status, err.Error())
		}
	}

	// Transport error must also redact token from URL.
	closedSrv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()

	d := NewTelegramDispatcher(config.TelegramConfig{
		Enabled:    true,
		ChatID:     "-1001",
		APIBaseURL: closedURL,
	}, secretToken, nil)
	err := d.SendDirect(context.Background(), AlertPayload{EventType: "auth.rate_limited"})
	if err == nil {
		t.Fatal("expected transport error against closed server")
	}
	if strings.Contains(err.Error(), secretToken) {
		t.Fatalf("bot token leaked in transport error: %s", err.Error())
	}
}

type recordingDispatcher struct {
	topics []string
}

func (r *recordingDispatcher) Dispatch(_ context.Context, msg storage.OutboxMessage) error {
	r.topics = append(r.topics, msg.Topic)
	return nil
}

func TestTopicRouterDispatcher(t *testing.T) {
	emailDisp := &recordingDispatcher{}
	alertDisp := &recordingDispatcher{}
	router := NewTopicRouterDispatcher(emailDisp, alertDisp, nil)

	ctx := context.Background()
	for _, topic := range []string{"email.invite", "alert.security", "alert.test", "other.noop"} {
		if err := router.Dispatch(ctx, storage.OutboxMessage{ID: topic, Topic: topic}); err != nil {
			t.Fatalf("dispatch %s failed: %v", topic, err)
		}
	}
	if len(emailDisp.topics) != 1 || emailDisp.topics[0] != "email.invite" {
		t.Fatalf("unexpected email topics: %v", emailDisp.topics)
	}
	if len(alertDisp.topics) != 2 || alertDisp.topics[0] != "alert.security" || alertDisp.topics[1] != "alert.test" {
		t.Fatalf("unexpected alert topics: %v", alertDisp.topics)
	}
}

type fakeEnqueuer struct {
	msgs []storage.OutboxMessage
}

func (f *fakeEnqueuer) EnqueueOutbox(_ context.Context, msg storage.OutboxMessage) error {
	f.msgs = append(f.msgs, msg)
	return nil
}

func TestAlertEnqueuerAllowlistAndDedup(t *testing.T) {
	store := &fakeEnqueuer{}
	enq := NewAlertEnqueuer(store, config.TelegramConfig{
		Enabled:     true,
		DedupWindow: config.Duration(5 * time.Minute),
		Events:      []string{"auth.rate_limited"},
	}, "https://auth.example.com", nil)

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	enq.nowFunc = func() time.Time { return now }

	// Non-allowlisted event is ignored.
	enq.Notify(context.Background(), AlertPayload{EventType: "admin.backup.created", Target: "admin", IPAddr: "1.2.3.4"})
	if len(store.msgs) != 0 {
		t.Fatalf("expected non-allowlisted event ignored, got %d", len(store.msgs))
	}

	// First alert goes through.
	enq.Notify(context.Background(), AlertPayload{EventType: "auth.rate_limited", Target: "alice", IPAddr: "1.2.3.4"})
	if len(store.msgs) != 1 || store.msgs[0].Topic != "alert.security" {
		t.Fatalf("expected 1 alert.security message, got %+v", store.msgs)
	}

	// Duplicate alerts within cooldown window are suppressed.
	now = now.Add(1 * time.Minute)
	enq.Notify(context.Background(), AlertPayload{EventType: "auth.rate_limited", Target: "alice", IPAddr: "1.2.3.4"})
	now = now.Add(1 * time.Minute)
	enq.Notify(context.Background(), AlertPayload{EventType: "auth.rate_limited", Target: "alice", IPAddr: "1.2.3.4"})
	if len(store.msgs) != 1 {
		t.Fatalf("expected duplicates suppressed during cooldown, got %d", len(store.msgs))
	}

	// Different target bypasses cooldown.
	enq.Notify(context.Background(), AlertPayload{EventType: "auth.rate_limited", Target: "bob", IPAddr: "1.2.3.4"})
	if len(store.msgs) != 2 {
		t.Fatalf("expected distinct target alert, got %d", len(store.msgs))
	}

	// After cooldown expires, alert emits with SuppressedCount=2.
	now = now.Add(5 * time.Minute)
	enq.Notify(context.Background(), AlertPayload{EventType: "auth.rate_limited", Target: "alice", IPAddr: "1.2.3.4"})
	if len(store.msgs) != 3 {
		t.Fatalf("expected alert after cooldown, got %d", len(store.msgs))
	}
	var p AlertPayload
	if err := json.Unmarshal([]byte(store.msgs[2].PayloadJSON), &p); err != nil {
		t.Fatal(err)
	}
	if p.SuppressedCount != 2 {
		t.Fatalf("expected SuppressedCount=2, got %d", p.SuppressedCount)
	}
}
