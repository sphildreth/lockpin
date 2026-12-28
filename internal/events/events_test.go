// SPDX-License-Identifier: Apache-2.0

package events

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sphildreth/lockpin/internal/storage"
)

func TestAuditRedaction_T14(t *testing.T) {
	raw := `{"username":"steven","password":"supersecretpassword","client_secret":"abc","access_token":"jwt","nested":{"totp_secret":"JBSWY3DPEHPK3PXP","ok":"visible"}}`
	redacted := RedactJSON(raw)
	for _, secret := range []string{"supersecretpassword", "abc", "jwt", "JBSWY3DPEHPK3PXP"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("secret %q leaked in redacted JSON: %s", secret, redacted)
		}
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(redacted), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["username"] != "steven" || parsed["password"] != RedactedValue {
		t.Fatalf("unexpected redacted output: %+v", parsed)
	}
}

type fakeOutboxStore struct {
	msgs      []storage.OutboxMessage
	delivered []string
	failed    []string
}

func (f *fakeOutboxStore) ClaimOutboxMessages(_ context.Context, _ int, _, _ time.Time) ([]storage.OutboxMessage, error) {
	return f.msgs, nil
}
func (f *fakeOutboxStore) MarkOutboxDelivered(_ context.Context, id string, _ time.Time) error {
	f.delivered = append(f.delivered, id)
	return nil
}
func (f *fakeOutboxStore) MarkOutboxFailed(_ context.Context, id string, _ int, _ time.Time, _ string) error {
	f.failed = append(f.failed, id)
	return nil
}

type fakeDispatcher struct{ failID string }

func (d fakeDispatcher) Dispatch(_ context.Context, msg storage.OutboxMessage) error {
	if msg.ID == d.failID {
		return errors.New("smtp down")
	}
	return nil
}

func TestOutboxWorkerDeliveryAndRetry(t *testing.T) {
	store := &fakeOutboxStore{
		msgs: []storage.OutboxMessage{
			{ID: "m1", Topic: "email.invite", PayloadJSON: `{}`},
			{ID: "m2", Topic: "email.recovery", PayloadJSON: `{}`},
		},
	}
	w := NewOutboxWorker(store, fakeDispatcher{failID: "m2"}, nil)
	n, err := w.ProcessOnce(context.Background(), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || len(store.delivered) != 1 || store.delivered[0] != "m1" {
		t.Fatalf("unexpected delivered: n=%d delivered=%v", n, store.delivered)
	}
	if len(store.failed) != 1 || store.failed[0] != "m2" {
		t.Fatalf("unexpected failed: %v", store.failed)
	}
}
