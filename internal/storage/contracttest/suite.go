// SPDX-License-Identifier: Apache-2.0

// Package contracttest defines the shared provider acceptance test suite run
// against both real DecentDB and real PostgreSQL instances.
package contracttest

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
)

// Run executes the full LockPin storage contract suite against stores created by newStore.
func Run(t *testing.T, newStore func(t *testing.T) storage.Provider) {
	t.Run("SchemaIdempotencyAndBootstrap_T08", func(t *testing.T) {
		ctx := context.Background()
		s := newStore(t)

		if err := s.VerifyInitialized(ctx); !errors.Is(err, storage.ErrNotInitialized) {
			t.Fatalf("expected ErrNotInitialized before bootstrap, got %v", err)
		}

		keys := testSigningKeys(t)
		_, tokHash, _ := crypto.GenerateToken(32)
		inv := storage.Invitation{
			ID:           crypto.NewUUIDv7(),
			TokenSHA256:  tokHash,
			PresetGroups: []string{},
			ExpiresAt:    time.Now().UTC().Add(15 * time.Minute),
		}
		if err := s.Bootstrap(ctx, keys, inv); err != nil {
			t.Fatalf("Bootstrap failed: %v", err)
		}
		if err := s.VerifyInitialized(ctx); err != nil {
			t.Fatalf("VerifyInitialized after bootstrap failed: %v", err)
		}
		if err := s.Bootstrap(ctx, keys, inv); !errors.Is(err, storage.ErrAlreadyInitialized) {
			t.Fatalf("expected ErrAlreadyInitialized on second bootstrap, got %v", err)
		}
		if err := s.Migrate(ctx); err != nil {
			t.Fatalf("idempotent Migrate failed: %v", err)
		}
		ver, err := s.SchemaVersion(ctx)
		if err != nil || ver != storage.LatestSchemaVersion {
			t.Fatalf("expected schema version %d, got %d (err=%v)", storage.LatestSchemaVersion, ver, err)
		}
	})

	t.Run("DeleteApplicationCleanupParity", func(t *testing.T) {
		runDeleteAppParity(t, newStore)
	})

	t.Run("ConcurrentConsumePendingTx", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)
		now := time.Now().UTC().Truncate(time.Microsecond)
		_, txHash, _ := crypto.GenerateToken(32)
		txID := crypto.NewUUIDv7()
		if err := s.CreatePendingTx(ctx, storage.PendingAuthTransaction{
			ID: txID, TxRefSHA256: txHash, OIDCParamsJSON: "{}", ExpiresAt: now.Add(time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var wins, misses atomic.Int32
		for i := 0; i < 10; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := s.ConsumePendingTx(ctx, txID, now)
				if err == nil {
					wins.Add(1)
				} else if errors.Is(err, storage.ErrNotFound) {
					misses.Add(1)
				} else {
					t.Errorf("unexpected ConsumePendingTx error: %v", err)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 || misses.Load() != 9 {
			t.Fatalf("expected exactly 1 win and 9 ErrNotFound, got wins=%d misses=%d", wins.Load(), misses.Load())
		}
	})

	t.Run("PrincipalUnicodeAndTimestamps_T01_T07", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)

		now := time.Date(2026, 12, 28, 17, 30, 45, 123456000, time.UTC)
		pid := crypto.NewUUIDv7()
		human, err := s.CreatePrincipal(ctx, storage.CreatePrincipalParams{
			Principal: storage.Principal{
				ID:            pid,
				Kind:          storage.PrincipalKindHuman,
				Username:      "Steven",
				DisplayName:   "Steven",
				Email:         "steven@lab.example.com",
				EmailVerified: true,
				Status:        storage.PrincipalStatusActive,
				IsSystemAdmin: true,
				CreatedAt:     now,
				UpdatedAt:     now,
			},
			Identity: storage.PrincipalIdentity{
				ID:              crypto.NewUUIDv7(),
				PrincipalID:     pid,
				Provider:        "local",
				ExternalSubject: pid,
				LinkedAt:        now,
			},
			PasswordHash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2U",
			ClientIP:     "127.0.0.1",
		})
		if err != nil {
			t.Fatalf("CreatePrincipal human failed: %v", err)
		}
		if human.Username != "Steven" || human.UsernameNorm != "steven" {
			t.Fatalf("unexpected username casing: %+v", human)
		}
		if !human.CreatedAt.Equal(now) {
			t.Fatalf("timestamp precision lost: want=%s got=%s", now.Format(time.RFC3339Nano), human.CreatedAt.Format(time.RFC3339Nano))
		}

		// Case-insensitive & NFKC fullwidth duplicates must fail with ErrUsernameTaken.
		for _, dup := range []string{"steven", "STEVEN", "ｓｔｅｖｅｎ"} {
			dpid := crypto.NewUUIDv7()
			_, err := s.CreatePrincipal(ctx, storage.CreatePrincipalParams{
				Principal: storage.Principal{
					ID:          dpid,
					Kind:        storage.PrincipalKindHuman,
					Username:    dup,
					DisplayName: dup,
					Status:      storage.PrincipalStatusActive,
					CreatedAt:   now,
					UpdatedAt:   now,
				},
				Identity: storage.PrincipalIdentity{
					ID:              crypto.NewUUIDv7(),
					PrincipalID:     dpid,
					Provider:        "local",
					ExternalSubject: dpid,
					LinkedAt:        now,
				},
			})
			if !errors.Is(err, storage.ErrUsernameTaken) {
				t.Fatalf("duplicate username %q: expected ErrUsernameTaken, got %v", dup, err)
			}
		}

		// Service principal allowed.
		sid := crypto.NewUUIDv7()
		_, err = s.CreatePrincipal(ctx, storage.CreatePrincipalParams{
			Principal: storage.Principal{
				ID:          sid,
				Kind:        storage.PrincipalKindService,
				Username:    "ci-runner",
				DisplayName: "CI Runner",
				Status:      storage.PrincipalStatusActive,
				CreatedAt:   now,
				UpdatedAt:   now,
			},
			Identity: storage.PrincipalIdentity{
				ID:              crypto.NewUUIDv7(),
				PrincipalID:     sid,
				Provider:        "local",
				ExternalSubject: sid,
				LinkedAt:        now,
			},
		})
		if err != nil {
			t.Fatalf("CreatePrincipal service failed: %v", err)
		}
		gotByID, err := s.GetPrincipalByIdentity(ctx, "local", pid)
		if err != nil || gotByID.ID != pid {
			t.Fatalf("GetPrincipalByIdentity failed: %v", err)
		}
	})

	t.Run("ConcurrentInvitationRace_T02", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)
		now := time.Now().UTC().Truncate(time.Microsecond)

		_, tokHash, _ := crypto.GenerateToken(32)
		inv := storage.Invitation{
			ID:           crypto.NewUUIDv7(),
			TokenSHA256:  tokHash,
			PresetGroups: []string{},
			ExpiresAt:    now.Add(15 * time.Minute),
		}
		if err := s.CreateInvitation(ctx, inv, nil, "", "127.0.0.1"); err != nil {
			t.Fatalf("CreateInvitation failed: %v", err)
		}

		const workers = 10
		var wg sync.WaitGroup
		var wins, consumed atomic.Int32
		var unexpected atomic.Value
		start := make(chan struct{})

		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				pid := crypto.NewUUIDv7()
				_, err := s.ConsumeInvitation(ctx, storage.ConsumeInvitationParams{
					TokenSHA256: tokHash,
					Now:         now,
					Principal: &storage.Principal{
						ID:          pid,
						Kind:        storage.PrincipalKindHuman,
						Username:    fmt.Sprintf("user-%d", idx),
						DisplayName: fmt.Sprintf("User %d", idx),
						Status:      storage.PrincipalStatusActive,
						CreatedAt:   now,
						UpdatedAt:   now,
					},
					ClientIP: "127.0.0.1",
				})
				if err == nil {
					wins.Add(1)
				} else if errors.Is(err, storage.ErrInvitationConsumed) {
					consumed.Add(1)
				} else {
					unexpected.Store(err)
				}
			}(i)
		}
		close(start)
		wg.Wait()

		if u := unexpected.Load(); u != nil {
			t.Fatalf("unexpected error during invitation race: %v", u)
		}
		if wins.Load() != 1 || consumed.Load() != workers-1 {
			t.Fatalf("expected 1 win / %d consumed, got %d / %d", workers-1, wins.Load(), consumed.Load())
		}
		events, err := s.ListAuditEvents(ctx, storage.AuditFilter{EventType: "invitation.consumed", Limit: 20})
		if err != nil {
			t.Fatalf("ListAuditEvents failed: %v", err)
		}
		if len(events) != 1 {
			t.Fatalf("expected exactly 1 invitation.consumed audit event, got %d", len(events))
		}
	})

	t.Run("ConcurrentCodeRedemptionAndAtomicity_T05", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)
		now := time.Now().UTC().Truncate(time.Microsecond)

		p := mustCreateUser(t, s, "alice", now)
		app, client := mustCreateOIDCApp(t, s, "proxmox", "proxmox-ve", now)

		// RFC 7636 Appendix B test vector (43-char verifier).
		validVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		chSum := sha256.Sum256([]byte(validVerifier))
		validChallenge := base64.RawURLEncoding.EncodeToString(chSum[:])

		_, codeHash, _ := crypto.GenerateToken(32)
		if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
			Code: storage.OIDCAuthCode{
				CodeSHA256:          codeHash,
				ApplicationID:       app.ID,
				SubjectPrincipalID:  p.ID,
				ActorPrincipalID:    p.ID,
				AuthSource:          "local",
				RedirectURI:         client.RedirectURIs[0],
				Scopes:              []string{"openid", "profile", "offline_access"},
				Nonce:               "n1",
				AMR:                 []string{"pwd"},
				AuthTime:            now,
				CodeChallenge:       validChallenge,
				CodeChallengeMethod: "S256",
				ExpiresAt:           now.Add(60 * time.Second),
			},
			ClientIP: "127.0.0.1",
		}); err != nil {
			t.Fatalf("CreateAuthCode failed: %v", err)
		}

		// Mismatched redirect_uri must fail without consuming the code.
		if _, err := s.RedeemCode(ctx, storage.RedeemCodeParams{
			CodeSHA256:  codeHash,
			ClientID:    client.ClientID,
			RedirectURI: "https://evil.example.com/cb",
			Now:         now,
		}); !errors.Is(err, storage.ErrCodeMismatch) {
			t.Fatalf("expected ErrCodeMismatch, got %v", err)
		}

		const workers = 10
		var wg sync.WaitGroup
		var wins, already atomic.Int32
		var unexpected atomic.Value
		var winGrantID atomic.Value
		start := make(chan struct{})

		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, refHash, _ := crypto.GenerateToken(32)
				gid := crypto.NewUUIDv7()
				g, err := s.RedeemCode(ctx, storage.RedeemCodeParams{
					CodeSHA256:         codeHash,
					ClientID:           client.ClientID,
					RedirectURI:        client.RedirectURIs[0],
					RequirePKCE:        true,
					CodeVerifier:       validVerifier,
					Now:                now,
					InitialRefreshHash: refHash,
					RefreshExpiresAt:   now.Add(24 * time.Hour),
					ClientIP:           "127.0.0.1",
					GrantID:            gid,
					FamilyID:           crypto.NewUUIDv7(),
				})
				if err == nil {
					wins.Add(1)
					winGrantID.Store(g.GrantID)
				} else if errors.Is(err, storage.ErrCodeAlreadyUsed) {
					already.Add(1)
				} else {
					unexpected.Store(err)
				}
			}()
		}
		close(start)
		wg.Wait()

		if u := unexpected.Load(); u != nil {
			t.Fatalf("unexpected error during code redemption race: %v", u)
		}
		if wins.Load() != 1 || already.Load() != workers-1 {
			t.Fatalf("expected 1 win / %d already used, got %d / %d", workers-1, wins.Load(), already.Load())
		}
		gid := winGrantID.Load().(string)
		if _, err := s.GetGrantByID(ctx, gid); err != nil {
			t.Fatalf("winning grant not persisted: %v", err)
		}
	})

	t.Run("RefreshReuseAndDisablement_T06", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)
		now := time.Now().UTC().Truncate(time.Microsecond)

		p := mustCreateUser(t, s, "bob", now)
		app, client := mustCreateOIDCApp(t, s, "vault", "vaultwarden", now)

		_, codeHash, _ := crypto.GenerateToken(32)
		_, refA, _ := crypto.GenerateToken(32)
		_, refB, _ := crypto.GenerateToken(32)
		_, refC, _ := crypto.GenerateToken(32)
		_, refD, _ := crypto.GenerateToken(32)

		_ = s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
			Code: storage.OIDCAuthCode{
				CodeSHA256: codeHash, ApplicationID: app.ID,
				SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
				RedirectURI: client.RedirectURIs[0], Scopes: []string{"openid", "offline_access"},
				AMR: []string{"pwd"}, AuthTime: now, ExpiresAt: now.Add(time.Minute),
			},
		})
		_, err := s.RedeemCode(ctx, storage.RedeemCodeParams{
			CodeSHA256: codeHash, ClientID: client.ClientID, RedirectURI: client.RedirectURIs[0],
			Now: now, InitialRefreshHash: refA, RefreshExpiresAt: now.Add(time.Hour),
			GrantID: crypto.NewUUIDv7(), FamilyID: crypto.NewUUIDv7(),
		})
		if err != nil {
			t.Fatalf("RedeemCode failed: %v", err)
		}

		// Rotate A -> B succeeds.
		if _, err := s.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
			PresentedTokenSHA256: refA, NewTokenSHA256: refB,
			NewExpiresAt: now.Add(2 * time.Hour), Now: now.Add(time.Second),
		}); err != nil {
			t.Fatalf("Rotate A->B failed: %v", err)
		}

		// Replaying previous token A must detect reuse AND revoke entire family.
		if _, err := s.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
			PresentedTokenSHA256: refA, NewTokenSHA256: refC,
			NewExpiresAt: now.Add(2 * time.Hour), Now: now.Add(2 * time.Second),
		}); !errors.Is(err, storage.ErrRefreshReuseDetected) {
			t.Fatalf("expected ErrRefreshReuseDetected, got %v", err)
		}

		// Current token B must now be revoked.
		if _, err := s.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
			PresentedTokenSHA256: refB, NewTokenSHA256: refD,
			NewExpiresAt: now.Add(2 * time.Hour), Now: now.Add(3 * time.Second),
		}); !errors.Is(err, storage.ErrRefreshRevoked) {
			t.Fatalf("expected ErrRefreshRevoked after family revocation, got %v", err)
		}

		// Grant access via group, create session, then disable principal -> immediate block.
		g, err := s.CreateGroup(ctx, storage.Group{
			ID: crypto.NewUUIDv7(), Slug: "users", DisplayName: "Users", CreatedAt: now,
		}, "", "")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.AddGroupMember(ctx, g.ID, p.ID, "", "", now); err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertApplicationGrant(ctx, storage.ApplicationGrant{
			ID: crypto.NewUUIDv7(), ApplicationID: app.ID, GroupID: g.ID, AppRoles: []string{"user"},
		}, "", ""); err != nil {
			t.Fatal(err)
		}
		_, sessHash, _ := crypto.GenerateToken(32)
		if err := s.CreateSession(ctx, storage.BrowserSession{
			ID: crypto.NewUUIDv7(), TokenSHA256: sessHash,
			SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
			AMR: []string{"pwd"}, LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.DisablePrincipal(ctx, p.ID, "", "127.0.0.1", now.Add(5*time.Second)); err != nil {
			t.Fatal(err)
		}
		if res, err := s.CheckPrincipalApplicationAccess(ctx, p.ID, app.ID, "local"); err != nil || res.Allowed {
			t.Fatalf("disabled principal must be denied app access: res=%+v err=%v", res, err)
		}
		if _, err := s.GetSessionByTokenHash(ctx, sessHash, now.Add(6*time.Second)); !errors.Is(err, storage.ErrPrincipalDisabled) {
			t.Fatalf("expected ErrPrincipalDisabled for session lookup, got %v", err)
		}
	})

	t.Run("RecoveryCodeSingleUse_T03", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)
		now := time.Now().UTC().Truncate(time.Microsecond)
		p := mustCreateUser(t, s, "carol", now)

		_, hashes, _ := crypto.GenerateRecoveryCodes(2)
		codes := []storage.RecoveryCode{
			{ID: crypto.NewUUIDv7(), PrincipalID: p.ID, CodeSHA256: hashes[0]},
			{ID: crypto.NewUUIDv7(), PrincipalID: p.ID, CodeSHA256: hashes[1]},
		}
		if err := s.ReplaceRecoveryCodes(ctx, p.ID, codes, p.ID, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}

		const workers = 5
		var wg sync.WaitGroup
		var wins, used atomic.Int32
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				err := s.ConsumeRecoveryCode(ctx, p.ID, hashes[0], now, "127.0.0.1")
				if err == nil {
					wins.Add(1)
				} else if errors.Is(err, storage.ErrRecoveryCodeConsumed) {
					used.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()

		if wins.Load() != 1 || used.Load() != workers-1 {
			t.Fatalf("expected 1 win / %d consumed, got %d / %d", workers-1, wins.Load(), used.Load())
		}
		remaining, err := s.CountUnusedRecoveryCodes(ctx, p.ID)
		if err != nil || remaining != 1 {
			t.Fatalf("expected 1 remaining recovery code, got %d (err=%v)", remaining, err)
		}
	})

	t.Run("DenyByDefaultApplicationAccess_T04", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)
		now := time.Now().UTC().Truncate(time.Microsecond)

		admin := mustCreateUser(t, s, "admin-u", now)
		admin.IsSystemAdmin = true
		if err := s.UpdatePrincipal(ctx, admin, admin.ID, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		app, _ := mustCreateOIDCApp(t, s, "pve", "pve-client", now)

		res, err := s.CheckPrincipalApplicationAccess(ctx, admin.ID, app.ID, "local")
		if err != nil || res.Allowed {
			t.Fatalf("admin must be denied without explicit grant: res=%+v err=%v", res, err)
		}

		g, err := s.CreateGroup(ctx, storage.Group{
			ID: crypto.NewUUIDv7(), Slug: "proxmox-admins", DisplayName: "Proxmox Admins", CreatedAt: now,
		}, admin.ID, "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.AddGroupMember(ctx, g.ID, admin.ID, admin.ID, "127.0.0.1", now); err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertApplicationGrant(ctx, storage.ApplicationGrant{
			ID: crypto.NewUUIDv7(), ApplicationID: app.ID, GroupID: g.ID, AppRoles: []string{"Administrator"},
		}, admin.ID, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}

		res, err = s.CheckPrincipalApplicationAccess(ctx, admin.ID, app.ID, "local")
		if err != nil || !res.Allowed || len(res.AppRoles) != 1 || res.AppRoles[0] != "Administrator" {
			t.Fatalf("expected allowed with Administrator role, got res=%+v err=%v", res, err)
		}

		if err := s.RemoveGroupMember(ctx, g.ID, admin.ID, admin.ID, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		res, err = s.CheckPrincipalApplicationAccess(ctx, admin.ID, app.ID, "local")
		if err != nil || res.Allowed {
			t.Fatalf("expected denied after removing group member, got res=%+v err=%v", res, err)
		}
	})

	t.Run("HighContentionWithOutbox_T09", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)
		now := time.Now().UTC().Truncate(time.Microsecond)

		p := mustCreateUser(t, s, "loaduser", now)
		app, client := mustCreateOIDCApp(t, s, "loadapp", "load-client", now)

		const workers = 50
		stopPoller := make(chan struct{})
		var delivered atomic.Int32
		var pollerWG sync.WaitGroup
		var pollerErr atomic.Value

		pollerWG.Add(1)
		go func() {
			defer pollerWG.Done()
			for {
				msgs, err := s.ClaimOutboxMessages(ctx, 10, now, now.Add(30*time.Second))
				if err != nil {
					pollerErr.Store(err)
					return
				}
				for _, m := range msgs {
					if err := s.MarkOutboxDelivered(ctx, m.ID, now); err != nil {
						pollerErr.Store(err)
						return
					}
					delivered.Add(1)
				}
				if delivered.Load() >= workers {
					return
				}
				select {
				case <-stopPoller:
					if len(msgs) == 0 {
						return
					}
				default:
					time.Sleep(time.Millisecond)
				}
			}
		}()

		var wg sync.WaitGroup
		var workerErr atomic.Value
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				_, codeHash, _ := crypto.GenerateToken(32)
				if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
					Code: storage.OIDCAuthCode{
						CodeSHA256: codeHash, ApplicationID: app.ID,
						SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
						RedirectURI: client.RedirectURIs[0], Scopes: []string{"openid"},
						AMR: []string{"pwd"}, AuthTime: now, ExpiresAt: now.Add(time.Minute),
					},
				}); err != nil {
					workerErr.Store(err)
					return
				}
				if _, err := s.RedeemCode(ctx, storage.RedeemCodeParams{
					CodeSHA256: codeHash, ClientID: client.ClientID, RedirectURI: client.RedirectURIs[0],
					Now: now, ClientIP: "127.0.0.1",
				}); err != nil {
					workerErr.Store(err)
					return
				}
				if err := s.EnqueueOutbox(ctx, storage.OutboxMessage{
					ID:            crypto.NewUUIDv7(),
					Topic:         "webhook.audit",
					PayloadJSON:   fmt.Sprintf(`{"worker":%d}`, idx),
					NextAttemptAt: now,
				}); err != nil {
					workerErr.Store(err)
					return
				}
			}(i)
		}
		wg.Wait()
		close(stopPoller)
		pollerWG.Wait()

		if err := workerErr.Load(); err != nil {
			t.Fatalf("worker error under contention: %v", err)
		}
		if err := pollerErr.Load(); err != nil {
			t.Fatalf("poller error under contention: %v", err)
		}
		if delivered.Load() != workers {
			t.Fatalf("expected %d delivered outbox messages, got %d", workers, delivered.Load())
		}
	})

	t.Run("TOTPStepReplayCAS", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)
		now := time.Now().UTC().Truncate(time.Microsecond)
		p := mustCreateUser(t, s, "totpcasuser", now)

		if err := s.SetTOTPCredential(ctx, storage.TOTPCredential{
			PrincipalID: p.ID, SecretCiphertext: []byte("ct"), Digits: 6, Period: 30, VerifiedAt: &now,
		}, p.ID, "127.0.0.1"); err != nil {
			t.Fatalf("SetTOTPCredential failed: %v", err)
		}
		ok, err := s.RecordTOTPStepIfNewer(ctx, p.ID, 100)
		if err != nil || !ok {
			t.Fatalf("expected step 100 accepted, got ok=%v err=%v", ok, err)
		}
		// Same and older steps must be rejected.
		if ok, err := s.RecordTOTPStepIfNewer(ctx, p.ID, 100); err != nil || ok {
			t.Fatalf("expected duplicate step 100 rejected, got ok=%v err=%v", ok, err)
		}
		if ok, err := s.RecordTOTPStepIfNewer(ctx, p.ID, 99); err != nil || ok {
			t.Fatalf("expected older step 99 rejected, got ok=%v err=%v", ok, err)
		}
		// Newer step succeeds.
		if ok, err := s.RecordTOTPStepIfNewer(ctx, p.ID, 101); err != nil || !ok {
			t.Fatalf("expected newer step 101 accepted, got ok=%v err=%v", ok, err)
		}
		// Re-enrolling resets last_used_step to 0.
		if err := s.SetTOTPCredential(ctx, storage.TOTPCredential{
			PrincipalID: p.ID, SecretCiphertext: []byte("ct2"), Digits: 6, Period: 30, VerifiedAt: &now,
		}, p.ID, "127.0.0.1"); err != nil {
			t.Fatalf("SetTOTPCredential re-enroll failed: %v", err)
		}
		if ok, err := s.RecordTOTPStepIfNewer(ctx, p.ID, 50); err != nil || !ok {
			t.Fatalf("expected step 50 accepted after re-enroll, got ok=%v err=%v", ok, err)
		}
	})

	t.Run("AuthLockoutPersistence", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)
		now := time.Now().UTC().Truncate(time.Microsecond)
		key := "user:alice:ip:198.51.100.10"
		otherKey := "user:alice:ip:198.51.100.11"

		params := storage.AuthFailureParams{
			LockKey:      key,
			Now:          now,
			Threshold:    3,
			Window:       15 * time.Minute,
			BaseDuration: time.Minute,
			MaxDuration:  15 * time.Minute,
		}
		for i := 0; i < 2; i++ {
			lockedNow, _, err := s.RecordAuthFailure(ctx, params)
			if err != nil || lockedNow {
				t.Fatalf("failure %d: expected not locked yet, got locked=%v err=%v", i+1, lockedNow, err)
			}
		}
		lockedNow, retry, err := s.RecordAuthFailure(ctx, params)
		if err != nil || !lockedNow || retry < time.Minute {
			t.Fatalf("failure 3: expected lock >=1m, got locked=%v retry=%v err=%v", lockedNow, retry, err)
		}
		if locked, _, err := s.CheckAuthLockout(ctx, key, now.Add(10*time.Second)); err != nil || !locked {
			t.Fatalf("expected locked at +10s, got locked=%v err=%v", locked, err)
		}
		if locked, _, err := s.CheckAuthLockout(ctx, otherKey, now.Add(10*time.Second)); err != nil || locked {
			t.Fatalf("expected different IP not locked, got locked=%v err=%v", locked, err)
		}
		// After expiry, a second lockout doubles backoff to 2m.
		params2 := params
		params2.Now = now.Add(2 * time.Minute)
		_, _, _ = s.RecordAuthFailure(ctx, params2)
		_, _, _ = s.RecordAuthFailure(ctx, params2)
		lockedNow, retry, err = s.RecordAuthFailure(ctx, params2)
		if err != nil || !lockedNow || retry != 2*time.Minute {
			t.Fatalf("expected exponential backoff 2m, got locked=%v retry=%v err=%v", lockedNow, retry, err)
		}
		if err := s.ResetAuthLockout(ctx, key); err != nil {
			t.Fatalf("ResetAuthLockout failed: %v", err)
		}
		if locked, _, err := s.CheckAuthLockout(ctx, key, params2.Now.Add(10*time.Second)); err != nil || locked {
			t.Fatalf("expected unlocked after reset, got locked=%v err=%v", locked, err)
		}
	})

	t.Run("ConsumeInvitationDeletedPresetGroup", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)
		now := time.Now().UTC().Truncate(time.Microsecond)
		admin := mustCreateUser(t, s, "invadmin", now)

		g, err := s.CreateGroup(ctx, storage.Group{
			ID: crypto.NewUUIDv7(), Slug: "ephemeral-grp", DisplayName: "Ephemeral", CreatedAt: now,
		}, admin.ID, "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		_, tokHash, _ := crypto.GenerateToken(32)
		if err := s.CreateInvitation(ctx, storage.Invitation{
			ID: crypto.NewUUIDv7(), TokenSHA256: tokHash, PresetGroups: []string{g.ID},
			CreatedBy: admin.ID, ExpiresAt: now.Add(time.Hour),
		}, nil, admin.ID, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteGroup(ctx, g.ID, admin.ID, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}

		_, err = s.ConsumeInvitation(ctx, storage.ConsumeInvitationParams{
			TokenSHA256: tokHash,
			Now:         now,
			Principal: &storage.Principal{
				ID: crypto.NewUUIDv7(), Kind: storage.PrincipalKindHuman,
				Username: "ghostgrpuser", DisplayName: "Ghost", Email: "ghost@example.com",
			},
			PasswordHash: "hash",
			ClientIP:     "127.0.0.1",
		})
		if !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for deleted preset group, got %v", err)
		}
		// Transaction must have rolled back: principal must not exist and invite remains unconsumed.
		if _, err := s.GetPrincipalByUsername(ctx, "ghostgrpuser"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("expected rolled-back principal not to exist, got %v", err)
		}
		inv, err := s.GetInvitationByTokenHash(ctx, tokHash)
		if err != nil || inv.ConsumedAt != nil {
			t.Fatalf("expected invitation to remain unconsumed, got inv=%+v err=%v", inv, err)
		}
	})

	t.Run("RedeemCodePKCEBurnWithoutGrant", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)
		now := time.Now().UTC().Truncate(time.Microsecond)
		p := mustCreateUser(t, s, "pkceuser", now)
		app, client := mustCreateOIDCApp(t, s, "pkceapp", "pkce-client", now)

		// RFC 7636 Appendix B test vector (43-char verifier).
		validVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		sum := sha256.Sum256([]byte(validVerifier))
		challenge := base64.RawURLEncoding.EncodeToString(sum[:])

		_, codeHash, _ := crypto.GenerateToken(32)
		_, refreshHash, _ := crypto.GenerateToken(32)
		grantID := crypto.NewUUIDv7()
		if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
			Code: storage.OIDCAuthCode{
				CodeSHA256: codeHash, ApplicationID: app.ID,
				SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
				RedirectURI: client.RedirectURIs[0], Scopes: []string{"openid"},
				AMR: []string{"pwd"}, AuthTime: now,
				CodeChallenge: challenge, CodeChallengeMethod: "S256",
				ExpiresAt: now.Add(time.Minute),
			},
			ClientIP: "127.0.0.1",
		}); err != nil {
			t.Fatal(err)
		}

		// Bad verifier must return ErrPKCEFailed and burn the code without inserting a grant row.
		_, err := s.RedeemCode(ctx, storage.RedeemCodeParams{
			CodeSHA256: codeHash, ClientID: client.ClientID, RedirectURI: client.RedirectURIs[0],
			RequirePKCE: true, CodeVerifier: "wrong-verifier-that-is-at-least-43-characters-long",
			Now: now, InitialRefreshHash: refreshHash, RefreshExpiresAt: now.Add(time.Hour),
			ClientIP: "127.0.0.1", GrantID: grantID, FamilyID: crypto.NewUUIDv7(),
		})
		if !errors.Is(err, storage.ErrPKCEFailed) {
			t.Fatalf("expected ErrPKCEFailed, got %v", err)
		}
		if _, err := s.GetGrantByID(ctx, grantID); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("expected no grant row persisted on PKCE failure, got %v", err)
		}
		// Subsequent attempt with valid verifier must fail because the code was burned.
		_, err = s.RedeemCode(ctx, storage.RedeemCodeParams{
			CodeSHA256: codeHash, ClientID: client.ClientID, RedirectURI: client.RedirectURIs[0],
			RequirePKCE: true, CodeVerifier: validVerifier,
			Now: now, InitialRefreshHash: refreshHash, RefreshExpiresAt: now.Add(time.Hour),
			ClientIP: "127.0.0.1", GrantID: crypto.NewUUIDv7(), FamilyID: crypto.NewUUIDv7(),
		})
		if !errors.Is(err, storage.ErrCodeAlreadyUsed) {
			t.Fatalf("expected burned code to return ErrCodeAlreadyUsed, got %v", err)
		}
	})

	t.Run("AuthCodeReplayRevokesGrantFamily", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)
		now := time.Now().UTC().Truncate(time.Microsecond)
		p := mustCreateUser(t, s, "replayuser", now)
		app, client := mustCreateOIDCApp(t, s, "replayapp", "replay-client", now)

		verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		sum := sha256.Sum256([]byte(verifier))
		challenge := base64.RawURLEncoding.EncodeToString(sum[:])

		_, codeHash, _ := crypto.GenerateToken(32)
		_, refHash, _ := crypto.GenerateToken(32)
		grantID := crypto.NewUUIDv7()
		familyID := crypto.NewUUIDv7()
		if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
			Code: storage.OIDCAuthCode{
				CodeSHA256: codeHash, ApplicationID: app.ID,
				SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
				RedirectURI: client.RedirectURIs[0], Scopes: []string{"openid", "offline_access"},
				AMR: []string{"pwd"}, AuthTime: now,
				CodeChallenge: challenge, CodeChallengeMethod: "S256",
				ExpiresAt: now.Add(time.Minute),
			},
			ClientIP: "127.0.0.1",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.RedeemCode(ctx, storage.RedeemCodeParams{
			CodeSHA256: codeHash, ClientID: client.ClientID, RedirectURI: client.RedirectURIs[0],
			RequirePKCE: true, CodeVerifier: verifier, Now: now,
			InitialRefreshHash: refHash, RefreshExpiresAt: now.Add(time.Hour),
			ClientIP: "127.0.0.1", GrantID: grantID, FamilyID: familyID,
		}); err != nil {
			t.Fatalf("initial redeem failed: %v", err)
		}
		// Replay the already-consumed auth code -> must revoke the issued grant family.
		if _, err := s.RedeemCode(ctx, storage.RedeemCodeParams{
			CodeSHA256: codeHash, ClientID: client.ClientID, RedirectURI: client.RedirectURIs[0],
			RequirePKCE: true, CodeVerifier: verifier, Now: now,
			ClientIP: "127.0.0.1",
		}); !errors.Is(err, storage.ErrCodeAlreadyUsed) {
			t.Fatalf("expected ErrCodeAlreadyUsed on replay, got %v", err)
		}
		g, err := s.GetGrantByID(ctx, grantID)
		if err != nil {
			t.Fatal(err)
		}
		if g.RevokedAt == nil {
			t.Fatal("expected grant issued from replayed auth code to be revoked")
		}
	})

	t.Run("UnsolicitedCodeVerifierRejected", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)
		now := time.Now().UTC().Truncate(time.Microsecond)
		p := mustCreateUser(t, s, "unsolpkce", now)
		app, client := mustCreateOIDCApp(t, s, "unsolapp", "unsol-client", now)

		_, codeHash, _ := crypto.GenerateToken(32)
		if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
			Code: storage.OIDCAuthCode{
				CodeSHA256: codeHash, ApplicationID: app.ID,
				SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
				RedirectURI: client.RedirectURIs[0], Scopes: []string{"openid"},
				AMR: []string{"pwd"}, AuthTime: now,
				ExpiresAt: now.Add(time.Minute),
			},
			ClientIP: "127.0.0.1",
		}); err != nil {
			t.Fatal(err)
		}
		_, err := s.RedeemCode(ctx, storage.RedeemCodeParams{
			CodeSHA256: codeHash, ClientID: client.ClientID, RedirectURI: client.RedirectURIs[0],
			RequirePKCE: false, CodeVerifier: "unexpected-verifier-that-is-at-least-43-characters",
			Now: now, ClientIP: "127.0.0.1",
		})
		if !errors.Is(err, storage.ErrPKCEFailed) {
			t.Fatalf("expected ErrPKCEFailed for unsolicited code_verifier, got %v", err)
		}
	})

	t.Run("MultiHopRefreshReplayRevokesFamily", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)
		now := time.Now().UTC().Truncate(time.Microsecond)
		p := mustCreateUser(t, s, "multihop", now)
		app, client := mustCreateOIDCApp(t, s, "multihopapp", "multihop-client", now)

		_, codeHash, _ := crypto.GenerateToken(32)
		_, t1Hash, _ := crypto.GenerateToken(32)
		_, t2Hash, _ := crypto.GenerateToken(32)
		_, t3Hash, _ := crypto.GenerateToken(32)
		_, t4Hash, _ := crypto.GenerateToken(32)
		grantID := crypto.NewUUIDv7()
		familyID := crypto.NewUUIDv7()
		if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
			Code: storage.OIDCAuthCode{
				CodeSHA256: codeHash, ApplicationID: app.ID,
				SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
				RedirectURI: client.RedirectURIs[0], Scopes: []string{"openid", "offline_access"},
				AMR: []string{"pwd"}, AuthTime: now,
				ExpiresAt: now.Add(time.Minute),
			},
			ClientIP: "127.0.0.1",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.RedeemCode(ctx, storage.RedeemCodeParams{
			CodeSHA256: codeHash, ClientID: client.ClientID, RedirectURI: client.RedirectURIs[0],
			RequirePKCE: false, Now: now, InitialRefreshHash: t1Hash, RefreshExpiresAt: now.Add(time.Hour),
			ClientIP: "127.0.0.1", GrantID: grantID, FamilyID: familyID,
		}); err != nil {
			t.Fatal(err)
		}
		// T1 -> T2 -> T3
		if _, err := s.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
			PresentedTokenSHA256: t1Hash, NewTokenSHA256: t2Hash, NewExpiresAt: now.Add(time.Hour),
			Now: now, ClientIP: "127.0.0.1", ExpectedApplicationID: app.ID,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
			PresentedTokenSHA256: t2Hash, NewTokenSHA256: t3Hash, NewExpiresAt: now.Add(time.Hour),
			Now: now, ClientIP: "127.0.0.1", ExpectedApplicationID: app.ID,
		}); err != nil {
			t.Fatal(err)
		}
		// Replay T1 (two hops old) -> must detect reuse and revoke entire family including T3.
		if _, err := s.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
			PresentedTokenSHA256: t1Hash, NewTokenSHA256: t4Hash, NewExpiresAt: now.Add(time.Hour),
			Now: now, ClientIP: "127.0.0.1", ExpectedApplicationID: app.ID,
		}); !errors.Is(err, storage.ErrRefreshReuseDetected) {
			t.Fatalf("expected ErrRefreshReuseDetected on multi-hop replay of T1, got %v", err)
		}
		if _, err := s.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
			PresentedTokenSHA256: t3Hash, NewTokenSHA256: t4Hash, NewExpiresAt: now.Add(time.Hour),
			Now: now, ClientIP: "127.0.0.1", ExpectedApplicationID: app.ID,
		}); !errors.Is(err, storage.ErrRefreshRevoked) {
			t.Fatalf("expected ErrRefreshRevoked for T3 after T1 replay, got %v", err)
		}
	})

	t.Run("ExportAndPurgeAuditEvents", func(t *testing.T) {
		ctx := context.Background()
		s := bootstrapStore(t, newStore)
		now := time.Now().UTC().Truncate(time.Microsecond)
		for i := 0; i < 3; i++ {
			if err := s.WriteAuditEvent(ctx, storage.AuditEvent{
				ID:           crypto.NewUUIDv7(),
				OccurredAt:   now.Add(time.Duration(i) * time.Second),
				EventType:    fmt.Sprintf("test.event.%d", i),
				IPAddr:       "127.0.0.1",
				Outcome:      storage.AuditOutcomeSuccess,
				MetadataJSON: "{}",
			}); err != nil {
				t.Fatal(err)
			}
		}
		exported, err := s.ExportAuditEvents(ctx)
		if err != nil {
			t.Fatalf("ExportAuditEvents failed: %v", err)
		}
		if len(exported) < 3 {
			t.Fatalf("expected at least 3 exported audit events, got %d", len(exported))
		}
		if exported[0].OccurredAt.Before(exported[1].OccurredAt) {
			t.Fatalf("expected exported audit events ordered newest first, got %v before %v", exported[0].OccurredAt, exported[1].OccurredAt)
		}
		deleted, err := s.PurgeAuditEvents(ctx, "actor-purge-test", "127.0.0.1", now.Add(time.Minute))
		if err != nil {
			t.Fatalf("PurgeAuditEvents failed: %v", err)
		}
		if int(deleted) != len(exported) {
			t.Fatalf("expected deleted count %d to match exported count %d", deleted, len(exported))
		}
		after, err := s.ExportAuditEvents(ctx)
		if err != nil {
			t.Fatalf("ExportAuditEvents after purge failed: %v", err)
		}
		if len(after) != 1 || after[0].EventType != "admin.audit_purged" || after[0].ActorPrincipalID != "actor-purge-test" {
			t.Fatalf("expected durable admin.audit_purged event after purge, got %+v", after)
		}
		listed, err := s.ListAuditEvents(ctx, storage.AuditFilter{Limit: 10})
		if err != nil || len(listed) != 1 || listed[0].EventType != "admin.audit_purged" {
			t.Fatalf("expected 1 admin.audit_purged listed audit event after purge, got %+v err=%v", listed, err)
		}
	})

	t.Run("EmergencyLockdown", func(t *testing.T) {
		testEmergencyLockdown(t, newStore)
	})

	t.Run("ConcurrentRefreshReplayRace_HIGH01", func(t *testing.T) {
		testConcurrentRefreshReplayRace(t, newStore)
	})

	t.Run("PasswordChangeAndRevokeAllGrants_HIGH02", func(t *testing.T) {
		testPasswordChangeAndRevokeAllGrants(t, newStore)
	})

	t.Run("LockdownFencing_HIGH01", func(t *testing.T) {
		testLockdownFencing(t, newStore)
	})

	t.Run("SessionBoundRefreshTokens_HIGH02", func(t *testing.T) {
		testSessionBoundRefreshTokens(t, newStore)
	})

	t.Run("RotateSessionAtomicity_MEDIUM04", func(t *testing.T) {
		testRotateSessionAtomicity(t, newStore)
	})

	t.Run("WebAuthnSignCountConditional_MEDIUM02", func(t *testing.T) {
		testWebAuthnSignCountConditional(t, newStore)
	})

	t.Run("PurgeExpiredAuthArtifacts_HIGH03", func(t *testing.T) {
		testPurgeExpiredAuthArtifacts(t, newStore)
	})
}

func testSigningKeys(t *testing.T) []storage.SigningKey {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	rsaKP, err := crypto.GenerateSigningKey(crypto.AlgRS256)
	if err != nil {
		t.Fatal(err)
	}
	edKP, err := crypto.GenerateSigningKey(crypto.AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	return []storage.SigningKey{
		{KID: rsaKP.KID, Alg: string(rsaKP.Alg), Status: storage.KeyStatusActive, PublicJWKJSON: rsaKP.PublicJWKJSON, PrivateKeyCiphertext: []byte("enc-rsa"), CreatedAt: now},
		{KID: edKP.KID, Alg: string(edKP.Alg), Status: storage.KeyStatusActive, PublicJWKJSON: edKP.PublicJWKJSON, PrivateKeyCiphertext: []byte("enc-ed"), CreatedAt: now},
	}
}

func bootstrapStore(t *testing.T, newStore func(t *testing.T) storage.Provider) storage.Provider {
	t.Helper()
	s := newStore(t)
	_, tokHash, _ := crypto.GenerateToken(32)
	inv := storage.Invitation{
		ID:           crypto.NewUUIDv7(),
		TokenSHA256:  tokHash,
		PresetGroups: []string{},
		ExpiresAt:    time.Now().UTC().Add(15 * time.Minute),
	}
	if err := s.Bootstrap(context.Background(), testSigningKeys(t), inv); err != nil {
		t.Fatalf("bootstrapStore failed: %v", err)
	}
	return s
}

func mustCreateUser(t *testing.T, s storage.Provider, username string, now time.Time) storage.Principal {
	t.Helper()
	pid := crypto.NewUUIDv7()
	p, err := s.CreatePrincipal(context.Background(), storage.CreatePrincipalParams{
		Principal: storage.Principal{
			ID: pid, Kind: storage.PrincipalKindHuman, Username: username,
			DisplayName: username, Email: username + "@lab.example.com",
			EmailVerified: true, Status: storage.PrincipalStatusActive,
			CreatedAt: now, UpdatedAt: now,
		},
		Identity: storage.PrincipalIdentity{
			ID: crypto.NewUUIDv7(), PrincipalID: pid,
			Provider: "local", ExternalSubject: pid, LinkedAt: now,
		},
	})
	if err != nil {
		t.Fatalf("mustCreateUser(%s): %v", username, err)
	}
	return p
}

func mustCreateOIDCApp(t *testing.T, s storage.Provider, slug, clientID string, now time.Time) (storage.Application, storage.OIDCClient) {
	t.Helper()
	appID := crypto.NewUUIDv7()
	app := storage.Application{
		ID: appID, Slug: slug, DisplayName: slug, ShowInPortal: true,
		Mode: storage.AppModeOIDC, Preset: "custom",
		AssurancePolicy:       storage.AssuranceStandard,
		AllowedPrincipalKinds: []string{storage.PrincipalKindHuman},
		AllowedAuthSources:    []string{"local"},
		Enabled:               true,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	client := storage.OIDCClient{
		ApplicationID:          appID,
		ClientID:               clientID,
		ClientType:             "confidential",
		RedirectURIs:           []string{"https://rp.example.com/callback"},
		PostLogoutRedirectURIs: []string{},
		GrantTypes:             []string{"authorization_code", "refresh_token"},
		RequirePKCE:            true,
		SigningAlg:             "RS256",
		AccessTokenTTLSeconds:  900,
		RefreshTokenTTLSeconds: 86400,
		ClaimsMappingJSON:      "{}",
	}
	created, err := s.CreateApplication(context.Background(), app, &client, "", "127.0.0.1")
	if err != nil {
		t.Fatalf("mustCreateOIDCApp(%s): %v", slug, err)
	}
	return created, client
}

func runDeleteAppParity(t *testing.T, newStore func(t *testing.T) storage.Provider) {
	ctx := context.Background()
	s := bootstrapStore(t, newStore)
	now := time.Now().UTC().Truncate(time.Microsecond)
	app, _ := mustCreateOIDCApp(t, s, "del-parity", "del-parity-client", now)
	pid := crypto.NewUUIDv7()
	p, err := s.CreatePrincipal(ctx, storage.CreatePrincipalParams{
		Principal: storage.Principal{
			ID: pid, Kind: storage.PrincipalKindHuman,
			Username: "deluser", DisplayName: "Del User", Status: storage.PrincipalStatusActive,
			CreatedAt: now, UpdatedAt: now,
		},
		Identity: storage.PrincipalIdentity{
			ID: crypto.NewUUIDv7(), PrincipalID: pid, Provider: "local",
			ExternalSubject: pid, LinkedAt: now,
		},
		ActorID:  pid,
		ClientIP: "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertApplicationGrant(ctx, storage.ApplicationGrant{
		ApplicationID: app.ID, PrincipalID: p.ID, AppRoles: []string{"user"},
	}, p.ID, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	_, txHash, _ := crypto.GenerateToken(32)
	if err := s.CreatePendingTx(ctx, storage.PendingAuthTransaction{
		ID: crypto.NewUUIDv7(), TxRefSHA256: txHash, ApplicationID: app.ID,
		OIDCParamsJSON: "{}", ExpiresAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	_, codeHash, _ := crypto.GenerateToken(32)
	if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
		Code: storage.OIDCAuthCode{
			CodeSHA256: codeHash, ApplicationID: app.ID,
			SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
			RedirectURI: "https://rp.example.com/callback", Scopes: []string{"openid"},
			AMR: []string{"pwd"}, AuthTime: now, ExpiresAt: now.Add(time.Minute),
		},
		ClientIP: "127.0.0.1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteApplication(ctx, app.ID, p.ID, "127.0.0.1"); err != nil {
		t.Fatalf("DeleteApplication failed: %v", err)
	}
	if _, err := s.GetApplicationByID(ctx, app.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteApplication, got %v", err)
	}
	if grants, err := s.ListApplicationGrants(ctx, app.ID); err != nil || len(grants) != 0 {
		t.Fatalf("expected grants cleaned up after DeleteApplication, got %v err=%v", grants, err)
	}
	if _, err := s.GetPendingTxByRefHash(ctx, txHash, now); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected pending tx cleaned up after DeleteApplication, got %v", err)
	}
}

func testEmergencyLockdown(t *testing.T, newStore func(t *testing.T) storage.Provider) {
	ctx := context.Background()
	s := bootstrapStore(t, newStore)
	now := time.Now().UTC().Truncate(time.Microsecond)

	// Default state is normal.
	st, err := s.GetLockdownState(ctx)
	if err != nil {
		t.Fatalf("GetLockdownState default: %v", err)
	}
	if st.Mode != storage.LockdownNormal {
		t.Fatalf("expected default mode normal, got %q", st.Mode)
	}

	p, err := s.CreatePrincipal(ctx, storage.CreatePrincipalParams{
		Principal: storage.Principal{
			ID: crypto.NewUUIDv7(), Kind: storage.PrincipalKindHuman,
			Username: "lockdown-user", DisplayName: "Lockdown User",
			Email: "lockdown@example.com", Status: storage.PrincipalStatusActive,
		},
		Identity: storage.PrincipalIdentity{
			ID: crypto.NewUUIDv7(), Provider: "local", ExternalSubject: crypto.NewUUIDv7(), LinkedAt: now,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	app, err := s.CreateApplication(ctx, storage.Application{
		ID: crypto.NewUUIDv7(), Slug: "lockdown-app", DisplayName: "Lockdown App",
		Mode: storage.AppModeOIDC, Preset: "custom", AssurancePolicy: storage.AssuranceStandard,
		AllowedPrincipalKinds: []string{"human"}, AllowedAuthSources: []string{"local"}, Enabled: true,
	}, &storage.OIDCClient{
		ClientID: "lockdown-client", ClientType: "confidential",
		RedirectURIs: []string{"https://rp.example.com/cb"},
		GrantTypes:   []string{"authorization_code", "refresh_token"}, RequirePKCE: true, SigningAlg: "EdDSA",
	}, p.ID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	_, sessHash, _ := crypto.GenerateToken(32)
	if err := s.CreateSession(ctx, storage.BrowserSession{
		ID: crypto.NewUUIDv7(), TokenSHA256: sessHash,
		SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID,
		AuthSource: "local", AMR: []string{"pwd"},
		LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	_, txHash, _ := crypto.GenerateToken(32)
	if err := s.CreatePendingTx(ctx, storage.PendingAuthTransaction{
		ID: crypto.NewUUIDv7(), TxRefSHA256: txHash, ApplicationID: app.ID,
		OIDCParamsJSON: "{}", ExpiresAt: now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	_, codeHash, _ := crypto.GenerateToken(32)
	if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
		Code: storage.OIDCAuthCode{
			CodeSHA256: codeHash, ApplicationID: app.ID,
			SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
			RedirectURI: "https://rp.example.com/cb", Scopes: []string{"openid"},
			AMR: []string{"pwd"}, AuthTime: now, ExpiresAt: now.Add(time.Minute),
		},
		ClientIP: "127.0.0.1",
	}); err != nil {
		t.Fatal(err)
	}
	_, rtHash, _ := crypto.GenerateToken(32)
	if _, err := s.RedeemCode(ctx, storage.RedeemCodeParams{
		CodeSHA256: codeHash, ClientID: "lockdown-client", RedirectURI: "https://rp.example.com/cb",
		InitialRefreshHash: rtHash, RefreshExpiresAt: now.Add(24 * time.Hour),
		Now: now, ClientIP: "127.0.0.1",
	}); err != nil {
		t.Fatal(err)
	}
	// Create a second unconsumed auth code to test purge during evacuate.
	_, codeHash2, _ := crypto.GenerateToken(32)
	if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
		Code: storage.OIDCAuthCode{
			CodeSHA256: codeHash2, ApplicationID: app.ID,
			SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
			RedirectURI: "https://rp.example.com/cb", Scopes: []string{"openid"},
			AMR: []string{"pwd"}, AuthTime: now, ExpiresAt: now.Add(time.Minute),
		},
		ClientIP: "127.0.0.1",
	}); err != nil {
		t.Fatal(err)
	}

	// Level 1: freeze without revoking sessions preserves active session & grant.
	res, err := s.SetLockdownState(ctx, storage.SetLockdownParams{
		Mode: storage.LockdownFreeze, Reason: "investigating alert",
		Actor: "admin_user:" + p.ID, ActorPrincipalID: p.ID, Source: "127.0.0.1", Now: now,
	})
	if err != nil {
		t.Fatalf("SetLockdownState(freeze): %v", err)
	}
	if res.FromMode != storage.LockdownNormal || res.State.Mode != storage.LockdownFreeze {
		t.Fatalf("unexpected freeze transition: %+v", res)
	}
	stats, err := s.GetLockdownStats(ctx, now)
	if err != nil || stats.ActiveSessions != 1 || stats.ActiveRefreshGrants != 1 {
		t.Fatalf("expected 1 active session and 1 grant after non-revoking freeze, got %+v err=%v", stats, err)
	}

	// Level 2: evacuate revokes all sessions & grants, purges pending tx & auth codes, retires old keys & installs new key.
	newKP, err := crypto.GenerateSigningKey(crypto.AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	evRes, err := s.SetLockdownState(ctx, storage.SetLockdownParams{
		Mode: storage.LockdownEvacuate, Reason: "confirmed compromise",
		Actor: "cli_local:root@host", Source: "tty", Now: now.Add(time.Second),
		ReplacementKeys: []storage.SigningKey{{
			KID: newKP.KID, Alg: string(newKP.Alg), Status: storage.KeyStatusActive,
			PublicJWKJSON: newKP.PublicJWKJSON, PrivateKeyCiphertext: []byte("enc-new"), CreatedAt: now.Add(time.Second),
		}},
	})
	if err != nil {
		t.Fatalf("SetLockdownState(evacuate): %v", err)
	}
	if evRes.SessionsRevoked < 1 || evRes.GrantsRevoked < 1 || evRes.PendingTxPurged < 1 || evRes.AuthCodesPurged < 1 || evRes.SigningKeysRetired < 1 || evRes.SigningKeysInstalled != 1 {
		t.Fatalf("unexpected evacuate counts: %+v", evRes)
	}
	statsAfter, err := s.GetLockdownStats(ctx, now.Add(time.Second))
	if err != nil || statsAfter.ActiveSessions != 0 || statsAfter.ActiveRefreshGrants != 0 {
		t.Fatalf("expected 0 active sessions and 0 grants after evacuate, got %+v err=%v", statsAfter, err)
	}
	keys, err := s.ListSigningKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var activeCount int
	var activeKID string
	for _, k := range keys {
		if k.Status == storage.KeyStatusActive {
			activeCount++
			activeKID = k.KID
		}
	}
	if activeCount != 1 || activeKID != newKP.KID {
		t.Fatalf("expected only new key %q active after evacuate, got count=%d kid=%q", newKP.KID, activeCount, activeKID)
	}

	// Lift back to normal.
	liftRes, err := s.SetLockdownState(ctx, storage.SetLockdownParams{
		Mode: storage.LockdownNormal, Reason: "incident resolved",
		Actor: "cli_local:root@host", Source: "cli", Now: now.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatalf("SetLockdownState(normal): %v", err)
	}
	if liftRes.FromMode != storage.LockdownEvacuate || liftRes.State.Mode != storage.LockdownNormal {
		t.Fatalf("unexpected lift transition: %+v", liftRes)
	}
	stFinal, err := s.GetLockdownState(ctx)
	if err != nil || stFinal.Mode != storage.LockdownNormal || stFinal.EngagedAt != nil {
		t.Fatalf("expected normal state with nil engaged_at, got %+v err=%v", stFinal, err)
	}
	audits, err := s.ListAuditEvents(ctx, storage.AuditFilter{EventType: "security.lockdown_changed", Limit: 10})
	if err != nil || len(audits) != 3 {
		t.Fatalf("expected 3 security.lockdown_changed audit events, got %d err=%v", len(audits), err)
	}
}

func testConcurrentRefreshReplayRace(t *testing.T, newStore func(t *testing.T) storage.Provider) {
	ctx := context.Background()
	s := bootstrapStore(t, newStore)
	now := time.Now().UTC().Truncate(time.Microsecond)

	p := createTestPrincipal(t, ctx, s, "race-user", now)
	app := createTestApp(t, ctx, s, "race-app", now)

	for trial := 0; trial < 20; trial++ {
		_, codeHash, _ := crypto.GenerateToken(32)
		_, rtHash, _ := crypto.GenerateToken(32)
		grantID := crypto.NewUUIDv7()
		familyID := crypto.NewUUIDv7()

		if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
			Code: storage.OIDCAuthCode{
				CodeSHA256: codeHash, ApplicationID: app.ID,
				SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID,
				AuthSource: "local", RedirectURI: "https://rp.example.com/cb",
				Scopes: []string{"openid", "offline_access"}, AMR: []string{"pwd"},
				AuthTime: now, ExpiresAt: now.Add(time.Minute),
			},
			ClientIP: "127.0.0.1",
		}); err != nil {
			t.Fatalf("trial %d CreateAuthCode: %v", trial, err)
		}
		if _, err := s.RedeemCode(ctx, storage.RedeemCodeParams{
			CodeSHA256: codeHash, ClientID: "race-app", RedirectURI: "https://rp.example.com/cb",
			Now: now, InitialRefreshHash: rtHash, RefreshExpiresAt: now.Add(time.Hour),
			ClientIP: "127.0.0.1", GrantID: grantID, FamilyID: familyID,
		}); err != nil {
			t.Fatalf("trial %d RedeemCode: %v", trial, err)
		}

		_, newHashA, _ := crypto.GenerateToken(32)
		_, newHashB, _ := crypto.GenerateToken(32)
		start := make(chan struct{})
		type result struct {
			err  error
			hash []byte
		}
		resCh := make(chan result, 2)
		for _, nh := range [][]byte{newHashA, newHashB} {
			go func(nextHash []byte) {
				<-start
				_, err := s.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
					PresentedTokenSHA256:  rtHash,
					NewTokenSHA256:        nextHash,
					NewExpiresAt:          now.Add(time.Hour),
					Now:                   now.Add(time.Millisecond),
					ClientIP:              "127.0.0.1",
					ExpectedApplicationID: app.ID,
				})
				resCh <- result{err: err, hash: nextHash}
			}(nh)
		}
		close(start)

		r1 := <-resCh
		r2 := <-resCh
		var wins, reuses int
		var winningHash []byte
		for _, r := range []result{r1, r2} {
			switch {
			case r.err == nil:
				wins++
				winningHash = r.hash
			case errors.Is(r.err, storage.ErrRefreshReuseDetected):
				reuses++
			default:
				t.Fatalf("trial %d unexpected RotateRefreshToken error: %v", trial, r.err)
			}
		}
		if wins != 1 || reuses != 1 {
			t.Fatalf("trial %d expected 1 win and 1 ErrRefreshReuseDetected, got wins=%d reuses=%d (r1=%v r2=%v)", trial, wins, reuses, r1.err, r2.err)
		}
		g, err := s.GetGrantByID(ctx, grantID)
		if err != nil {
			t.Fatalf("trial %d GetGrantByID: %v", trial, err)
		}
		if g.RevokedAt == nil {
			t.Fatalf("trial %d expected grant family %s to be revoked after parallel replay", trial, familyID)
		}
		_, followHash, _ := crypto.GenerateToken(32)
		if _, err := s.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
			PresentedTokenSHA256:  winningHash,
			NewTokenSHA256:        followHash,
			NewExpiresAt:          now.Add(time.Hour),
			Now:                   now.Add(2 * time.Millisecond),
			ClientIP:              "127.0.0.1",
			ExpectedApplicationID: app.ID,
		}); !errors.Is(err, storage.ErrRefreshRevoked) {
			t.Fatalf("trial %d expected winner token to fail with ErrRefreshRevoked, got %v", trial, err)
		}
	}
}

func testPasswordChangeAndRevokeAllGrants(t *testing.T, newStore func(t *testing.T) storage.Provider) {
	ctx := context.Background()
	s := bootstrapStore(t, newStore)
	now := time.Now().UTC().Truncate(time.Microsecond)
	p := createTestPrincipal(t, ctx, s, "pw-user", now)
	app := createTestApp(t, ctx, s, "pw-app", now)

	makeSession := func(id string) (storage.BrowserSession, []byte) {
		_, tokHash, _ := crypto.GenerateToken(32)
		return storage.BrowserSession{
			ID: id, TokenSHA256: tokHash, SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID,
			AuthSource: "local", AMR: []string{"pwd"}, LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
			IPAddr: "127.0.0.1", UserAgent: "test",
		}, tokHash
	}
	issueGrant := func() (string, []byte) {
		_, codeHash, _ := crypto.GenerateToken(32)
		_, rtHash, _ := crypto.GenerateToken(32)
		gid := crypto.NewUUIDv7()
		fid := crypto.NewUUIDv7()
		if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
			Code: storage.OIDCAuthCode{
				CodeSHA256: codeHash, ApplicationID: app.ID, SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID,
				AuthSource: "local", RedirectURI: "https://rp.example.com/cb",
				Scopes: []string{"openid", "offline_access"}, AMR: []string{"pwd"},
				AuthTime: now, ExpiresAt: now.Add(time.Minute),
			},
			ClientIP: "127.0.0.1",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.RedeemCode(ctx, storage.RedeemCodeParams{
			CodeSHA256: codeHash, ClientID: "pw-app", RedirectURI: "https://rp.example.com/cb",
			Now: now, InitialRefreshHash: rtHash, RefreshExpiresAt: now.Add(time.Hour),
			ClientIP: "127.0.0.1", GrantID: gid, FamilyID: fid,
		}); err != nil {
			t.Fatal(err)
		}
		return gid, rtHash
	}

	oldSess, oldHash := makeSession(crypto.NewUUIDv7())
	if err := s.CreateSession(ctx, oldSess); err != nil {
		t.Fatal(err)
	}
	newSess, newHash := makeSession(crypto.NewUUIDv7())
	gid1, _ := issueGrant()

	if err := s.ChangePasswordAndRevokeAccess(ctx, storage.ChangePasswordParams{
		PrincipalID: p.ID,
		Argon2Hash:  "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA",
		NewSession:  newSess,
		Now:         now.Add(time.Second),
		ActorID:     p.ID,
		ClientIP:    "127.0.0.1",
	}); err != nil {
		t.Fatalf("ChangePasswordAndRevokeAccess: %v", err)
	}
	if _, err := s.GetSessionByTokenHash(ctx, oldHash, now.Add(2*time.Second)); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected old session revoked after password change, got %v", err)
	}
	if _, err := s.GetSessionByTokenHash(ctx, newHash, now.Add(2*time.Second)); err != nil {
		t.Fatalf("expected new session valid after password change, got %v", err)
	}
	if g, err := s.GetGrantByID(ctx, gid1); err != nil || g.RevokedAt == nil {
		t.Fatalf("expected grant revoked after password change, got g=%+v err=%v", g, err)
	}

	// Admin bulk revoke-all must revoke both sessions and grants.
	gid2, _ := issueGrant()
	sr, gr, err := s.RevokeAllPrincipalAccess(ctx, p.ID, now.Add(3*time.Second), p.ID, "127.0.0.1")
	if err != nil {
		t.Fatalf("RevokeAllPrincipalAccess: %v", err)
	}
	if sr != 1 || gr != 1 {
		t.Fatalf("expected 1 session and 1 grant revoked, got sr=%d gr=%d", sr, gr)
	}
	if _, err := s.GetSessionByTokenHash(ctx, newHash, now.Add(4*time.Second)); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected session revoked after RevokeAllPrincipalAccess, got %v", err)
	}
	if g, err := s.GetGrantByID(ctx, gid2); err != nil || g.RevokedAt == nil {
		t.Fatalf("expected grant revoked after RevokeAllPrincipalAccess, got g=%+v err=%v", g, err)
	}
}

func testRotateSessionAtomicity(t *testing.T, newStore func(t *testing.T) storage.Provider) {
	ctx := context.Background()
	s := bootstrapStore(t, newStore)
	now := time.Now().UTC().Truncate(time.Microsecond)
	p := createTestPrincipal(t, ctx, s, "rot-user", now)

	_, oldHash, _ := crypto.GenerateToken(32)
	oldSess := storage.BrowserSession{
		ID: crypto.NewUUIDv7(), TokenSHA256: oldHash, SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID,
		AuthSource: "local", AMR: []string{"pwd"}, LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := s.CreateSession(ctx, oldSess); err != nil {
		t.Fatal(err)
	}
	_, newHash, _ := crypto.GenerateToken(32)
	newSess := storage.BrowserSession{
		ID: crypto.NewUUIDv7(), TokenSHA256: newHash, SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID,
		AuthSource: "local", AMR: []string{"pwd", "otp"}, LastSeenAt: now.Add(time.Second), ExpiresAt: now.Add(time.Hour),
	}
	if err := s.RotateSession(ctx, oldSess.ID, newSess, now.Add(time.Second)); err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	if _, err := s.GetSessionByTokenHash(ctx, oldHash, now.Add(2*time.Second)); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected old session revoked after RotateSession, got %v", err)
	}
	if _, err := s.GetSessionByTokenHash(ctx, newHash, now.Add(2*time.Second)); err != nil {
		t.Fatalf("expected new session valid after RotateSession, got %v", err)
	}
}

func testWebAuthnSignCountConditional(t *testing.T, newStore func(t *testing.T) storage.Provider) {
	ctx := context.Background()
	s := bootstrapStore(t, newStore)
	now := time.Now().UTC().Truncate(time.Microsecond)
	p := createTestPrincipal(t, ctx, s, "wa-user", now)

	cred := storage.WebAuthnCredential{
		ID: crypto.NewUUIDv7(), PrincipalID: p.ID, Name: "Key",
		CredentialID: []byte("cred-1"), PublicKeyCBOR: []byte("pk"), AAGUID: []byte("aaguid"),
		SignCount: 0, CreatedAt: now,
	}
	if err := s.AddWebAuthnCredential(ctx, cred, p.ID, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	// Zero -> zero is permitted for non-incrementing authenticators.
	ok, err := s.UpdateWebAuthnSignCount(ctx, cred.ID, 0, 0, false, now.Add(time.Second))
	if err != nil || !ok {
		t.Fatalf("expected 0->0 update to succeed, got ok=%v err=%v", ok, err)
	}
	// Concurrent 0 -> 10: exactly one wins.
	start := make(chan struct{})
	var wins, losses atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			updated, uerr := s.UpdateWebAuthnSignCount(ctx, cred.ID, 0, 10, false, now.Add(2*time.Second))
			if uerr != nil {
				t.Errorf("unexpected error: %v", uerr)
				return
			}
			if updated {
				wins.Add(1)
			} else {
				losses.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || losses.Load() != 3 {
		t.Fatalf("expected 1 win and 3 losses on signCount race, got wins=%d losses=%d", wins.Load(), losses.Load())
	}
	// Equal nonzero or backward update rejected.
	if ok, err := s.UpdateWebAuthnSignCount(ctx, cred.ID, 10, 10, false, now.Add(3*time.Second)); err != nil || ok {
		t.Fatalf("expected equal nonzero 10->10 rejected, got ok=%v err=%v", ok, err)
	}
	if ok, err := s.UpdateWebAuthnSignCount(ctx, cred.ID, 10, 5, false, now.Add(3*time.Second)); err != nil || ok {
		t.Fatalf("expected backward 10->5 rejected, got ok=%v err=%v", ok, err)
	}
	// Monotonic advance succeeds.
	if ok, err := s.UpdateWebAuthnSignCount(ctx, cred.ID, 10, 11, true, now.Add(4*time.Second)); err != nil || !ok {
		t.Fatalf("expected monotonic 10->11 accepted, got ok=%v err=%v", ok, err)
	}
}

func testPurgeExpiredAuthArtifacts(t *testing.T, newStore func(t *testing.T) storage.Provider) {
	ctx := context.Background()
	s := bootstrapStore(t, newStore)
	now := time.Now().UTC().Truncate(time.Microsecond)
	p := createTestPrincipal(t, ctx, s, "janitor-user", now)
	app := createTestApp(t, ctx, s, "janitor-app", now)

	// 3 expired pending transactions + 1 live.
	for i := 0; i < 3; i++ {
		_, h, _ := crypto.GenerateToken(32)
		if err := s.CreatePendingTx(ctx, storage.PendingAuthTransaction{
			ID: crypto.NewUUIDv7(), TxRefSHA256: h, OIDCParamsJSON: "{}", ExpiresAt: now.Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
	}
	_, liveTxHash, _ := crypto.GenerateToken(32)
	liveTxID := crypto.NewUUIDv7()
	if err := s.CreatePendingTx(ctx, storage.PendingAuthTransaction{
		ID: liveTxID, TxRefSHA256: liveTxHash, OIDCParamsJSON: "{}", ExpiresAt: now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// 2 expired auth codes + 1 live.
	for i := 0; i < 2; i++ {
		_, ch, _ := crypto.GenerateToken(32)
		if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
			Code: storage.OIDCAuthCode{
				CodeSHA256: ch, ApplicationID: app.ID, SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID,
				AuthSource: "local", RedirectURI: "https://rp.example.com/cb",
				Scopes: []string{"openid"}, AMR: []string{"pwd"},
				AuthTime: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute),
			},
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Bounded batch of 2 deletes only 2 expired pending tx.
	res1, err := s.PurgeExpiredAuthArtifacts(ctx, now, 2)
	if err != nil {
		t.Fatal(err)
	}
	if res1.PendingTxDeleted != 2 || res1.AuthCodesDeleted != 2 {
		t.Fatalf("unexpected first bounded purge result: %+v", res1)
	}
	res2, err := s.PurgeExpiredAuthArtifacts(ctx, now, 10)
	if err != nil {
		t.Fatal(err)
	}
	if res2.PendingTxDeleted != 1 || res2.AuthCodesDeleted != 0 {
		t.Fatalf("unexpected second purge result: %+v", res2)
	}
	// Live transaction still present.
	if _, err := s.GetPendingTxByRefHash(ctx, liveTxHash, now); err != nil {
		t.Fatalf("expected live pending tx preserved, got %v", err)
	}
}

func createTestPrincipal(t *testing.T, ctx context.Context, s storage.Provider, username string, now time.Time) storage.Principal {
	t.Helper()
	pid := crypto.NewUUIDv7()
	p, err := s.CreatePrincipal(ctx, storage.CreatePrincipalParams{
		Principal: storage.Principal{
			ID: pid, Kind: storage.PrincipalKindHuman, Username: username,
			DisplayName: username, Email: username + "@example.com",
			Status: storage.PrincipalStatusActive, CreatedAt: now, UpdatedAt: now,
		},
		Identity: storage.PrincipalIdentity{
			ID: crypto.NewUUIDv7(), PrincipalID: pid, Provider: "local", ExternalSubject: pid, LinkedAt: now,
		},
		ClientIP: "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func createTestApp(t *testing.T, ctx context.Context, s storage.Provider, slug string, now time.Time) storage.Application {
	t.Helper()
	appID := crypto.NewUUIDv7()
	app, err := s.CreateApplication(ctx, storage.Application{
		ID: appID, Slug: slug, DisplayName: slug, Mode: storage.AppModeOIDC,
		AssurancePolicy:       storage.AssuranceStandard,
		AllowedPrincipalKinds: []string{storage.PrincipalKindHuman},
		AllowedAuthSources:    []string{"local"},
		Enabled:               true, CreatedAt: now, UpdatedAt: now,
	}, &storage.OIDCClient{
		ApplicationID: appID, ClientID: slug, ClientType: "public",
		RedirectURIs: []string{"https://rp.example.com/cb"},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
		RequirePKCE:  false, SigningAlg: "EdDSA",
		AccessTokenTTLSeconds: 900, RefreshTokenTTLSeconds: 3600,
	}, "", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return app
}

func testLockdownFencing(t *testing.T, newStore func(t *testing.T) storage.Provider) {
	t.Helper()
	ctx := context.Background()
	s := bootstrapStore(t, newStore)
	now := time.Now().UTC().Truncate(time.Microsecond)

	p := createTestPrincipal(t, ctx, s, "fence-user", now)
	app := createTestApp(t, ctx, s, "fence-app", now)

	_, s1Hash, _ := crypto.GenerateToken(32)
	s1 := storage.BrowserSession{
		ID: crypto.NewUUIDv7(), TokenSHA256: s1Hash,
		SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
		AMR: []string{"pwd"}, LastSeenAt: now, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := s.CreateSession(ctx, s1); err != nil {
		t.Fatalf("CreateSession before freeze failed: %v", err)
	}

	_, codeHash, _ := crypto.GenerateToken(32)
	if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
		Code: storage.OIDCAuthCode{
			CodeSHA256: codeHash, ApplicationID: app.ID,
			SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, SessionID: s1.ID,
			AuthSource: "local", RedirectURI: "https://rp.example.com/cb",
			Scopes: []string{"openid"}, AMR: []string{"pwd"}, AuthTime: now,
			ExpiresAt: now.Add(time.Minute),
		},
		ClientIP: "127.0.0.1",
	}); err != nil {
		t.Fatalf("CreateAuthCode before freeze failed: %v", err)
	}

	// Freeze without revoking sessions: normal auth mutations fenced, RotateSession allowed.
	fRes, err := s.SetLockdownState(ctx, storage.SetLockdownParams{
		Mode: storage.LockdownFreeze, Reason: "fencing test", Actor: "test", Source: "unit", Now: now,
	})
	if err != nil {
		t.Fatalf("freeze failed: %v", err)
	}
	if fRes.State.Generation <= 0 {
		t.Fatalf("expected generation > 0 after freeze, got %d", fRes.State.Generation)
	}
	_, s2Hash, _ := crypto.GenerateToken(32)
	if err := s.CreateSession(ctx, storage.BrowserSession{
		ID: crypto.NewUUIDv7(), TokenSHA256: s2Hash,
		SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
		AMR: []string{"pwd"}, LastSeenAt: now, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); !errors.Is(err, storage.ErrLockdownActive) {
		t.Fatalf("expected ErrLockdownActive for CreateSession during freeze, got %v", err)
	}
	if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
		Code: storage.OIDCAuthCode{
			CodeSHA256: crypto.HashTokenSHA256("other-code"), ApplicationID: app.ID,
			SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, SessionID: s1.ID,
			AuthSource: "local", RedirectURI: "https://rp.example.com/cb",
			Scopes: []string{"openid"}, AMR: []string{"pwd"}, AuthTime: now,
			ExpiresAt: now.Add(time.Minute),
		},
	}); !errors.Is(err, storage.ErrLockdownActive) {
		t.Fatalf("expected ErrLockdownActive for CreateAuthCode during freeze, got %v", err)
	}
	if _, err := s.RedeemCode(ctx, storage.RedeemCodeParams{
		CodeSHA256: codeHash, ClientID: app.Slug, RedirectURI: "https://rp.example.com/cb",
		Now: now, InitialRefreshHash: crypto.HashTokenSHA256("rt-1"), RefreshExpiresAt: now.Add(time.Hour),
	}); !errors.Is(err, storage.ErrLockdownActive) {
		t.Fatalf("expected ErrLockdownActive for RedeemCode during freeze, got %v", err)
	}
	if _, err := s.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
		PresentedTokenSHA256: crypto.HashTokenSHA256("rt-1"), NewTokenSHA256: crypto.HashTokenSHA256("rt-2"),
		NewExpiresAt: now.Add(time.Hour), Now: now, ExpectedApplicationID: app.ID,
	}); !errors.Is(err, storage.ErrLockdownActive) {
		t.Fatalf("expected ErrLockdownActive for RotateRefreshToken during freeze, got %v", err)
	}
	if _, err := s.ConsumeInvitation(ctx, storage.ConsumeInvitationParams{
		TokenSHA256: crypto.HashTokenSHA256("inv-1"), Now: now,
	}); !errors.Is(err, storage.ErrLockdownActive) {
		t.Fatalf("expected ErrLockdownActive for ConsumeInvitation during freeze, got %v", err)
	}
	_, pwNewHash, _ := crypto.GenerateToken(32)
	if err := s.ChangePasswordAndRevokeAccess(ctx, storage.ChangePasswordParams{
		PrincipalID: p.ID,
		Argon2Hash:  "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA",
		NewSession: storage.BrowserSession{
			ID: crypto.NewUUIDv7(), TokenSHA256: pwNewHash,
			SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
			AMR: []string{"pwd"}, LastSeenAt: now, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		},
		Now: now, ActorID: p.ID, ClientIP: "127.0.0.1",
	}); !errors.Is(err, storage.ErrLockdownActive) {
		t.Fatalf("expected ErrLockdownActive for ChangePasswordAndRevokeAccess during freeze, got %v", err)
	}

	// Admin RotateSession is allowed during freeze if old session is still active.
	rotID := crypto.NewUUIDv7()
	if err := s.RotateSession(ctx, s1.ID, storage.BrowserSession{
		ID: rotID, TokenSHA256: s2Hash,
		SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
		AMR: []string{"pwd"}, LastSeenAt: now, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}, now); err != nil {
		t.Fatalf("expected RotateSession allowed during non-revoking freeze, got %v", err)
	}

	// Revoke sessions via freeze --revoke-sessions: rotating old revoked session must fail.
	if _, err := s.SetLockdownState(ctx, storage.SetLockdownParams{
		Mode: storage.LockdownFreeze, RevokeSessions: true, Reason: "revoke test", Actor: "test", Source: "unit", Now: now.Add(time.Second),
	}); err != nil {
		t.Fatalf("freeze --revoke-sessions failed: %v", err)
	}
	if err := s.RotateSession(ctx, rotID, storage.BrowserSession{
		ID: crypto.NewUUIDv7(), TokenSHA256: crypto.HashTokenSHA256("s3"),
		SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
		AMR: []string{"pwd"}, LastSeenAt: now, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}, now.Add(time.Second)); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected ErrNotFound rotating revoked session, got %v", err)
	}

	// Evacuate increments evacuation_epoch and blocks RotateSession too.
	eRes, err := s.SetLockdownState(ctx, storage.SetLockdownParams{
		Mode: storage.LockdownEvacuate, Reason: "evacuate test", Actor: "test", Source: "unit", Now: now.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatalf("evacuate failed: %v", err)
	}
	if eRes.State.EvacuationEpoch != 1 {
		t.Fatalf("expected evacuation_epoch=1, got %d", eRes.State.EvacuationEpoch)
	}
	if err := s.RotateSession(ctx, rotID, storage.BrowserSession{
		ID: crypto.NewUUIDv7(), TokenSHA256: crypto.HashTokenSHA256("s4"),
		SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
		AMR: []string{"pwd"}, LastSeenAt: now, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}, now.Add(2*time.Second)); !errors.Is(err, storage.ErrLockdownActive) {
		t.Fatalf("expected ErrLockdownActive for RotateSession during evacuate, got %v", err)
	}
	if err := s.CreateInvitation(ctx, storage.Invitation{
		ID: crypto.NewUUIDv7(), TokenSHA256: crypto.HashTokenSHA256("inv-evac"),
		ExpiresAt: now.Add(time.Hour),
	}, nil, p.ID, "127.0.0.1"); !errors.Is(err, storage.ErrLockdownActive) {
		t.Fatalf("expected ErrLockdownActive for CreateInvitation during evacuate, got %v", err)
	}
}

func testSessionBoundRefreshTokens(t *testing.T, newStore func(t *testing.T) storage.Provider) {
	t.Helper()
	ctx := context.Background()
	s := bootstrapStore(t, newStore)
	now := time.Now().UTC().Truncate(time.Microsecond)

	p := createTestPrincipal(t, ctx, s, "sessbind-user", now)
	app := createTestApp(t, ctx, s, "sessbind-app", now)

	makeGrant := func(tag string) (sessID string, rtHash []byte) {
		sessID = crypto.NewUUIDv7()
		if err := s.CreateSession(ctx, storage.BrowserSession{
			ID: sessID, TokenSHA256: crypto.HashTokenSHA256("sess-" + tag),
			SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
			AMR: []string{"pwd"}, LastSeenAt: now, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		codeHash := crypto.HashTokenSHA256("code-" + tag)
		if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
			Code: storage.OIDCAuthCode{
				CodeSHA256: codeHash, ApplicationID: app.ID,
				SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, SessionID: sessID,
				AuthSource: "local", RedirectURI: "https://rp.example.com/cb",
				Scopes: []string{"openid", "offline_access"}, AMR: []string{"pwd"}, AuthTime: now,
				ExpiresAt: now.Add(time.Minute),
			},
			ClientIP: "127.0.0.1",
		}); err != nil {
			t.Fatal(err)
		}
		rtHash = crypto.HashTokenSHA256("rt-" + tag)
		if _, err := s.RedeemCode(ctx, storage.RedeemCodeParams{
			CodeSHA256: codeHash, ClientID: app.Slug, RedirectURI: "https://rp.example.com/cb",
			Now: now, InitialRefreshHash: rtHash, RefreshExpiresAt: now.Add(time.Hour),
			GrantID: crypto.NewUUIDv7(), FamilyID: crypto.NewUUIDv7(),
		}); err != nil {
			t.Fatal(err)
		}
		return sessID, rtHash
	}

	s1, rt1 := makeGrant("1")
	s2, rt2 := makeGrant("2")

	// Rotating session 1 rebinds its grant to the new session ID.
	s1New := crypto.NewUUIDv7()
	if err := s.RotateSession(ctx, s1, storage.BrowserSession{
		ID: s1New, TokenSHA256: crypto.HashTokenSHA256("sess-1-rot"),
		SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID, AuthSource: "local",
		AMR: []string{"pwd"}, LastSeenAt: now, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}, now); err != nil {
		t.Fatal(err)
	}
	rt1Rot := crypto.HashTokenSHA256("rt-1-rot")
	if _, err := s.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
		PresentedTokenSHA256: rt1, NewTokenSHA256: rt1Rot,
		NewExpiresAt: now.Add(time.Hour), Now: now, ExpectedApplicationID: app.ID,
	}); err != nil {
		t.Fatalf("expected rebound refresh token to rotate, got %v", err)
	}

	// Revoking rotated session 1 revokes rt1Rot, while sibling session 2's rt2 remains valid.
	if err := s.RevokeSession(ctx, s1New, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
		PresentedTokenSHA256: rt1Rot, NewTokenSHA256: crypto.HashTokenSHA256("rt-1-rot2"),
		NewExpiresAt: now.Add(time.Hour), Now: now.Add(time.Second), ExpectedApplicationID: app.ID,
	}); !errors.Is(err, storage.ErrRefreshRevoked) {
		t.Fatalf("expected ErrRefreshRevoked after session revoked, got %v", err)
	}
	rt2Rot := crypto.HashTokenSHA256("rt-2-rot")
	if _, err := s.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
		PresentedTokenSHA256: rt2, NewTokenSHA256: rt2Rot,
		NewExpiresAt: now.Add(time.Hour), Now: now.Add(time.Second), ExpectedApplicationID: app.ID,
	}); err != nil {
		t.Fatalf("expected sibling session refresh token to remain valid, got %v", err)
	}

	// RevokeAllPrincipalGrants revokes rt2Rot even while s2 is still active.
	n, err := s.RevokeAllPrincipalGrants(ctx, p.ID, "credential_changed", now.Add(2*time.Second))
	if err != nil || n != 1 {
		t.Fatalf("expected RevokeAllPrincipalGrants to revoke 1 grant, got n=%d err=%v", n, err)
	}
	if _, err := s.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
		PresentedTokenSHA256: rt2Rot, NewTokenSHA256: crypto.HashTokenSHA256("rt-2-rot2"),
		NewExpiresAt: now.Add(time.Hour), Now: now.Add(2 * time.Second), ExpectedApplicationID: app.ID,
	}); !errors.Is(err, storage.ErrRefreshRevoked) {
		t.Fatalf("expected ErrRefreshRevoked after RevokeAllPrincipalGrants, got %v", err)
	}

	// Legacy unbound grant (empty session_id) must be revoked by any subject session logout.
	legacyCodeHash := crypto.HashTokenSHA256("legacy-code")
	legacyRTHash := crypto.HashTokenSHA256("legacy-rt")
	if err := s.CreateAuthCode(ctx, storage.CreateAuthCodeParams{
		Code: storage.OIDCAuthCode{
			CodeSHA256: legacyCodeHash, ApplicationID: app.ID,
			SubjectPrincipalID: p.ID, ActorPrincipalID: p.ID,
			AuthSource: "local", RedirectURI: "https://rp.example.com/cb",
			Scopes: []string{"openid", "offline_access"}, AMR: []string{"pwd"}, AuthTime: now,
			ExpiresAt: now.Add(time.Minute),
		},
		ClientIP: "127.0.0.1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemCode(ctx, storage.RedeemCodeParams{
		CodeSHA256: legacyCodeHash, ClientID: app.Slug, RedirectURI: "https://rp.example.com/cb",
		Now: now, InitialRefreshHash: legacyRTHash, RefreshExpiresAt: now.Add(time.Hour),
		GrantID: crypto.NewUUIDv7(), FamilyID: crypto.NewUUIDv7(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeSession(ctx, s2, now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateRefreshToken(ctx, storage.RotateRefreshTokenParams{
		PresentedTokenSHA256: legacyRTHash, NewTokenSHA256: crypto.HashTokenSHA256("legacy-rt2"),
		NewExpiresAt: now.Add(time.Hour), Now: now.Add(3 * time.Second), ExpectedApplicationID: app.ID,
	}); !errors.Is(err, storage.ErrRefreshRevoked) {
		t.Fatalf("expected legacy unbound grant revoked by session logout, got %v", err)
	}
}
