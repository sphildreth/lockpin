// SPDX-License-Identifier: Apache-2.0
//go:build !nodecentdb

// Package decentdb implements storage.Provider using the embedded DecentDB engine
// with an exclusive process flock volume lock.
package decentdb

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	decentdbdrv "github.com/sphildreth/decentdb/bindings/go/decentdb-go/v3"

	"github.com/sphildreth/lockpin/internal/crypto"
	"github.com/sphildreth/lockpin/internal/storage"
)

//go:embed migrations/001_initial.sql
var migration001SQL string

//go:embed migrations/002_hardening.sql
var migration002SQL string

//go:embed migrations/003_security_invariants.sql
var migration003SQL string

//go:embed migrations/004_emergency_lockdown.sql
var migration004SQL string

//go:embed migrations/005_security_audit_hardening.sql
var migration005SQL string

//go:embed migrations/006_revoke_legacy_unbound_tokens.sql
var migration006SQL string

var migrations = []struct {
	version int
	sql     string
}{
	{version: 1, sql: migration001SQL},
	{version: 2, sql: migration002SQL},
	{version: 3, sql: migration003SQL},
	{version: 4, sql: migration004SQL},
	{version: 5, sql: migration005SQL},
	{version: 6, sql: migration006SQL},
}

// OpenOptions configures optional DecentDB engine parameters.
type OpenOptions struct {
	EncryptionKeyHex string
}

// Store implements storage.Provider backed by DecentDB.
type Store struct {
	path    string
	dsn     string
	db      *sql.DB
	lockF   *os.File
	writeMu sync.Mutex
}

// lockTx serializes database operations and pins the calling goroutine to a
// single OS thread for the duration of the operation/transaction. DecentDB's
// process-local writer lock is re-entrant per OS thread ID; without
// LockOSThread, Go migrating a goroutine between BEGIN and COMMIT causes a
// self-deadlock on the writer lock.
func (s *Store) lockTx() func() {
	runtime.LockOSThread()
	s.writeMu.Lock()
	return func() {
		s.writeMu.Unlock()
		runtime.UnlockOSThread()
	}
}

var _ storage.Provider = (*Store)(nil)

// Open opens an existing DecentDB database and fails closed if the file is
// missing, locked by another process, uninitialized, or at a mismatched schema version.
func Open(ctx context.Context, dbPath string) (*Store, error) {
	return OpenWithOptions(ctx, dbPath, OpenOptions{})
}

// OpenWithOptions opens an existing DecentDB database with optional engine settings (e.g. TDE).
func OpenWithOptions(ctx context.Context, dbPath string, opts OpenOptions) (*Store, error) {
	if _, err := os.Stat(dbPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", storage.ErrNotInitialized, dbPath)
		}
		return nil, fmt.Errorf("stat decentdb path %q: %w", dbPath, err)
	}
	s, err := OpenRawWithOptions(ctx, dbPath, opts)
	if err != nil {
		return nil, err
	}
	if err := s.VerifyInitialized(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// OpenRaw acquires the exclusive OS file lock on dbPath+".lock" and opens
// (or creates) the DecentDB database. Used by bootstrap, migrate, and tests.
func OpenRaw(ctx context.Context, dbPath string) (*Store, error) {
	return OpenRawWithOptions(ctx, dbPath, OpenOptions{})
}

// OpenRawWithOptions acquires the exclusive OS file lock on dbPath+".lock" and opens
// (or creates) the DecentDB database with optional engine settings (e.g. TDE).
func OpenRawWithOptions(ctx context.Context, dbPath string, opts OpenOptions) (*Store, error) {
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("resolve decentdb path %q: %w", dbPath, err)
	}
	lockF, err := acquireVolumeLock(absPath)
	if err != nil {
		return nil, err
	}
	dsn := absPath
	if opts.EncryptionKeyHex != "" {
		dsn = absPath + "?options=" + url.QueryEscape("encryption_key_hex="+opts.EncryptionKeyHex)
	}
	db, err := sql.Open("decentdb", dsn)
	if err != nil {
		_ = lockF.Close()
		return nil, fmt.Errorf("open decentdb %q: %w", absPath, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		_ = lockF.Close()
		return nil, fmt.Errorf("ping decentdb %q: %w", absPath, err)
	}
	tightenDBFilePermissions(absPath)
	return &Store{path: absPath, dsn: dsn, db: db, lockF: lockF}, nil
}

func tightenDBFilePermissions(dbPath string) {
	candidates := []string{
		dbPath,
		dbPath + ".wal",
		dbPath + "-wal",
		dbPath + ".coord",
		dbPath + "-coord",
		dbPath + ".lock",
	}
	for _, p := range candidates {
		if err := os.Chmod(p, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			continue
		}
	}
}

func (s *Store) Close() error {
	defer s.lockTx()()
	tightenDBFilePermissions(s.path)
	var err1, err2 error
	if s.db != nil {
		err1 = s.db.Close()
	}
	if s.lockF != nil {
		err2 = s.lockF.Close()
	}
	if err1 != nil {
		return err1
	}
	return err2
}

func (s *Store) Ping(ctx context.Context) error {
	defer s.lockTx()()
	return s.db.PingContext(ctx)
}

func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	defer s.lockTx()()
	return s.schemaVersionLocked(ctx)
}

func (s *Store) schemaVersionLocked(ctx context.Context) (int, error) {
	var ver sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&ver)
	if err != nil {
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "no such table") || strings.Contains(msg, "does not exist") || strings.Contains(msg, "not found") || strings.Contains(msg, "unknown table") {
			return 0, nil
		}
		return 0, err
	}
	if !ver.Valid {
		return 0, nil
	}
	return int(ver.Int64), nil
}

func (s *Store) Migrate(ctx context.Context) error {
	defer s.lockTx()()
	return s.migrateLocked(ctx)
}

func (s *Store) migrateLocked(ctx context.Context) error {
	ver, err := s.schemaVersionLocked(ctx)
	if err != nil {
		return err
	}
	if ver >= storage.LatestSchemaVersion {
		return nil
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, m := range migrations {
		if m.version <= ver {
			continue
		}
		stmts := splitSQLStatements(m.sql)
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		for _, stmt := range stmts {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("apply decentdb migration %03d statement %q: %w", m.version, truncSQL(stmt), err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES ($1, $2)`,
			m.version, now); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record decentdb migration %03d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit decentdb migration %03d: %w", m.version, err)
		}
	}
	return nil
}

func (s *Store) VerifyInitialized(ctx context.Context) error {
	defer s.lockTx()()
	ver, err := s.schemaVersionLocked(ctx)
	if err != nil {
		return err
	}
	if ver == 0 {
		return storage.ErrNotInitialized
	}
	if ver != storage.LatestSchemaVersion {
		return fmt.Errorf("%w: got %d, want %d", storage.ErrSchemaMismatch, ver, storage.LatestSchemaVersion)
	}
	var keyCount int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM signing_keys WHERE status = 'active'`).Scan(&keyCount); err != nil {
		return fmt.Errorf("check signing keys: %w", err)
	}
	if keyCount == 0 {
		return storage.ErrNotInitialized
	}
	return nil
}

func (s *Store) Bootstrap(ctx context.Context, keys []storage.SigningKey, adminInvite storage.Invitation) error {
	defer s.lockTx()()

	ver, err := s.schemaVersionLocked(ctx)
	if err != nil {
		return err
	}
	if ver > 0 {
		var keyCount int64
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM signing_keys`).Scan(&keyCount); err == nil && keyCount > 0 {
			return storage.ErrAlreadyInitialized
		}
	}
	if err := s.migrateLocked(ctx); err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for _, k := range keys {
		created := k.CreatedAt.UTC().Truncate(time.Microsecond)
		if created.IsZero() {
			created = now
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO signing_keys (kid, alg, status, public_jwk_json, private_key_ciphertext, created_at, rotated_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			k.KID, k.Alg, k.Status, k.PublicJWKJSON, k.PrivateKeyCiphertext, created, nullTime(k.RotatedAt), nullTime(k.ExpiresAt)); err != nil {
			return fmt.Errorf("insert signing key %s: %w", k.KID, err)
		}
	}
	if len(adminInvite.TokenSHA256) > 0 {
		invID := adminInvite.ID
		if invID == "" {
			invID = crypto.NewUUIDv7()
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO invitations (id, token_sha256, principal_id, preset_groups_json, created_by, expires_at, consumed_at) VALUES ($1,$2,NULL,$3,NULL,$4,NULL)`,
			invID, adminInvite.TokenSHA256, mustJSON(adminInvite.PresetGroups, "[]"), adminInvite.ExpiresAt.UTC().Truncate(time.Microsecond)); err != nil {
			return fmt.Errorf("insert bootstrap admin invitation: %w", err)
		}
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID:           crypto.NewUUIDv7(),
		OccurredAt:   now,
		EventType:    "system.bootstrap",
		Outcome:      storage.AuditOutcomeSuccess,
		MetadataJSON: "{}",
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Backup(ctx context.Context, destPath string) error {
	defer s.lockTx()()

	if fi, err := os.Lstat(destPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write backup to symlink %q", destPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat backup destination %q: %w", destPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return fmt.Errorf("create backup dir: %w", err)
	}
	sqlConn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire decentdb connection for backup: %w", err)
	}
	defer func() { _ = sqlConn.Close() }()

	type backupDriverConn interface {
		Checkpoint() error
		SaveAs(destPath string) error
	}
	if err := sqlConn.Raw(func(driverConn any) error {
		bc, ok := driverConn.(backupDriverConn)
		if !ok {
			return errors.New("decentdb driver connection does not support Checkpoint/SaveAs")
		}
		if err := bc.Checkpoint(); err != nil {
			return fmt.Errorf("checkpoint decentdb: %w", err)
		}
		if err := bc.SaveAs(destPath); err != nil {
			return fmt.Errorf("save decentdb backup: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	if err := os.Chmod(destPath, 0o600); err != nil {
		return fmt.Errorf("chmod decentdb backup %q: %w", destPath, err)
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// --- Principals & Identities ---

func (s *Store) CreatePrincipal(ctx context.Context, params storage.CreatePrincipalParams) (storage.Principal, error) {
	defer s.lockTx()()

	p := params.Principal
	now := time.Now().UTC().Truncate(time.Microsecond)
	if p.ID == "" {
		p.ID = crypto.NewUUIDv7()
	}
	p.UsernameNorm = storage.NormalizeUsername(p.Username)
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	} else {
		p.CreatedAt = p.CreatedAt.UTC().Truncate(time.Microsecond)
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = p.CreatedAt
	} else {
		p.UpdatedAt = p.UpdatedAt.UTC().Truncate(time.Microsecond)
	}
	id := params.Identity
	if id.ID == "" {
		id.ID = crypto.NewUUIDv7()
	}
	id.PrincipalID = p.ID
	if id.Provider == "" {
		id.Provider = "local"
	}
	if id.ExternalSubject == "" {
		id.ExternalSubject = p.ID
	}
	if id.LinkedAt.IsZero() {
		id.LinkedAt = p.CreatedAt
	} else {
		id.LinkedAt = id.LinkedAt.UTC().Truncate(time.Microsecond)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return storage.Principal{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `INSERT INTO principals (id, kind, username, username_norm, display_name, email, email_verified, status, is_system_admin, created_at, updated_at, disabled_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		p.ID, p.Kind, p.Username, p.UsernameNorm, p.DisplayName, p.Email, p.EmailVerified, p.Status, p.IsSystemAdmin, p.CreatedAt, p.UpdatedAt, nullTime(p.DisabledAt)); err != nil {
		if isUniqueViolation(err) {
			return storage.Principal{}, storage.ErrUsernameTaken
		}
		return storage.Principal{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO principal_identities (id, principal_id, provider, external_subject, linked_at) VALUES ($1,$2,$3,$4,$5)`,
		id.ID, id.PrincipalID, id.Provider, id.ExternalSubject, id.LinkedAt); err != nil {
		if isUniqueViolation(err) {
			return storage.Principal{}, storage.ErrConflict
		}
		return storage.Principal{}, err
	}
	if params.PasswordHash != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO credentials_password (principal_id, argon2id_hash, updated_at) VALUES ($1,$2,$3)`,
			p.ID, params.PasswordHash, p.UpdatedAt); err != nil {
			return storage.Principal{}, err
		}
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: p.CreatedAt, EventType: "principal.created",
		ActorPrincipalID: params.ActorID, SubjectPrincipalID: p.ID, IPAddr: params.ClientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: mustJSON(map[string]any{"kind": p.Kind, "username": p.Username}, "{}"),
	}); err != nil {
		return storage.Principal{}, err
	}
	if err := tx.Commit(); err != nil {
		return storage.Principal{}, err
	}
	return p, nil
}

func (s *Store) GetPrincipalByID(ctx context.Context, id string) (storage.Principal, error) {
	defer s.lockTx()()
	return s.getPrincipalByIDLocked(ctx, id)
}

func (s *Store) getPrincipalByIDLocked(ctx context.Context, id string) (storage.Principal, error) {
	return scanPrincipal(s.db.QueryRowContext(ctx, `SELECT id, kind, username, username_norm, display_name, email, email_verified, status, is_system_admin, created_at, updated_at, disabled_at FROM principals WHERE id = $1`, id))
}

func (s *Store) GetPrincipalByUsername(ctx context.Context, username string) (storage.Principal, error) {
	defer s.lockTx()()
	return scanPrincipal(s.db.QueryRowContext(ctx, `SELECT id, kind, username, username_norm, display_name, email, email_verified, status, is_system_admin, created_at, updated_at, disabled_at FROM principals WHERE username_norm = $1`, storage.NormalizeUsername(username)))
}

func (s *Store) GetPrincipalByIdentity(ctx context.Context, provider, externalSubject string) (storage.Principal, error) {
	defer s.lockTx()()
	return scanPrincipal(s.db.QueryRowContext(ctx, `SELECT p.id, p.kind, p.username, p.username_norm, p.display_name, p.email, p.email_verified, p.status, p.is_system_admin, p.created_at, p.updated_at, p.disabled_at FROM principals p JOIN principal_identities i ON i.principal_id = p.id WHERE i.provider = $1 AND i.external_subject = $2`, provider, externalSubject))
}

func (s *Store) ListPrincipals(ctx context.Context) ([]storage.Principal, error) {
	defer s.lockTx()()
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, username, username_norm, display_name, email, email_verified, status, is_system_admin, created_at, updated_at, disabled_at FROM principals ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storage.Principal
	for rows.Next() {
		p, err := scanPrincipal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) UpdatePrincipal(ctx context.Context, p storage.Principal, actorID, clientIP string) error {
	defer s.lockTx()()
	now := time.Now().UTC().Truncate(time.Microsecond)
	p.UsernameNorm = storage.NormalizeUsername(p.Username)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE principals SET username=$1, username_norm=$2, display_name=$3, email=$4, email_verified=$5, is_system_admin=$6, updated_at=$7 WHERE id=$8`,
		p.Username, p.UsernameNorm, p.DisplayName, p.Email, p.EmailVerified, p.IsSystemAdmin, now, p.ID)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrUsernameTaken
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return storage.ErrNotFound
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "principal.updated",
		ActorPrincipalID: actorID, SubjectPrincipalID: p.ID, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: "{}",
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DisablePrincipal(ctx context.Context, id, actorID, clientIP string, now time.Time) error {
	defer s.lockTx()()
	now = now.UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE principals SET status='disabled', disabled_at=$1, updated_at=$1 WHERE id=$2`, now, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return storage.ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `UPDATE browser_sessions SET revoked_at=$1 WHERE subject_principal_id=$2 AND revoked_at IS NULL`, now, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE oidc_grants SET revoked_at=$1 WHERE subject_principal_id=$2 AND revoked_at IS NULL`, now, id); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "principal.disabled",
		ActorPrincipalID: actorID, SubjectPrincipalID: id, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: "{}",
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) EnablePrincipal(ctx context.Context, id, actorID, clientIP string, now time.Time) error {
	defer s.lockTx()()
	now = now.UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE principals SET status='active', disabled_at=NULL, updated_at=$1 WHERE id=$2`, now, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return storage.ErrNotFound
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "principal.enabled",
		ActorPrincipalID: actorID, SubjectPrincipalID: id, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: "{}",
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListPrincipalIdentities(ctx context.Context, principalID string) ([]storage.PrincipalIdentity, error) {
	defer s.lockTx()()
	rows, err := s.db.QueryContext(ctx, `SELECT id, principal_id, provider, external_subject, linked_at FROM principal_identities WHERE principal_id=$1 ORDER BY linked_at ASC`, principalID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storage.PrincipalIdentity
	for rows.Next() {
		var i storage.PrincipalIdentity
		if err := rows.Scan(&i.ID, &i.PrincipalID, &i.Provider, &i.ExternalSubject, &i.LinkedAt); err != nil {
			return nil, err
		}
		i.LinkedAt = i.LinkedAt.UTC()
		out = append(out, i)
	}
	return out, rows.Err()
}

// --- Credentials ---

func (s *Store) SetPasswordCredential(ctx context.Context, principalID, argon2Hash string, now time.Time, actorID, clientIP string) error {
	defer s.lockTx()()
	now = now.UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, false); err != nil {
		return err
	}
	var existing string
	qerr := tx.QueryRowContext(ctx, `SELECT principal_id FROM credentials_password WHERE principal_id=$1`, principalID).Scan(&existing)
	if errors.Is(qerr, sql.ErrNoRows) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO credentials_password (principal_id, argon2id_hash, updated_at) VALUES ($1,$2,$3)`, principalID, argon2Hash, now); err != nil {
			return err
		}
	} else if qerr == nil {
		if _, err := tx.ExecContext(ctx, `UPDATE credentials_password SET argon2id_hash=$1, updated_at=$2 WHERE principal_id=$3`, argon2Hash, now, principalID); err != nil {
			return err
		}
	} else {
		return qerr
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "credential.password_set",
		ActorPrincipalID: actorID, SubjectPrincipalID: principalID, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: "{}",
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ChangePasswordAndRevokeAccess(ctx context.Context, params storage.ChangePasswordParams) error {
	defer s.lockTx()()
	now := params.Now.UTC().Truncate(time.Microsecond)
	bs := params.NewSession
	if bs.ID == "" {
		bs.ID = crypto.NewUUIDv7()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, false); err != nil {
		return err
	}
	var existing string
	qerr := tx.QueryRowContext(ctx, `SELECT principal_id FROM credentials_password WHERE principal_id=$1`, params.PrincipalID).Scan(&existing)
	if errors.Is(qerr, sql.ErrNoRows) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO credentials_password (principal_id, argon2id_hash, updated_at) VALUES ($1,$2,$3)`, params.PrincipalID, params.Argon2Hash, now); err != nil {
			return err
		}
	} else if qerr == nil {
		if _, err := tx.ExecContext(ctx, `UPDATE credentials_password SET argon2id_hash=$1, updated_at=$2 WHERE principal_id=$3`, params.Argon2Hash, now, params.PrincipalID); err != nil {
			return err
		}
	} else {
		return qerr
	}
	createdAt := bs.CreatedAt.UTC().Truncate(time.Microsecond)
	if bs.CreatedAt.IsZero() {
		createdAt = now
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO browser_sessions (id, token_sha256, subject_principal_id, actor_principal_id, auth_source, amr, last_password_at, last_mfa_at, last_webauthn_at, last_seen_at, created_at, expires_at, ip_addr, user_agent, revoked_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,NULL)`,
		bs.ID, bs.TokenSHA256, bs.SubjectPrincipalID, bs.ActorPrincipalID, bs.AuthSource, mustJSON(bs.AMR, "[]"), nullTime(bs.LastPasswordAt), nullTime(bs.LastMFAAt), nullTime(bs.LastWebAuthnAt), bs.LastSeenAt.UTC().Truncate(time.Microsecond), createdAt, bs.ExpiresAt.UTC().Truncate(time.Microsecond), bs.IPAddr, bs.UserAgent); err != nil {
		return err
	}
	sr, err := tx.ExecContext(ctx, `UPDATE browser_sessions SET revoked_at=$1 WHERE subject_principal_id=$2 AND id<>$3 AND revoked_at IS NULL`,
		now, params.PrincipalID, bs.ID)
	if err != nil {
		return err
	}
	sessionsRevoked, _ := sr.RowsAffected()
	gr, err := tx.ExecContext(ctx, `UPDATE oidc_grants SET revoked_at=$1, revocation_reason='password_changed' WHERE subject_principal_id=$2 AND revoked_at IS NULL`,
		now, params.PrincipalID)
	if err != nil {
		return err
	}
	grantsRevoked, _ := gr.RowsAffected()
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "credential.password_set",
		ActorPrincipalID: params.ActorID, SubjectPrincipalID: params.PrincipalID, IPAddr: params.ClientIP,
		Outcome:      storage.AuditOutcomeSuccess,
		MetadataJSON: mustJSON(map[string]int64{"sessions_revoked": sessionsRevoked, "grants_revoked": grantsRevoked}, "{}"),
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetPasswordCredential(ctx context.Context, principalID string) (storage.PasswordCredential, error) {
	defer s.lockTx()()
	var c storage.PasswordCredential
	err := s.db.QueryRowContext(ctx, `SELECT principal_id, argon2id_hash, updated_at FROM credentials_password WHERE principal_id=$1`, principalID).Scan(&c.PrincipalID, &c.Argon2IDHash, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.PasswordCredential{}, storage.ErrNotFound
	}
	c.UpdatedAt = c.UpdatedAt.UTC()
	return c, err
}

func (s *Store) AddWebAuthnCredential(ctx context.Context, cred storage.WebAuthnCredential, actorID, clientIP string) error {
	defer s.lockTx()()
	if cred.ID == "" {
		cred.ID = crypto.NewUUIDv7()
	}
	if cred.CreatedAt.IsZero() {
		cred.CreatedAt = time.Now().UTC().Truncate(time.Microsecond)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, false); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO credentials_webauthn (id, principal_id, name, credential_id, public_key_cbor, aaguid, sign_count, discoverable, backup_eligible, backup_state, transports, last_used_at, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		cred.ID, cred.PrincipalID, cred.Name, cred.CredentialID, cred.PublicKeyCBOR, cred.AAGUID, cred.SignCount, cred.Discoverable, cred.BackupEligible, cred.BackupState, cred.Transports, nullTime(cred.LastUsedAt), cred.CreatedAt); err != nil {
		if isUniqueViolation(err) {
			return storage.ErrConflict
		}
		return err
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: cred.CreatedAt, EventType: "credential.webauthn_added",
		ActorPrincipalID: actorID, SubjectPrincipalID: cred.PrincipalID, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: mustJSON(map[string]string{"name": cred.Name}, "{}"),
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListWebAuthnCredentials(ctx context.Context, principalID string) ([]storage.WebAuthnCredential, error) {
	defer s.lockTx()()
	rows, err := s.db.QueryContext(ctx, `SELECT id, principal_id, name, credential_id, public_key_cbor, aaguid, sign_count, discoverable, backup_eligible, backup_state, transports, last_used_at, created_at FROM credentials_webauthn WHERE principal_id=$1 ORDER BY created_at ASC`, principalID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storage.WebAuthnCredential
	for rows.Next() {
		c, err := scanWebAuthn(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetWebAuthnCredentialByCredID(ctx context.Context, credID []byte) (storage.WebAuthnCredential, error) {
	defer s.lockTx()()
	return scanWebAuthn(s.db.QueryRowContext(ctx, `SELECT id, principal_id, name, credential_id, public_key_cbor, aaguid, sign_count, discoverable, backup_eligible, backup_state, transports, last_used_at, created_at FROM credentials_webauthn WHERE credential_id=$1`, credID))
}

func (s *Store) UpdateWebAuthnSignCount(ctx context.Context, id string, expectedOldCount, newCount int64, backupState bool, usedAt time.Time) (bool, error) {
	defer s.lockTx()()
	ts := usedAt.UTC().Truncate(time.Microsecond)
	var (
		res sql.Result
		err error
	)
	if expectedOldCount == 0 && newCount == 0 {
		res, err = s.db.ExecContext(ctx, `UPDATE credentials_webauthn SET sign_count=0, backup_state=$1, last_used_at=$2 WHERE id=$3 AND sign_count=0`, backupState, ts, id)
	} else {
		res, err = s.db.ExecContext(ctx, `UPDATE credentials_webauthn SET sign_count=$1, backup_state=$2, last_used_at=$3 WHERE id=$4 AND sign_count=$5 AND $1 > sign_count`, newCount, backupState, ts, id, expectedOldCount)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (s *Store) DeleteWebAuthnCredential(ctx context.Context, principalID, credID, actorID, clientIP string) error {
	defer s.lockTx()()
	now := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, false); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM credentials_webauthn WHERE id=$1 AND principal_id=$2`, credID, principalID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return storage.ErrNotFound
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "credential.webauthn_deleted",
		ActorPrincipalID: actorID, SubjectPrincipalID: principalID, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: "{}",
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SetTOTPCredential(ctx context.Context, cred storage.TOTPCredential, actorID, clientIP string) error {
	defer s.lockTx()()
	now := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, false); err != nil {
		return err
	}
	var existing string
	qerr := tx.QueryRowContext(ctx, `SELECT principal_id FROM credentials_totp WHERE principal_id=$1`, cred.PrincipalID).Scan(&existing)
	if errors.Is(qerr, sql.ErrNoRows) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO credentials_totp (principal_id, secret_ciphertext, digits, period, verified_at, last_used_step) VALUES ($1,$2,$3,$4,$5,0)`,
			cred.PrincipalID, cred.SecretCiphertext, int64(cred.Digits), int64(cred.Period), nullTime(cred.VerifiedAt)); err != nil {
			return err
		}
	} else if qerr == nil {
		if _, err := tx.ExecContext(ctx, `UPDATE credentials_totp SET secret_ciphertext=$1, digits=$2, period=$3, verified_at=$4, last_used_step=0 WHERE principal_id=$5`,
			cred.SecretCiphertext, int64(cred.Digits), int64(cred.Period), nullTime(cred.VerifiedAt), cred.PrincipalID); err != nil {
			return err
		}
	} else {
		return qerr
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "credential.totp_updated",
		ActorPrincipalID: actorID, SubjectPrincipalID: cred.PrincipalID, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: "{}",
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetTOTPCredential(ctx context.Context, principalID string) (storage.TOTPCredential, error) {
	defer s.lockTx()()
	var c storage.TOTPCredential
	var digits, period int64
	var vt sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT principal_id, secret_ciphertext, digits, period, verified_at FROM credentials_totp WHERE principal_id=$1`, principalID).Scan(&c.PrincipalID, &c.SecretCiphertext, &digits, &period, &vt)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.TOTPCredential{}, storage.ErrNotFound
	}
	c.Digits = int(digits)
	c.Period = int(period)
	c.VerifiedAt = fromNullTime(vt)
	return c, err
}

func (s *Store) RecordTOTPStepIfNewer(ctx context.Context, principalID string, step int64) (bool, error) {
	defer s.lockTx()()
	res, err := s.db.ExecContext(ctx, `UPDATE credentials_totp SET last_used_step=$1 WHERE principal_id=$2 AND (last_used_step IS NULL OR last_used_step < $1)`, step, principalID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (s *Store) DeleteTOTPCredential(ctx context.Context, principalID, actorID, clientIP string) error {
	defer s.lockTx()()
	now := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, false); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM credentials_totp WHERE principal_id=$1`, principalID); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "credential.totp_deleted",
		ActorPrincipalID: actorID, SubjectPrincipalID: principalID, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: "{}",
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ReplaceRecoveryCodes(ctx context.Context, principalID string, codes []storage.RecoveryCode, actorID, clientIP string) error {
	defer s.lockTx()()
	now := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, false); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM credentials_recovery_codes WHERE principal_id=$1`, principalID); err != nil {
		return err
	}
	for _, c := range codes {
		id := c.ID
		if id == "" {
			id = crypto.NewUUIDv7()
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO credentials_recovery_codes (id, principal_id, code_sha256, consumed_at) VALUES ($1,$2,$3,NULL)`, id, principalID, c.CodeSHA256); err != nil {
			return err
		}
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "credential.recovery_codes_replaced",
		ActorPrincipalID: actorID, SubjectPrincipalID: principalID, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: mustJSON(map[string]int{"count": len(codes)}, "{}"),
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ConsumeRecoveryCode(ctx context.Context, principalID string, codeSHA256 []byte, now time.Time, clientIP string) error {
	defer s.lockTx()()
	now = now.UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, false); err != nil {
		return err
	}
	var id string
	var consumed sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT id, consumed_at FROM credentials_recovery_codes WHERE principal_id=$1 AND code_sha256=$2`, principalID, codeSHA256).Scan(&id, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.ErrNotFound
	}
	if err != nil {
		return err
	}
	if consumed.Valid {
		return storage.ErrRecoveryCodeConsumed
	}
	if _, err := tx.ExecContext(ctx, `UPDATE credentials_recovery_codes SET consumed_at=$1 WHERE id=$2 AND consumed_at IS NULL`, now, id); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "credential.recovery_code_consumed",
		ActorPrincipalID: principalID, SubjectPrincipalID: principalID, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: "{}",
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) CountUnusedRecoveryCodes(ctx context.Context, principalID string) (int, error) {
	defer s.lockTx()()
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM credentials_recovery_codes WHERE principal_id=$1 AND consumed_at IS NULL`, principalID).Scan(&n)
	return int(n), err
}

// --- Groups ---

func (s *Store) CreateGroup(ctx context.Context, g storage.Group, actorID, clientIP string) (storage.Group, error) {
	defer s.lockTx()()
	if g.ID == "" {
		g.ID = crypto.NewUUIDv7()
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = time.Now().UTC().Truncate(time.Microsecond)
	} else {
		g.CreatedAt = g.CreatedAt.UTC().Truncate(time.Microsecond)
	}
	g.Slug = strings.ToLower(strings.TrimSpace(g.Slug))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return storage.Group{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO groups (id, slug, display_name, description, created_at) VALUES ($1,$2,$3,$4,$5)`,
		g.ID, g.Slug, g.DisplayName, g.Description, g.CreatedAt); err != nil {
		if isUniqueViolation(err) {
			return storage.Group{}, storage.ErrSlugTaken
		}
		return storage.Group{}, err
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: g.CreatedAt, EventType: "group.created",
		ActorPrincipalID: actorID, IPAddr: clientIP, Outcome: storage.AuditOutcomeSuccess,
		MetadataJSON: mustJSON(map[string]string{"group_id": g.ID, "slug": g.Slug}, "{}"),
	}); err != nil {
		return storage.Group{}, err
	}
	if err := tx.Commit(); err != nil {
		return storage.Group{}, err
	}
	return g, nil
}

func (s *Store) GetGroupByID(ctx context.Context, id string) (storage.Group, error) {
	defer s.lockTx()()
	return scanGroup(s.db.QueryRowContext(ctx, `SELECT id, slug, display_name, description, created_at FROM groups WHERE id=$1`, id))
}

func (s *Store) GetGroupBySlug(ctx context.Context, slug string) (storage.Group, error) {
	defer s.lockTx()()
	return scanGroup(s.db.QueryRowContext(ctx, `SELECT id, slug, display_name, description, created_at FROM groups WHERE slug=$1`, strings.ToLower(strings.TrimSpace(slug))))
}

func (s *Store) ListGroups(ctx context.Context) ([]storage.Group, error) {
	defer s.lockTx()()
	rows, err := s.db.QueryContext(ctx, `SELECT id, slug, display_name, description, created_at FROM groups ORDER BY slug ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storage.Group
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) DeleteGroup(ctx context.Context, id, actorID, clientIP string) error {
	defer s.lockTx()()
	now := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM group_members WHERE group_id=$1`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM application_grants WHERE group_id=$1`, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM groups WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return storage.ErrNotFound
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "group.deleted",
		ActorPrincipalID: actorID, IPAddr: clientIP, Outcome: storage.AuditOutcomeSuccess,
		MetadataJSON: mustJSON(map[string]string{"group_id": id}, "{}"),
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) AddGroupMember(ctx context.Context, groupID, principalID, actorID, clientIP string, now time.Time) error {
	defer s.lockTx()()
	now = now.UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var exists string
	qerr := tx.QueryRowContext(ctx, `SELECT group_id FROM group_members WHERE group_id=$1 AND principal_id=$2`, groupID, principalID).Scan(&exists)
	if errors.Is(qerr, sql.ErrNoRows) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO group_members (group_id, principal_id, added_at) VALUES ($1,$2,$3)`, groupID, principalID, now); err != nil {
			return err
		}
	} else if qerr != nil {
		return qerr
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "group.member_added",
		ActorPrincipalID: actorID, SubjectPrincipalID: principalID, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: mustJSON(map[string]string{"group_id": groupID}, "{}"),
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RemoveGroupMember(ctx context.Context, groupID, principalID, actorID, clientIP string) error {
	defer s.lockTx()()
	now := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM group_members WHERE group_id=$1 AND principal_id=$2`, groupID, principalID); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "group.member_removed",
		ActorPrincipalID: actorID, SubjectPrincipalID: principalID, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: mustJSON(map[string]string{"group_id": groupID}, "{}"),
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListGroupMembers(ctx context.Context, groupID string) ([]storage.Principal, error) {
	defer s.lockTx()()
	rows, err := s.db.QueryContext(ctx, `SELECT p.id, p.kind, p.username, p.username_norm, p.display_name, p.email, p.email_verified, p.status, p.is_system_admin, p.created_at, p.updated_at, p.disabled_at FROM principals p JOIN group_members gm ON gm.principal_id=p.id WHERE gm.group_id=$1 ORDER BY p.username_norm ASC`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storage.Principal
	for rows.Next() {
		p, err := scanPrincipal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) ListPrincipalGroups(ctx context.Context, principalID string) ([]storage.Group, error) {
	defer s.lockTx()()
	return s.listPrincipalGroupsLocked(ctx, principalID)
}

func (s *Store) listPrincipalGroupsLocked(ctx context.Context, principalID string) ([]storage.Group, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT g.id, g.slug, g.display_name, g.description, g.created_at FROM groups g JOIN group_members gm ON gm.group_id=g.id WHERE gm.principal_id=$1 ORDER BY g.slug ASC`, principalID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storage.Group
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// --- Applications, OIDC Clients & Grants ---

func (s *Store) CreateApplication(ctx context.Context, app storage.Application, client *storage.OIDCClient, actorID, clientIP string) (storage.Application, error) {
	defer s.lockTx()()
	now := time.Now().UTC().Truncate(time.Microsecond)
	if app.ID == "" {
		app.ID = crypto.NewUUIDv7()
	}
	app.Slug = strings.ToLower(strings.TrimSpace(app.Slug))
	if app.CreatedAt.IsZero() {
		app.CreatedAt = now
	} else {
		app.CreatedAt = app.CreatedAt.UTC().Truncate(time.Microsecond)
	}
	if app.UpdatedAt.IsZero() {
		app.UpdatedAt = app.CreatedAt
	} else {
		app.UpdatedAt = app.UpdatedAt.UTC().Truncate(time.Microsecond)
	}
	if len(app.AllowedPrincipalKinds) == 0 {
		app.AllowedPrincipalKinds = []string{storage.PrincipalKindHuman}
	}
	if len(app.AllowedAuthSources) == 0 {
		app.AllowedAuthSources = []string{"local"}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return storage.Application{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO applications (id, slug, display_name, category, icon, launch_url, show_in_portal, mode, preset, assurance_policy, max_auth_age_seconds, allowed_principal_kinds, allowed_auth_sources, enabled, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
		app.ID, app.Slug, app.DisplayName, app.Category, app.Icon, app.LaunchURL, app.ShowInPortal, app.Mode, app.Preset, app.AssurancePolicy, nullInt(app.MaxAuthAgeSeconds), mustJSON(app.AllowedPrincipalKinds, `["human"]`), mustJSON(app.AllowedAuthSources, `["local"]`), app.Enabled, app.CreatedAt, app.UpdatedAt); err != nil {
		if isUniqueViolation(err) {
			return storage.Application{}, storage.ErrSlugTaken
		}
		return storage.Application{}, err
	}
	if client != nil {
		c := *client
		c.ApplicationID = app.ID
		if c.ClaimsMappingJSON == "" {
			c.ClaimsMappingJSON = "{}"
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO oidc_clients (application_id, client_id, client_type, client_secret_hash, redirect_uris, post_logout_redirect_uris, grant_types, require_pkce, signing_alg, access_token_ttl_seconds, refresh_token_ttl_seconds, claims_mapping) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			c.ApplicationID, c.ClientID, c.ClientType, nullString(c.ClientSecretHash), mustJSON(c.RedirectURIs, "[]"), mustJSON(c.PostLogoutRedirectURIs, "[]"), mustJSON(c.GrantTypes, `["authorization_code"]`), c.RequirePKCE, c.SigningAlg, int64(c.AccessTokenTTLSeconds), int64(c.RefreshTokenTTLSeconds), c.ClaimsMappingJSON); err != nil {
			if isUniqueViolation(err) {
				return storage.Application{}, storage.ErrClientIDTaken
			}
			return storage.Application{}, err
		}
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: app.CreatedAt, EventType: "application.created",
		ActorPrincipalID: actorID, ApplicationID: app.ID, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: mustJSON(map[string]string{"slug": app.Slug, "mode": app.Mode}, "{}"),
	}); err != nil {
		return storage.Application{}, err
	}
	if err := tx.Commit(); err != nil {
		return storage.Application{}, err
	}
	return app, nil
}

func (s *Store) GetApplicationByID(ctx context.Context, id string) (storage.Application, error) {
	defer s.lockTx()()
	return s.getApplicationByIDLocked(ctx, id)
}

func (s *Store) getApplicationByIDLocked(ctx context.Context, id string) (storage.Application, error) {
	return scanApplication(s.db.QueryRowContext(ctx, `SELECT id, slug, display_name, category, icon, launch_url, show_in_portal, mode, preset, assurance_policy, max_auth_age_seconds, allowed_principal_kinds, allowed_auth_sources, enabled, created_at, updated_at FROM applications WHERE id=$1`, id))
}

func (s *Store) GetApplicationBySlug(ctx context.Context, slug string) (storage.Application, error) {
	defer s.lockTx()()
	return scanApplication(s.db.QueryRowContext(ctx, `SELECT id, slug, display_name, category, icon, launch_url, show_in_portal, mode, preset, assurance_policy, max_auth_age_seconds, allowed_principal_kinds, allowed_auth_sources, enabled, created_at, updated_at FROM applications WHERE slug=$1`, strings.ToLower(strings.TrimSpace(slug))))
}

func (s *Store) GetApplicationByClientID(ctx context.Context, clientID string) (storage.Application, storage.OIDCClient, error) {
	defer s.lockTx()()
	var c storage.OIDCClient
	var secret sql.NullString
	var redir, postLogout, grants string
	var atTTL, rtTTL int64
	err := s.db.QueryRowContext(ctx, `SELECT application_id, client_id, client_type, client_secret_hash, redirect_uris, post_logout_redirect_uris, grant_types, require_pkce, signing_alg, access_token_ttl_seconds, refresh_token_ttl_seconds, claims_mapping FROM oidc_clients WHERE client_id=$1`, clientID).Scan(
		&c.ApplicationID, &c.ClientID, &c.ClientType, &secret, &redir, &postLogout, &grants, &c.RequirePKCE, &c.SigningAlg, &atTTL, &rtTTL, &c.ClaimsMappingJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.Application{}, storage.OIDCClient{}, storage.ErrNotFound
	}
	if err != nil {
		return storage.Application{}, storage.OIDCClient{}, err
	}
	c.ClientSecretHash = secret.String
	c.AccessTokenTTLSeconds = int(atTTL)
	c.RefreshTokenTTLSeconds = int(rtTTL)
	_ = json.Unmarshal([]byte(redir), &c.RedirectURIs)
	_ = json.Unmarshal([]byte(postLogout), &c.PostLogoutRedirectURIs)
	_ = json.Unmarshal([]byte(grants), &c.GrantTypes)
	app, err := s.getApplicationByIDLocked(ctx, c.ApplicationID)
	if err != nil {
		return storage.Application{}, storage.OIDCClient{}, err
	}
	return app, c, nil
}

func (s *Store) ListApplications(ctx context.Context) ([]storage.Application, error) {
	defer s.lockTx()()
	return s.listApplicationsLocked(ctx)
}

func (s *Store) listApplicationsLocked(ctx context.Context) ([]storage.Application, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, slug, display_name, category, icon, launch_url, show_in_portal, mode, preset, assurance_policy, max_auth_age_seconds, allowed_principal_kinds, allowed_auth_sources, enabled, created_at, updated_at FROM applications ORDER BY display_name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storage.Application
	for rows.Next() {
		a, err := scanApplication(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) ListOIDCClients(ctx context.Context) ([]storage.OIDCClient, error) {
	defer s.lockTx()()
	rows, err := s.db.QueryContext(ctx, `SELECT application_id, client_id, client_type, client_secret_hash, redirect_uris, post_logout_redirect_uris, grant_types, require_pkce, signing_alg, access_token_ttl_seconds, refresh_token_ttl_seconds, claims_mapping FROM oidc_clients`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storage.OIDCClient
	for rows.Next() {
		var c storage.OIDCClient
		var secret sql.NullString
		var redir, postLogout, grants string
		var atTTL, rtTTL int64
		if err := rows.Scan(&c.ApplicationID, &c.ClientID, &c.ClientType, &secret, &redir, &postLogout, &grants, &c.RequirePKCE, &c.SigningAlg, &atTTL, &rtTTL, &c.ClaimsMappingJSON); err != nil {
			return nil, err
		}
		c.ClientSecretHash = secret.String
		c.AccessTokenTTLSeconds = int(atTTL)
		c.RefreshTokenTTLSeconds = int(rtTTL)
		_ = json.Unmarshal([]byte(redir), &c.RedirectURIs)
		_ = json.Unmarshal([]byte(postLogout), &c.PostLogoutRedirectURIs)
		_ = json.Unmarshal([]byte(grants), &c.GrantTypes)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) UpdateApplication(ctx context.Context, app storage.Application, client *storage.OIDCClient, actorID, clientIP string) error {
	defer s.lockTx()()
	now := time.Now().UTC().Truncate(time.Microsecond)
	app.Slug = strings.ToLower(strings.TrimSpace(app.Slug))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, true); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE applications SET slug=$1, display_name=$2, category=$3, icon=$4, launch_url=$5, show_in_portal=$6, mode=$7, preset=$8, assurance_policy=$9, max_auth_age_seconds=$10, allowed_principal_kinds=$11, allowed_auth_sources=$12, enabled=$13, updated_at=$14 WHERE id=$15`,
		app.Slug, app.DisplayName, app.Category, app.Icon, app.LaunchURL, app.ShowInPortal, app.Mode, app.Preset, app.AssurancePolicy, nullInt(app.MaxAuthAgeSeconds), mustJSON(app.AllowedPrincipalKinds, `["human"]`), mustJSON(app.AllowedAuthSources, `["local"]`), app.Enabled, now, app.ID)
	if err != nil {
		if isUniqueViolation(err) {
			return storage.ErrSlugTaken
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return storage.ErrNotFound
	}
	if client != nil {
		c := *client
		if c.ClaimsMappingJSON == "" {
			c.ClaimsMappingJSON = "{}"
		}
		var existing string
		qerr := tx.QueryRowContext(ctx, `SELECT application_id FROM oidc_clients WHERE application_id=$1`, app.ID).Scan(&existing)
		if errors.Is(qerr, sql.ErrNoRows) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO oidc_clients (application_id, client_id, client_type, client_secret_hash, redirect_uris, post_logout_redirect_uris, grant_types, require_pkce, signing_alg, access_token_ttl_seconds, refresh_token_ttl_seconds, claims_mapping) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
				app.ID, c.ClientID, c.ClientType, nullString(c.ClientSecretHash), mustJSON(c.RedirectURIs, "[]"), mustJSON(c.PostLogoutRedirectURIs, "[]"), mustJSON(c.GrantTypes, `["authorization_code"]`), c.RequirePKCE, c.SigningAlg, int64(c.AccessTokenTTLSeconds), int64(c.RefreshTokenTTLSeconds), c.ClaimsMappingJSON); err != nil {
				if isUniqueViolation(err) {
					return storage.ErrClientIDTaken
				}
				return err
			}
		} else if qerr == nil {
			if c.ClientSecretHash != "" {
				_, err = tx.ExecContext(ctx, `UPDATE oidc_clients SET client_id=$1, client_type=$2, client_secret_hash=$3, redirect_uris=$4, post_logout_redirect_uris=$5, grant_types=$6, require_pkce=$7, signing_alg=$8, access_token_ttl_seconds=$9, refresh_token_ttl_seconds=$10, claims_mapping=$11 WHERE application_id=$12`,
					c.ClientID, c.ClientType, c.ClientSecretHash, mustJSON(c.RedirectURIs, "[]"), mustJSON(c.PostLogoutRedirectURIs, "[]"), mustJSON(c.GrantTypes, `["authorization_code"]`), c.RequirePKCE, c.SigningAlg, int64(c.AccessTokenTTLSeconds), int64(c.RefreshTokenTTLSeconds), c.ClaimsMappingJSON, app.ID)
			} else {
				_, err = tx.ExecContext(ctx, `UPDATE oidc_clients SET client_id=$1, client_type=$2, redirect_uris=$3, post_logout_redirect_uris=$4, grant_types=$5, require_pkce=$6, signing_alg=$7, access_token_ttl_seconds=$8, refresh_token_ttl_seconds=$9, claims_mapping=$10 WHERE application_id=$11`,
					c.ClientID, c.ClientType, mustJSON(c.RedirectURIs, "[]"), mustJSON(c.PostLogoutRedirectURIs, "[]"), mustJSON(c.GrantTypes, `["authorization_code"]`), c.RequirePKCE, c.SigningAlg, int64(c.AccessTokenTTLSeconds), int64(c.RefreshTokenTTLSeconds), c.ClaimsMappingJSON, app.ID)
			}
			if err != nil {
				if isUniqueViolation(err) {
					return storage.ErrClientIDTaken
				}
				return err
			}
		} else {
			return qerr
		}
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "application.updated",
		ActorPrincipalID: actorID, ApplicationID: app.ID, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: "{}",
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DeleteApplication(ctx context.Context, id, actorID, clientIP string) error {
	defer s.lockTx()()
	now := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, true); err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM oidc_auth_codes WHERE application_id=$1`,
		`DELETE FROM oidc_refresh_token_history WHERE application_id=$1`,
		`DELETE FROM oidc_grants WHERE application_id=$1`,
		`DELETE FROM pending_auth_transactions WHERE application_id=$1`,
		`DELETE FROM oidc_clients WHERE application_id=$1`,
		`DELETE FROM application_grants WHERE application_id=$1`,
	} {
		if _, err := tx.ExecContext(ctx, q, id); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM applications WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return storage.ErrNotFound
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "application.deleted",
		ActorPrincipalID: actorID, ApplicationID: id, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: "{}",
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) UpsertApplicationGrant(ctx context.Context, grant storage.ApplicationGrant, actorID, clientIP string) error {
	defer s.lockTx()()
	now := time.Now().UTC().Truncate(time.Microsecond)
	if grant.ID == "" {
		grant.ID = crypto.NewUUIDv7()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, true); err != nil {
		return err
	}
	var existing string
	qerr := tx.QueryRowContext(ctx, `SELECT id FROM application_grants WHERE id=$1`, grant.ID).Scan(&existing)
	if errors.Is(qerr, sql.ErrNoRows) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO application_grants (id, application_id, group_id, principal_id, app_roles) VALUES ($1,$2,$3,$4,$5)`,
			grant.ID, grant.ApplicationID, nullString(grant.GroupID), nullString(grant.PrincipalID), mustJSON(grant.AppRoles, "[]")); err != nil {
			return err
		}
	} else if qerr == nil {
		if _, err := tx.ExecContext(ctx, `UPDATE application_grants SET app_roles=$1 WHERE id=$2`, mustJSON(grant.AppRoles, "[]"), grant.ID); err != nil {
			return err
		}
	} else {
		return qerr
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "application.grant_upserted",
		ActorPrincipalID: actorID, SubjectPrincipalID: grant.PrincipalID, ApplicationID: grant.ApplicationID,
		IPAddr: clientIP, Outcome: storage.AuditOutcomeSuccess, MetadataJSON: mustJSON(map[string]any{"grant_id": grant.ID, "group_id": grant.GroupID}, "{}"),
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DeleteApplicationGrant(ctx context.Context, id, actorID, clientIP string) error {
	defer s.lockTx()()
	now := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, true); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM application_grants WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return storage.ErrNotFound
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "application.grant_deleted",
		ActorPrincipalID: actorID, IPAddr: clientIP, Outcome: storage.AuditOutcomeSuccess,
		MetadataJSON: mustJSON(map[string]string{"grant_id": id}, "{}"),
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListApplicationGrants(ctx context.Context, applicationID string) ([]storage.ApplicationGrant, error) {
	defer s.lockTx()()
	return s.listApplicationGrantsLocked(ctx, applicationID)
}

func (s *Store) listApplicationGrantsLocked(ctx context.Context, applicationID string) ([]storage.ApplicationGrant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, application_id, group_id, principal_id, app_roles FROM application_grants WHERE application_id=$1`, applicationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storage.ApplicationGrant
	for rows.Next() {
		var g storage.ApplicationGrant
		var gid, pid sql.NullString
		var roles string
		if err := rows.Scan(&g.ID, &g.ApplicationID, &gid, &pid, &roles); err != nil {
			return nil, err
		}
		g.GroupID = gid.String
		g.PrincipalID = pid.String
		_ = json.Unmarshal([]byte(roles), &g.AppRoles)
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) CheckPrincipalApplicationAccess(ctx context.Context, principalID, applicationID, authSource string) (storage.AccessCheckResult, error) {
	defer s.lockTx()()
	return s.checkAccessLocked(ctx, principalID, applicationID, authSource)
}

func (s *Store) checkAccessLocked(ctx context.Context, principalID, applicationID, authSource string) (storage.AccessCheckResult, error) {
	p, err := s.getPrincipalByIDLocked(ctx, principalID)
	if err != nil {
		return storage.AccessCheckResult{}, err
	}
	app, err := s.getApplicationByIDLocked(ctx, applicationID)
	if err != nil {
		return storage.AccessCheckResult{}, err
	}
	groups, err := s.listPrincipalGroupsLocked(ctx, principalID)
	if err != nil {
		return storage.AccessCheckResult{}, err
	}
	grants, err := s.listApplicationGrantsLocked(ctx, applicationID)
	if err != nil {
		return storage.AccessCheckResult{}, err
	}
	return storage.EvaluatePrincipalAccess(p, app, authSource, groups, grants), nil
}

func (s *Store) ListAuthorizedApplications(ctx context.Context, principalID, authSource string) ([]storage.Application, error) {
	defer s.lockTx()()
	apps, err := s.listApplicationsLocked(ctx)
	if err != nil {
		return nil, err
	}
	var out []storage.Application
	for _, app := range apps {
		if !app.Enabled {
			continue
		}
		res, err := s.checkAccessLocked(ctx, principalID, app.ID, authSource)
		if err != nil {
			return nil, err
		}
		if res.Allowed {
			out = append(out, app)
		}
	}
	return out, nil
}

// --- Browser Sessions ---

func assertNotLockedDownTx(ctx context.Context, tx *sql.Tx, allowFreeze bool) error {
	var mode string
	err := tx.QueryRowContext(ctx, `SELECT mode FROM system_lockdown WHERE id = 1`).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if mode == storage.LockdownEvacuate || (mode == storage.LockdownFreeze && !allowFreeze) {
		return storage.ErrLockdownActive
	}
	return nil
}

func (s *Store) CreateSession(ctx context.Context, bs storage.BrowserSession) error {
	defer s.lockTx()()
	if bs.ID == "" {
		bs.ID = crypto.NewUUIDv7()
	}
	lastSeen := bs.LastSeenAt.UTC().Truncate(time.Microsecond)
	createdAt := bs.CreatedAt.UTC().Truncate(time.Microsecond)
	if bs.CreatedAt.IsZero() {
		createdAt = lastSeen
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, false); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO browser_sessions (id, token_sha256, subject_principal_id, actor_principal_id, auth_source, amr, last_password_at, last_mfa_at, last_webauthn_at, last_seen_at, created_at, expires_at, ip_addr, user_agent, revoked_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,NULL)`,
		bs.ID, bs.TokenSHA256, bs.SubjectPrincipalID, bs.ActorPrincipalID, bs.AuthSource, mustJSON(bs.AMR, "[]"), nullTime(bs.LastPasswordAt), nullTime(bs.LastMFAAt), nullTime(bs.LastWebAuthnAt), lastSeen, createdAt, bs.ExpiresAt.UTC().Truncate(time.Microsecond), bs.IPAddr, bs.UserAgent); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RotateSession(ctx context.Context, oldSessionID string, bs storage.BrowserSession, now time.Time) error {
	defer s.lockTx()()
	now = now.UTC().Truncate(time.Microsecond)
	if bs.ID == "" {
		bs.ID = crypto.NewUUIDv7()
	}
	lastSeen := bs.LastSeenAt.UTC().Truncate(time.Microsecond)
	createdAt := bs.CreatedAt.UTC().Truncate(time.Microsecond)
	if bs.CreatedAt.IsZero() {
		createdAt = lastSeen
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, true); err != nil {
		return err
	}
	if oldSessionID != "" {
		res, err := tx.ExecContext(ctx, `UPDATE browser_sessions SET revoked_at=$1 WHERE id=$2 AND revoked_at IS NULL`, now, oldSessionID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return storage.ErrNotFound
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO browser_sessions (id, token_sha256, subject_principal_id, actor_principal_id, auth_source, amr, last_password_at, last_mfa_at, last_webauthn_at, last_seen_at, created_at, expires_at, ip_addr, user_agent, revoked_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,NULL)`,
		bs.ID, bs.TokenSHA256, bs.SubjectPrincipalID, bs.ActorPrincipalID, bs.AuthSource, mustJSON(bs.AMR, "[]"), nullTime(bs.LastPasswordAt), nullTime(bs.LastMFAAt), nullTime(bs.LastWebAuthnAt), lastSeen, createdAt, bs.ExpiresAt.UTC().Truncate(time.Microsecond), bs.IPAddr, bs.UserAgent); err != nil {
		return err
	}
	if oldSessionID != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE oidc_grants SET session_id=$1 WHERE session_id=$2 AND revoked_at IS NULL`, bs.ID, oldSessionID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE oidc_auth_codes SET session_id=$1 WHERE session_id=$2 AND consumed_at IS NULL`, bs.ID, oldSessionID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) GetSessionByTokenHash(ctx context.Context, tokenSHA256 []byte, now time.Time) (storage.BrowserSession, error) {
	defer s.lockTx()()
	var bs storage.BrowserSession
	var amr, status string
	var lp, lm, lw, rev sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT s.id, s.token_sha256, s.subject_principal_id, s.actor_principal_id, s.auth_source, s.amr, s.last_password_at, s.last_mfa_at, s.last_webauthn_at, s.last_seen_at, COALESCE(s.created_at, s.last_seen_at), s.expires_at, s.ip_addr, s.user_agent, s.revoked_at, p.status FROM browser_sessions s JOIN principals p ON p.id=s.subject_principal_id WHERE s.token_sha256=$1`, tokenSHA256).Scan(
		&bs.ID, &bs.TokenSHA256, &bs.SubjectPrincipalID, &bs.ActorPrincipalID, &bs.AuthSource, &amr, &lp, &lm, &lw, &bs.LastSeenAt, &bs.CreatedAt, &bs.ExpiresAt, &bs.IPAddr, &bs.UserAgent, &rev, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.BrowserSession{}, storage.ErrNotFound
	}
	if err != nil {
		return storage.BrowserSession{}, err
	}
	if status != storage.PrincipalStatusActive {
		return storage.BrowserSession{}, storage.ErrPrincipalDisabled
	}
	if rev.Valid || !bs.ExpiresAt.After(now) {
		return storage.BrowserSession{}, storage.ErrNotFound
	}
	_ = json.Unmarshal([]byte(amr), &bs.AMR)
	bs.LastPasswordAt = fromNullTime(lp)
	bs.LastMFAAt = fromNullTime(lm)
	bs.LastWebAuthnAt = fromNullTime(lw)
	bs.RevokedAt = fromNullTime(rev)
	bs.LastSeenAt = bs.LastSeenAt.UTC()
	bs.CreatedAt = bs.CreatedAt.UTC()
	bs.ExpiresAt = bs.ExpiresAt.UTC()
	return bs, nil
}

func (s *Store) UpdateSessionActivity(ctx context.Context, bs storage.BrowserSession) error {
	defer s.lockTx()()
	_, err := s.db.ExecContext(ctx, `UPDATE browser_sessions SET amr=$1, last_password_at=$2, last_mfa_at=$3, last_webauthn_at=$4, last_seen_at=$5, expires_at=$6 WHERE id=$7`,
		mustJSON(bs.AMR, "[]"), nullTime(bs.LastPasswordAt), nullTime(bs.LastMFAAt), nullTime(bs.LastWebAuthnAt), bs.LastSeenAt.UTC().Truncate(time.Microsecond), bs.ExpiresAt.UTC().Truncate(time.Microsecond), bs.ID)
	return err
}

func (s *Store) RevokeSession(ctx context.Context, id string, now time.Time) error {
	defer s.lockTx()()
	ts := now.UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var subjectID string
	subjectErr := tx.QueryRowContext(ctx, `SELECT subject_principal_id FROM browser_sessions WHERE id=$1`, id).Scan(&subjectID)
	if subjectErr != nil && !errors.Is(subjectErr, sql.ErrNoRows) {
		return subjectErr
	}
	if _, err := tx.ExecContext(ctx, `UPDATE browser_sessions SET revoked_at=$1 WHERE id=$2 AND revoked_at IS NULL`, ts, id); err != nil {
		return err
	}
	if subjectErr == nil {
		if _, err := tx.ExecContext(ctx, `UPDATE oidc_grants SET revoked_at=$1, revocation_reason='session_revoked' WHERE revoked_at IS NULL AND (session_id=$2 OR (session_id='' AND subject_principal_id=$3))`, ts, id, subjectID); err != nil {
			return err
		}
	} else if _, err := tx.ExecContext(ctx, `UPDATE oidc_grants SET revoked_at=$1, revocation_reason='session_revoked' WHERE session_id=$2 AND revoked_at IS NULL`, ts, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RevokeAllPrincipalSessions(ctx context.Context, principalID string, now time.Time) error {
	defer s.lockTx()()
	_, err := s.db.ExecContext(ctx, `UPDATE browser_sessions SET revoked_at=$1 WHERE subject_principal_id=$2 AND revoked_at IS NULL`, now.UTC().Truncate(time.Microsecond), principalID)
	return err
}

func (s *Store) RevokeAllPrincipalAccess(ctx context.Context, principalID string, now time.Time, actorID, clientIP string) (int64, int64, error) {
	defer s.lockTx()()
	now = now.UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var exists string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM principals WHERE id=$1`, principalID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, 0, storage.ErrNotFound
		}
		return 0, 0, err
	}
	sr, err := tx.ExecContext(ctx, `UPDATE browser_sessions SET revoked_at=$1 WHERE subject_principal_id=$2 AND revoked_at IS NULL`, now, principalID)
	if err != nil {
		return 0, 0, err
	}
	sessionsRevoked, _ := sr.RowsAffected()
	gr, err := tx.ExecContext(ctx, `UPDATE oidc_grants SET revoked_at=$1, revocation_reason='admin_revoke_all' WHERE subject_principal_id=$2 AND revoked_at IS NULL`, now, principalID)
	if err != nil {
		return 0, 0, err
	}
	grantsRevoked, _ := gr.RowsAffected()
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "admin.sessions.revoke_all",
		ActorPrincipalID: actorID, SubjectPrincipalID: principalID, IPAddr: clientIP,
		Outcome:      storage.AuditOutcomeSuccess,
		MetadataJSON: mustJSON(map[string]int64{"revoked_count": sessionsRevoked, "grants_revoked_count": grantsRevoked}, "{}"),
	}); err != nil {
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return sessionsRevoked, grantsRevoked, nil
}

func (s *Store) ListPrincipalSessions(ctx context.Context, principalID string, now time.Time) ([]storage.BrowserSession, error) {
	defer s.lockTx()()
	rows, err := s.db.QueryContext(ctx, `SELECT id, token_sha256, subject_principal_id, actor_principal_id, auth_source, amr, last_password_at, last_mfa_at, last_webauthn_at, last_seen_at, COALESCE(created_at, last_seen_at), expires_at, ip_addr, user_agent, revoked_at FROM browser_sessions WHERE subject_principal_id=$1 AND revoked_at IS NULL AND expires_at > $2 ORDER BY last_seen_at DESC`, principalID, now.UTC().Truncate(time.Microsecond))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storage.BrowserSession
	for rows.Next() {
		var bs storage.BrowserSession
		var amr string
		var lp, lm, lw, rev sql.NullTime
		if err := rows.Scan(&bs.ID, &bs.TokenSHA256, &bs.SubjectPrincipalID, &bs.ActorPrincipalID, &bs.AuthSource, &amr, &lp, &lm, &lw, &bs.LastSeenAt, &bs.CreatedAt, &bs.ExpiresAt, &bs.IPAddr, &bs.UserAgent, &rev); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(amr), &bs.AMR)
		bs.LastPasswordAt = fromNullTime(lp)
		bs.LastMFAAt = fromNullTime(lm)
		bs.LastWebAuthnAt = fromNullTime(lw)
		bs.RevokedAt = fromNullTime(rev)
		bs.LastSeenAt = bs.LastSeenAt.UTC()
		bs.CreatedAt = bs.CreatedAt.UTC()
		bs.ExpiresAt = bs.ExpiresAt.UTC()
		out = append(out, bs)
	}
	return out, rows.Err()
}

// --- Pending Auth Transactions ---

func (s *Store) CreatePendingTx(ctx context.Context, txRow storage.PendingAuthTransaction) error {
	defer s.lockTx()()
	if txRow.ID == "" {
		txRow.ID = crypto.NewUUIDv7()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, true); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO pending_auth_transactions (id, tx_ref_sha256, application_id, oidc_params_json, webauthn_session_json, authenticated_principal_id, completed_amr, expires_at, consumed_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)`,
		txRow.ID, txRow.TxRefSHA256, nullString(txRow.ApplicationID), txRow.OIDCParamsJSON, nullString(txRow.WebAuthnSessionJSON), nullString(txRow.AuthenticatedPrincipalID), mustJSON(txRow.CompletedAMR, "[]"), txRow.ExpiresAt.UTC().Truncate(time.Microsecond)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetPendingTxByRefHash(ctx context.Context, refSHA256 []byte, now time.Time) (storage.PendingAuthTransaction, error) {
	defer s.lockTx()()
	var t storage.PendingAuthTransaction
	var appID, webJSON, authPID sql.NullString
	var amr string
	var consumed sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT id, tx_ref_sha256, application_id, oidc_params_json, webauthn_session_json, authenticated_principal_id, completed_amr, expires_at, consumed_at FROM pending_auth_transactions WHERE tx_ref_sha256=$1`, refSHA256).Scan(
		&t.ID, &t.TxRefSHA256, &appID, &t.OIDCParamsJSON, &webJSON, &authPID, &amr, &t.ExpiresAt, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.PendingAuthTransaction{}, storage.ErrNotFound
	}
	if err != nil {
		return storage.PendingAuthTransaction{}, err
	}
	if consumed.Valid || !t.ExpiresAt.After(now) {
		return storage.PendingAuthTransaction{}, storage.ErrNotFound
	}
	t.ApplicationID = appID.String
	t.WebAuthnSessionJSON = webJSON.String
	t.AuthenticatedPrincipalID = authPID.String
	_ = json.Unmarshal([]byte(amr), &t.CompletedAMR)
	t.ExpiresAt = t.ExpiresAt.UTC()
	t.ConsumedAt = fromNullTime(consumed)
	return t, nil
}

func (s *Store) UpdatePendingTx(ctx context.Context, t storage.PendingAuthTransaction) error {
	defer s.lockTx()()
	paramsJSON := t.OIDCParamsJSON
	if paramsJSON == "" {
		paramsJSON = "{}"
	}
	_, err := s.db.ExecContext(ctx, `UPDATE pending_auth_transactions SET webauthn_session_json=$1, authenticated_principal_id=$2, completed_amr=$3, oidc_params_json=$4 WHERE id=$5`,
		nullString(t.WebAuthnSessionJSON), nullString(t.AuthenticatedPrincipalID), mustJSON(t.CompletedAMR, "[]"), paramsJSON, t.ID)
	return err
}

func (s *Store) ConsumePendingTx(ctx context.Context, id string, now time.Time) error {
	defer s.lockTx()()
	ts := now.UTC().Truncate(time.Microsecond)
	res, err := s.db.ExecContext(ctx, `UPDATE pending_auth_transactions SET consumed_at=$1 WHERE id=$2 AND consumed_at IS NULL AND expires_at > $1`, ts, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return storage.ErrNotFound
	}
	return nil
}

// --- OIDC Auth Codes & Refresh Token Families ---

func (s *Store) CreateAuthCode(ctx context.Context, params storage.CreateAuthCodeParams) error {
	defer s.lockTx()()
	c := params.Code
	now := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, false); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO oidc_auth_codes (code_sha256, application_id, subject_principal_id, actor_principal_id, session_id, auth_source, redirect_uri, scopes, nonce, amr, auth_time, code_challenge, code_challenge_method, expires_at, consumed_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,NULL)`,
		c.CodeSHA256, c.ApplicationID, c.SubjectPrincipalID, c.ActorPrincipalID, c.SessionID, c.AuthSource, c.RedirectURI, mustJSON(c.Scopes, "[]"), c.Nonce, mustJSON(c.AMR, "[]"), c.AuthTime.UTC().Truncate(time.Microsecond), c.CodeChallenge, c.CodeChallengeMethod, c.ExpiresAt.UTC().Truncate(time.Microsecond)); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "oidc.code_issued",
		ActorPrincipalID: c.ActorPrincipalID, SubjectPrincipalID: c.SubjectPrincipalID,
		ApplicationID: c.ApplicationID, IPAddr: params.ClientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: "{}",
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RedeemCode(ctx context.Context, params storage.RedeemCodeParams) (storage.RedeemedGrant, error) {
	defer s.lockTx()()
	now := params.Now.UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return storage.RedeemedGrant{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, false); err != nil {
		return storage.RedeemedGrant{}, err
	}

	var c storage.OIDCAuthCode
	var clientID, scopesJSON, amrJSON, principalStatus string
	var consumed sql.NullTime
	var grantedFamily sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT ac.application_id, oc.client_id, ac.subject_principal_id, ac.actor_principal_id, COALESCE(ac.session_id, ''), ac.auth_source, ac.redirect_uri, ac.scopes, ac.nonce, ac.amr, ac.auth_time, ac.code_challenge, ac.code_challenge_method, ac.expires_at, ac.consumed_at, ac.granted_family_id, p.status FROM oidc_auth_codes ac JOIN oidc_clients oc ON oc.application_id=ac.application_id JOIN principals p ON p.id=ac.subject_principal_id WHERE ac.code_sha256=$1`, params.CodeSHA256).Scan(
		&c.ApplicationID, &clientID, &c.SubjectPrincipalID, &c.ActorPrincipalID, &c.SessionID, &c.AuthSource, &c.RedirectURI, &scopesJSON, &c.Nonce, &amrJSON, &c.AuthTime, &c.CodeChallenge, &c.CodeChallengeMethod, &c.ExpiresAt, &consumed, &grantedFamily, &principalStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.RedeemedGrant{}, storage.ErrNotFound
	}
	if err != nil {
		return storage.RedeemedGrant{}, err
	}
	if consumed.Valid {
		if grantedFamily.Valid && grantedFamily.String != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE oidc_grants SET revoked_at=$1 WHERE family_id=$2 AND revoked_at IS NULL`, now, grantedFamily.String); err != nil {
				return storage.RedeemedGrant{}, err
			}
		}
		if err := insertAuditTx(ctx, tx, storage.AuditEvent{
			ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "oidc.code_replay_detected",
			ActorPrincipalID: c.ActorPrincipalID, SubjectPrincipalID: c.SubjectPrincipalID,
			ApplicationID: c.ApplicationID, IPAddr: params.ClientIP,
			Outcome: storage.AuditOutcomeDenied, ReasonCode: "code_replay",
			MetadataJSON: mustJSON(map[string]string{"family_id": grantedFamily.String}, "{}"),
		}); err != nil {
			return storage.RedeemedGrant{}, err
		}
		if err := tx.Commit(); err != nil {
			return storage.RedeemedGrant{}, err
		}
		return storage.RedeemedGrant{}, storage.ErrCodeAlreadyUsed
	}
	if !c.ExpiresAt.After(now) {
		return storage.RedeemedGrant{}, storage.ErrCodeExpired
	}
	if clientID != params.ClientID || c.RedirectURI != params.RedirectURI {
		return storage.RedeemedGrant{}, storage.ErrCodeMismatch
	}
	if principalStatus != storage.PrincipalStatusActive {
		return storage.RedeemedGrant{}, storage.ErrPrincipalDisabled
	}
	if c.SessionID != "" {
		var sessRev sql.NullTime
		var sessExp time.Time
		sErr := tx.QueryRowContext(ctx, `SELECT revoked_at, expires_at FROM browser_sessions WHERE id=$1`, c.SessionID).Scan(&sessRev, &sessExp)
		if errors.Is(sErr, sql.ErrNoRows) || (sErr == nil && (sessRev.Valid || !sessExp.After(now))) {
			return storage.RedeemedGrant{}, storage.ErrRefreshRevoked
		}
		if sErr != nil {
			return storage.RedeemedGrant{}, sErr
		}
	}

	if _, err := tx.ExecContext(ctx, `UPDATE oidc_auth_codes SET consumed_at=$1 WHERE code_sha256=$2 AND consumed_at IS NULL`, now, params.CodeSHA256); err != nil {
		return storage.RedeemedGrant{}, err
	}
	if !params.RequirePKCE && c.CodeChallenge == "" && params.CodeVerifier != "" {
		if err := insertAuditTx(ctx, tx, storage.AuditEvent{
			ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "oidc.code_redeemed",
			ActorPrincipalID: c.ActorPrincipalID, SubjectPrincipalID: c.SubjectPrincipalID,
			ApplicationID: c.ApplicationID, IPAddr: params.ClientIP,
			Outcome: storage.AuditOutcomeDenied, ReasonCode: "pkce_unexpected_verifier", MetadataJSON: "{}",
		}); err != nil {
			return storage.RedeemedGrant{}, err
		}
		if err := tx.Commit(); err != nil {
			return storage.RedeemedGrant{}, err
		}
		return storage.RedeemedGrant{}, storage.ErrPKCEFailed
	}
	if params.RequirePKCE || c.CodeChallenge != "" {
		if !storage.VerifyPKCES256(c.CodeChallenge, params.CodeVerifier) {
			if err := insertAuditTx(ctx, tx, storage.AuditEvent{
				ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "oidc.code_redeemed",
				ActorPrincipalID: c.ActorPrincipalID, SubjectPrincipalID: c.SubjectPrincipalID,
				ApplicationID: c.ApplicationID, IPAddr: params.ClientIP,
				Outcome: storage.AuditOutcomeDenied, ReasonCode: "pkce_failed", MetadataJSON: "{}",
			}); err != nil {
				return storage.RedeemedGrant{}, err
			}
			if err := tx.Commit(); err != nil {
				return storage.RedeemedGrant{}, err
			}
			return storage.RedeemedGrant{}, storage.ErrPKCEFailed
		}
	}

	var scopes, amr []string
	_ = json.Unmarshal([]byte(scopesJSON), &scopes)
	_ = json.Unmarshal([]byte(amrJSON), &amr)

	grantID := params.GrantID
	familyID := params.FamilyID
	if len(params.InitialRefreshHash) > 0 {
		if grantID == "" {
			grantID = crypto.NewUUIDv7()
		}
		if familyID == "" {
			familyID = crypto.NewUUIDv7()
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO oidc_grants (id, family_id, current_token_sha256, previous_token_sha256, application_id, subject_principal_id, actor_principal_id, session_id, auth_source, scopes, amr, auth_time, expires_at, revoked_at) VALUES ($1,$2,$3,NULL,$4,$5,$6,$7,$8,$9,$10,$11,$12,NULL)`,
			grantID, familyID, params.InitialRefreshHash, c.ApplicationID, c.SubjectPrincipalID, c.ActorPrincipalID, c.SessionID, c.AuthSource, mustJSON(scopes, "[]"), mustJSON(amr, "[]"), c.AuthTime.UTC().Truncate(time.Microsecond), params.RefreshExpiresAt.UTC().Truncate(time.Microsecond)); err != nil {
			return storage.RedeemedGrant{}, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE oidc_auth_codes SET granted_family_id=$1 WHERE code_sha256=$2`, familyID, params.CodeSHA256); err != nil {
			return storage.RedeemedGrant{}, err
		}
	}

	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "oidc.code_redeemed",
		ActorPrincipalID: c.ActorPrincipalID, SubjectPrincipalID: c.SubjectPrincipalID,
		ApplicationID: c.ApplicationID, IPAddr: params.ClientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: "{}",
	}); err != nil {
		return storage.RedeemedGrant{}, err
	}
	if err := tx.Commit(); err != nil {
		return storage.RedeemedGrant{}, err
	}
	return storage.RedeemedGrant{
		GrantID:            grantID,
		FamilyID:           familyID,
		ApplicationID:      c.ApplicationID,
		SubjectPrincipalID: c.SubjectPrincipalID,
		ActorPrincipalID:   c.ActorPrincipalID,
		AuthSource:         c.AuthSource,
		Scopes:             scopes,
		Nonce:              c.Nonce,
		AMR:                amr,
		AuthTime:           c.AuthTime.UTC(),
		CodeChallenge:      c.CodeChallenge,
		CodeChallengeMeth:  c.CodeChallengeMethod,
	}, nil
}

func (s *Store) RotateRefreshToken(ctx context.Context, params storage.RotateRefreshTokenParams) (storage.RotatedRefreshToken, error) {
	defer s.lockTx()()
	now := params.Now.UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return storage.RotatedRefreshToken{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, false); err != nil {
		return storage.RotatedRefreshToken{}, err
	}

	var replayFamily, replayApp, replaySub, replayActor string
	err = tx.QueryRowContext(ctx, `SELECT family_id, application_id, subject_principal_id, actor_principal_id FROM oidc_refresh_token_history WHERE token_sha256=$1`, params.PresentedTokenSHA256).Scan(
		&replayFamily, &replayApp, &replaySub, &replayActor)
	if errors.Is(err, sql.ErrNoRows) {
		var replayID string
		err = tx.QueryRowContext(ctx, `SELECT id, family_id, application_id, subject_principal_id, actor_principal_id FROM oidc_grants WHERE previous_token_sha256=$1`, params.PresentedTokenSHA256).Scan(
			&replayID, &replayFamily, &replayApp, &replaySub, &replayActor)
	}
	if err == nil {
		if params.ExpectedApplicationID != "" && replayApp != params.ExpectedApplicationID {
			return storage.RotatedRefreshToken{}, storage.ErrClientMismatch
		}
		if _, err := tx.ExecContext(ctx, `UPDATE oidc_grants SET revoked_at=$1 WHERE family_id=$2 AND revoked_at IS NULL`, now, replayFamily); err != nil {
			return storage.RotatedRefreshToken{}, err
		}
		if err := insertAuditTx(ctx, tx, storage.AuditEvent{
			ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "oidc.refresh_reuse_detected",
			ActorPrincipalID: replayActor, SubjectPrincipalID: replaySub,
			ApplicationID: replayApp, IPAddr: params.ClientIP,
			Outcome: storage.AuditOutcomeDenied, ReasonCode: "token_replay",
			MetadataJSON: mustJSON(map[string]string{"family_id": replayFamily}, "{}"),
		}); err != nil {
			return storage.RotatedRefreshToken{}, err
		}
		if err := tx.Commit(); err != nil {
			return storage.RotatedRefreshToken{}, err
		}
		return storage.RotatedRefreshToken{}, storage.ErrRefreshReuseDetected
	} else if !errors.Is(err, sql.ErrNoRows) {
		return storage.RotatedRefreshToken{}, err
	}

	var g storage.OIDCGrant
	var scopesJSON, amrJSON, principalStatus string
	var revoked sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT g.id, g.family_id, g.application_id, g.subject_principal_id, g.actor_principal_id, COALESCE(g.session_id, ''), g.auth_source, g.scopes, g.amr, g.auth_time, g.expires_at, g.revoked_at, p.status FROM oidc_grants g JOIN principals p ON p.id=g.subject_principal_id WHERE g.current_token_sha256=$1`, params.PresentedTokenSHA256).Scan(
		&g.ID, &g.FamilyID, &g.ApplicationID, &g.SubjectPrincipalID, &g.ActorPrincipalID, &g.SessionID, &g.AuthSource, &scopesJSON, &amrJSON, &g.AuthTime, &g.ExpiresAt, &revoked, &principalStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.RotatedRefreshToken{}, storage.ErrNotFound
	}
	if err != nil {
		return storage.RotatedRefreshToken{}, err
	}
	if params.ExpectedApplicationID != "" && g.ApplicationID != params.ExpectedApplicationID {
		return storage.RotatedRefreshToken{}, storage.ErrClientMismatch
	}
	if principalStatus != storage.PrincipalStatusActive {
		return storage.RotatedRefreshToken{}, storage.ErrPrincipalDisabled
	}
	if revoked.Valid || !g.ExpiresAt.After(now) {
		return storage.RotatedRefreshToken{}, storage.ErrRefreshRevoked
	}
	if g.SessionID != "" {
		var sessRev sql.NullTime
		var sessExp time.Time
		sErr := tx.QueryRowContext(ctx, `SELECT revoked_at, expires_at FROM browser_sessions WHERE id=$1`, g.SessionID).Scan(&sessRev, &sessExp)
		if errors.Is(sErr, sql.ErrNoRows) || (sErr == nil && (sessRev.Valid || !sessExp.After(now))) {
			return storage.RotatedRefreshToken{}, storage.ErrRefreshRevoked
		}
		if sErr != nil {
			return storage.RotatedRefreshToken{}, sErr
		}
	}

	newExp := params.NewExpiresAt.UTC().Truncate(time.Microsecond)
	if _, err := tx.ExecContext(ctx, `UPDATE oidc_grants SET previous_token_sha256=current_token_sha256, current_token_sha256=$1, expires_at=$2 WHERE id=$3`,
		params.NewTokenSHA256, newExp, g.ID); err != nil {
		return storage.RotatedRefreshToken{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO oidc_refresh_token_history (token_sha256, family_id, application_id, subject_principal_id, actor_principal_id, rotated_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		params.PresentedTokenSHA256, g.FamilyID, g.ApplicationID, g.SubjectPrincipalID, g.ActorPrincipalID, now); err != nil {
		return storage.RotatedRefreshToken{}, err
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "oidc.refresh_rotated",
		ActorPrincipalID: g.ActorPrincipalID, SubjectPrincipalID: g.SubjectPrincipalID,
		ApplicationID: g.ApplicationID, IPAddr: params.ClientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: "{}",
	}); err != nil {
		return storage.RotatedRefreshToken{}, err
	}
	if err := tx.Commit(); err != nil {
		return storage.RotatedRefreshToken{}, err
	}
	var scopes, amr []string
	_ = json.Unmarshal([]byte(scopesJSON), &scopes)
	_ = json.Unmarshal([]byte(amrJSON), &amr)
	return storage.RotatedRefreshToken{
		GrantID:            g.ID,
		FamilyID:           g.FamilyID,
		ApplicationID:      g.ApplicationID,
		SubjectPrincipalID: g.SubjectPrincipalID,
		ActorPrincipalID:   g.ActorPrincipalID,
		AuthSource:         g.AuthSource,
		Scopes:             scopes,
		AMR:                amr,
		AuthTime:           g.AuthTime.UTC(),
		ExpiresAt:          newExp,
	}, nil
}

func (s *Store) RevokeGrant(ctx context.Context, grantID string, now time.Time, actorID, clientIP string) error {
	defer s.lockTx()()
	now = now.UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE oidc_grants SET revoked_at=$1 WHERE id=$2 AND revoked_at IS NULL`, now, grantID); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "oidc.grant_revoked",
		ActorPrincipalID: actorID, IPAddr: clientIP, Outcome: storage.AuditOutcomeSuccess,
		MetadataJSON: mustJSON(map[string]string{"grant_id": grantID}, "{}"),
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RevokeAllPrincipalGrants(ctx context.Context, principalID, reason string, now time.Time) (int64, error) {
	defer s.lockTx()()
	ts := now.UTC().Truncate(time.Microsecond)
	if reason == "" {
		reason = "credential_changed"
	}
	res, err := s.db.ExecContext(ctx, `UPDATE oidc_grants SET revoked_at=$1, revocation_reason=$2 WHERE subject_principal_id=$3 AND revoked_at IS NULL`, ts, reason, principalID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) GetGrantByID(ctx context.Context, grantID string) (storage.OIDCGrant, error) {
	defer s.lockTx()()
	var g storage.OIDCGrant
	var scopesJSON, amrJSON string
	var rev sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT id, family_id, current_token_sha256, previous_token_sha256, application_id, subject_principal_id, actor_principal_id, COALESCE(session_id, ''), auth_source, scopes, amr, auth_time, expires_at, revoked_at FROM oidc_grants WHERE id=$1`, grantID).Scan(
		&g.ID, &g.FamilyID, &g.CurrentTokenSHA256, &g.PreviousTokenSHA256, &g.ApplicationID, &g.SubjectPrincipalID, &g.ActorPrincipalID, &g.SessionID, &g.AuthSource, &scopesJSON, &amrJSON, &g.AuthTime, &g.ExpiresAt, &rev)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.OIDCGrant{}, storage.ErrNotFound
	}
	_ = json.Unmarshal([]byte(scopesJSON), &g.Scopes)
	_ = json.Unmarshal([]byte(amrJSON), &g.AMR)
	g.AuthTime = g.AuthTime.UTC()
	g.ExpiresAt = g.ExpiresAt.UTC()
	g.RevokedAt = fromNullTime(rev)
	return g, err
}

// --- Signing Keys ---

func (s *Store) CreateSigningKey(ctx context.Context, k storage.SigningKey, actorID, clientIP string) error {
	defer s.lockTx()()
	now := k.CreatedAt.UTC().Truncate(time.Microsecond)
	if now.IsZero() {
		now = time.Now().UTC().Truncate(time.Microsecond)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, true); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO signing_keys (kid, alg, status, public_jwk_json, private_key_ciphertext, created_at, rotated_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		k.KID, k.Alg, k.Status, k.PublicJWKJSON, k.PrivateKeyCiphertext, now, nullTime(k.RotatedAt), nullTime(k.ExpiresAt)); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "signing_key.created",
		ActorPrincipalID: actorID, IPAddr: clientIP, Outcome: storage.AuditOutcomeSuccess,
		MetadataJSON: mustJSON(map[string]string{"kid": k.KID, "alg": k.Alg}, "{}"),
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListSigningKeys(ctx context.Context) ([]storage.SigningKey, error) {
	defer s.lockTx()()
	rows, err := s.db.QueryContext(ctx, `SELECT kid, alg, status, public_jwk_json, private_key_ciphertext, created_at, rotated_at, expires_at FROM signing_keys ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storage.SigningKey
	for rows.Next() {
		var k storage.SigningKey
		var rot, exp sql.NullTime
		if err := rows.Scan(&k.KID, &k.Alg, &k.Status, &k.PublicJWKJSON, &k.PrivateKeyCiphertext, &k.CreatedAt, &rot, &exp); err != nil {
			return nil, err
		}
		k.CreatedAt = k.CreatedAt.UTC()
		k.RotatedAt = fromNullTime(rot)
		k.ExpiresAt = fromNullTime(exp)
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) RotateSigningKey(ctx context.Context, alg string, newKey storage.SigningKey, verifyUntil, now time.Time, actorID, clientIP string) error {
	defer s.lockTx()()
	now = now.UTC().Truncate(time.Microsecond)
	verifyUntil = verifyUntil.UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, true); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE signing_keys SET status='verify_only', rotated_at=$1, expires_at=$2 WHERE alg=$3 AND status='active'`, now, verifyUntil, alg); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO signing_keys (kid, alg, status, public_jwk_json, private_key_ciphertext, created_at, rotated_at, expires_at) VALUES ($1,$2,'active',$3,$4,$5,NULL,NULL)`,
		newKey.KID, alg, newKey.PublicJWKJSON, newKey.PrivateKeyCiphertext, now); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "signing_key.rotated",
		ActorPrincipalID: actorID, IPAddr: clientIP, Outcome: storage.AuditOutcomeSuccess,
		MetadataJSON: mustJSON(map[string]string{"new_kid": newKey.KID, "alg": alg}, "{}"),
	}); err != nil {
		return err
	}
	return tx.Commit()
}

// --- Invitations ---

func (s *Store) CreateInvitation(ctx context.Context, inv storage.Invitation, outbox *storage.OutboxMessage, actorID, clientIP string) error {
	defer s.lockTx()()
	now := time.Now().UTC().Truncate(time.Microsecond)
	if inv.ID == "" {
		inv.ID = crypto.NewUUIDv7()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, true); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO invitations (id, token_sha256, principal_id, preset_groups_json, created_by, expires_at, consumed_at) VALUES ($1,$2,$3,$4,$5,$6,NULL)`,
		inv.ID, inv.TokenSHA256, nullString(inv.PrincipalID), mustJSON(inv.PresetGroups, "[]"), nullString(inv.CreatedBy), inv.ExpiresAt.UTC().Truncate(time.Microsecond)); err != nil {
		return err
	}
	if outbox != nil {
		m := *outbox
		if m.ID == "" {
			m.ID = crypto.NewUUIDv7()
		}
		if m.NextAttemptAt.IsZero() {
			m.NextAttemptAt = now
		}
		if err := insertOutboxTx(ctx, tx, m); err != nil {
			return err
		}
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "invitation.created",
		ActorPrincipalID: actorID, SubjectPrincipalID: inv.PrincipalID, IPAddr: clientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: mustJSON(map[string]string{"invitation_id": inv.ID}, "{}"),
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetInvitationByTokenHash(ctx context.Context, tokenSHA256 []byte) (storage.Invitation, error) {
	defer s.lockTx()()
	var inv storage.Invitation
	var pid, cb sql.NullString
	var pgJSON string
	var consumed sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT id, token_sha256, principal_id, preset_groups_json, created_by, expires_at, consumed_at FROM invitations WHERE token_sha256=$1`, tokenSHA256).Scan(
		&inv.ID, &inv.TokenSHA256, &pid, &pgJSON, &cb, &inv.ExpiresAt, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.Invitation{}, storage.ErrNotFound
	}
	inv.PrincipalID = pid.String
	inv.CreatedBy = cb.String
	_ = json.Unmarshal([]byte(pgJSON), &inv.PresetGroups)
	inv.ExpiresAt = inv.ExpiresAt.UTC()
	inv.ConsumedAt = fromNullTime(consumed)
	return inv, err
}

func (s *Store) ListInvitations(ctx context.Context) ([]storage.Invitation, error) {
	defer s.lockTx()()
	rows, err := s.db.QueryContext(ctx, `SELECT id, token_sha256, principal_id, preset_groups_json, created_by, expires_at, consumed_at FROM invitations ORDER BY expires_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storage.Invitation
	for rows.Next() {
		var inv storage.Invitation
		var pid, cb sql.NullString
		var pgJSON string
		var consumed sql.NullTime
		if err := rows.Scan(&inv.ID, &inv.TokenSHA256, &pid, &pgJSON, &cb, &inv.ExpiresAt, &consumed); err != nil {
			return nil, err
		}
		inv.PrincipalID = pid.String
		inv.CreatedBy = cb.String
		_ = json.Unmarshal([]byte(pgJSON), &inv.PresetGroups)
		inv.ExpiresAt = inv.ExpiresAt.UTC()
		inv.ConsumedAt = fromNullTime(consumed)
		out = append(out, inv)
	}
	return out, rows.Err()
}

func (s *Store) ConsumeInvitation(ctx context.Context, params storage.ConsumeInvitationParams) (storage.ConsumeInvitationResult, error) {
	defer s.lockTx()()
	now := params.Now.UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return storage.ConsumeInvitationResult{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertNotLockedDownTx(ctx, tx, false); err != nil {
		return storage.ConsumeInvitationResult{}, err
	}

	var inv storage.Invitation
	var pid, createdBy sql.NullString
	var pgJSON string
	var consumed sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT id, principal_id, preset_groups_json, created_by, expires_at, consumed_at FROM invitations WHERE token_sha256=$1`, params.TokenSHA256).Scan(
		&inv.ID, &pid, &pgJSON, &createdBy, &inv.ExpiresAt, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.ConsumeInvitationResult{}, storage.ErrNotFound
	}
	if err != nil {
		return storage.ConsumeInvitationResult{}, err
	}
	if consumed.Valid {
		return storage.ConsumeInvitationResult{}, storage.ErrInvitationConsumed
	}
	if !inv.ExpiresAt.After(now) {
		return storage.ConsumeInvitationResult{}, storage.ErrInvitationExpired
	}
	_ = json.Unmarshal([]byte(pgJSON), &inv.PresetGroups)

	if _, err := tx.ExecContext(ctx, `UPDATE invitations SET consumed_at=$1 WHERE id=$2 AND consumed_at IS NULL`, now, inv.ID); err != nil {
		return storage.ConsumeInvitationResult{}, err
	}

	var p storage.Principal
	if pid.Valid && pid.String != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE principals SET status='active', updated_at=$1 WHERE id=$2`, now, pid.String); err != nil {
			return storage.ConsumeInvitationResult{}, err
		}
		p, err = scanPrincipal(tx.QueryRowContext(ctx, `SELECT id, kind, username, username_norm, display_name, email, email_verified, status, is_system_admin, created_at, updated_at, disabled_at FROM principals WHERE id=$1`, pid.String))
		if err != nil {
			return storage.ConsumeInvitationResult{}, err
		}
	} else if params.Principal != nil {
		p = *params.Principal
		if p.ID == "" {
			p.ID = crypto.NewUUIDv7()
		}
		p.UsernameNorm = storage.NormalizeUsername(p.Username)
		p.Status = storage.PrincipalStatusActive
		p.IsSystemAdmin = false
		if params.MakeSystemAdmin || !createdBy.Valid || createdBy.String == "" {
			var principalCount int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM principals`).Scan(&principalCount); err != nil {
				return storage.ConsumeInvitationResult{}, err
			}
			if params.MakeSystemAdmin || principalCount == 0 {
				p.IsSystemAdmin = true
			}
		}
		p.CreatedAt = now
		p.UpdatedAt = now
		if _, err := tx.ExecContext(ctx, `INSERT INTO principals (id, kind, username, username_norm, display_name, email, email_verified, status, is_system_admin, created_at, updated_at, disabled_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NULL)`,
			p.ID, p.Kind, p.Username, p.UsernameNorm, p.DisplayName, p.Email, p.EmailVerified, p.Status, p.IsSystemAdmin, p.CreatedAt, p.UpdatedAt); err != nil {
			if isUniqueViolation(err) {
				return storage.ConsumeInvitationResult{}, storage.ErrUsernameTaken
			}
			return storage.ConsumeInvitationResult{}, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO principal_identities (id, principal_id, provider, external_subject, linked_at) VALUES ($1,$2,'local',$3,$4)`,
			crypto.NewUUIDv7(), p.ID, p.ID, now); err != nil {
			return storage.ConsumeInvitationResult{}, err
		}
	} else {
		return storage.ConsumeInvitationResult{}, errors.New("invitation requires principal details")
	}

	if params.PasswordHash != "" {
		var existing string
		qerr := tx.QueryRowContext(ctx, `SELECT principal_id FROM credentials_password WHERE principal_id=$1`, p.ID).Scan(&existing)
		if errors.Is(qerr, sql.ErrNoRows) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO credentials_password (principal_id, argon2id_hash, updated_at) VALUES ($1,$2,$3)`, p.ID, params.PasswordHash, now); err != nil {
				return storage.ConsumeInvitationResult{}, err
			}
		} else if qerr == nil {
			if _, err := tx.ExecContext(ctx, `UPDATE credentials_password SET argon2id_hash=$1, updated_at=$2 WHERE principal_id=$3`, params.PasswordHash, now, p.ID); err != nil {
				return storage.ConsumeInvitationResult{}, err
			}
		} else {
			return storage.ConsumeInvitationResult{}, qerr
		}
	}
	for _, gid := range inv.PresetGroups {
		var groupExists string
		gErr := tx.QueryRowContext(ctx, `SELECT id FROM groups WHERE id=$1`, gid).Scan(&groupExists)
		if errors.Is(gErr, sql.ErrNoRows) {
			return storage.ConsumeInvitationResult{}, fmt.Errorf("%w: preset group %s", storage.ErrNotFound, gid)
		}
		if gErr != nil {
			return storage.ConsumeInvitationResult{}, gErr
		}
		var existing string
		qerr := tx.QueryRowContext(ctx, `SELECT group_id FROM group_members WHERE group_id=$1 AND principal_id=$2`, gid, p.ID).Scan(&existing)
		if errors.Is(qerr, sql.ErrNoRows) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO group_members (group_id, principal_id, added_at) VALUES ($1,$2,$3)`, gid, p.ID, now); err != nil {
				return storage.ConsumeInvitationResult{}, err
			}
		}
	}
	meta := params.AuditMetadataJSON
	if meta == "" {
		meta = mustJSON(map[string]string{"invitation_id": inv.ID}, "{}")
	}
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID: crypto.NewUUIDv7(), OccurredAt: now, EventType: "invitation.consumed",
		ActorPrincipalID: p.ID, SubjectPrincipalID: p.ID, IPAddr: params.ClientIP,
		Outcome: storage.AuditOutcomeSuccess, MetadataJSON: meta,
	}); err != nil {
		return storage.ConsumeInvitationResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return storage.ConsumeInvitationResult{}, err
	}
	return storage.ConsumeInvitationResult{InvitationID: inv.ID, Principal: p, PresetGroups: inv.PresetGroups}, nil
}

// --- Audit & Outbox ---

func (s *Store) WriteAuditEvent(ctx context.Context, ev storage.AuditEvent) error {
	defer s.lockTx()()
	return insertAuditTx(ctx, s.db, ev)
}

func (s *Store) ListAuditEvents(ctx context.Context, filter storage.AuditFilter) ([]storage.AuditEvent, error) {
	defer s.lockTx()()
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	var clauses []string
	var args []any
	add := func(col, val string) {
		if val != "" {
			args = append(args, val)
			clauses = append(clauses, fmt.Sprintf("%s = $%d", col, len(args)))
		}
	}
	add("event_type", filter.EventType)
	add("actor_principal_id", filter.ActorID)
	add("subject_principal_id", filter.SubjectID)
	add("application_id", filter.ApplicationID)
	add("outcome", filter.Outcome)
	if qStr := strings.ToLower(strings.TrimSpace(filter.Query)); qStr != "" {
		args = append(args, "%"+qStr+"%")
		p := len(args)
		clauses = append(clauses, fmt.Sprintf("(LOWER(event_type) LIKE $%d OR LOWER(COALESCE(reason_code, '')) LIKE $%d OR LOWER(outcome) LIKE $%d OR LOWER(ip_addr) LIKE $%d OR LOWER(COALESCE(actor_principal_id, '')) LIKE $%d OR LOWER(COALESCE(subject_principal_id, '')) LIKE $%d OR LOWER(COALESCE(application_id, '')) LIKE $%d)", p, p, p, p, p, p, p))
	}

	q := `SELECT id, occurred_at, event_type, actor_principal_id, subject_principal_id, application_id, ip_addr, outcome, reason_code, metadata_json FROM audit_events`
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	sortCol := "occurred_at"
	switch filter.SortBy {
	case "event_type", "outcome", "reason_code", "ip_addr", "occurred_at":
		sortCol = filter.SortBy
	}
	sortDir := "DESC"
	if strings.EqualFold(filter.SortDir, "asc") {
		sortDir = "ASC"
	}
	args = append(args, int64(limit), int64(offset))
	q += fmt.Sprintf(" ORDER BY %s %s, id DESC LIMIT $%d OFFSET $%d", sortCol, sortDir, len(args)-1, len(args))

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storage.AuditEvent
	for rows.Next() {
		var ev storage.AuditEvent
		var act, sub, app sql.NullString
		if err := rows.Scan(&ev.ID, &ev.OccurredAt, &ev.EventType, &act, &sub, &app, &ev.IPAddr, &ev.Outcome, &ev.ReasonCode, &ev.MetadataJSON); err != nil {
			return nil, err
		}
		ev.ActorPrincipalID = act.String
		ev.SubjectPrincipalID = sub.String
		ev.ApplicationID = app.String
		ev.OccurredAt = ev.OccurredAt.UTC()
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) ExportAuditEvents(ctx context.Context) ([]storage.AuditEvent, error) {
	defer s.lockTx()()
	rows, err := s.db.QueryContext(ctx, `SELECT id, occurred_at, event_type, actor_principal_id, subject_principal_id, application_id, ip_addr, outcome, reason_code, metadata_json FROM audit_events ORDER BY occurred_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storage.AuditEvent
	for rows.Next() {
		var ev storage.AuditEvent
		var act, sub, app sql.NullString
		if err := rows.Scan(&ev.ID, &ev.OccurredAt, &ev.EventType, &act, &sub, &app, &ev.IPAddr, &ev.Outcome, &ev.ReasonCode, &ev.MetadataJSON); err != nil {
			return nil, err
		}
		ev.ActorPrincipalID = act.String
		ev.SubjectPrincipalID = sub.String
		ev.ApplicationID = app.String
		ev.OccurredAt = ev.OccurredAt.UTC()
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) PurgeAuditEvents(ctx context.Context, actorID, clientIP string, now time.Time) (int64, error) {
	defer s.lockTx()()
	ts := now.UTC().Truncate(time.Microsecond)
	if now.IsZero() {
		ts = time.Now().UTC().Truncate(time.Microsecond)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM audit_events`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID:               crypto.NewUUIDv7(),
		OccurredAt:       ts,
		EventType:        "admin.audit_purged",
		ActorPrincipalID: actorID,
		IPAddr:           clientIP,
		Outcome:          storage.AuditOutcomeSuccess,
		MetadataJSON:     mustJSON(map[string]int64{"deleted": n}, "{}"),
	}); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

func (s *Store) EnqueueOutbox(ctx context.Context, msg storage.OutboxMessage) error {
	defer s.lockTx()()
	return insertOutboxTx(ctx, s.db, msg)
}

func (s *Store) ClaimOutboxMessages(ctx context.Context, limit int, now, lockUntil time.Time) ([]storage.OutboxMessage, error) {
	defer s.lockTx()()
	if limit <= 0 {
		limit = 10
	}
	now = now.UTC().Truncate(time.Microsecond)
	lockUntil = lockUntil.UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT id, topic, payload_json, attempts, next_attempt_at, locked_until, delivered_at, last_error FROM outbox_messages WHERE delivered_at IS NULL AND next_attempt_at <= $1 AND (locked_until IS NULL OR locked_until <= $1) ORDER BY next_attempt_at ASC LIMIT $2`, now, int64(limit))
	if err != nil {
		return nil, err
	}
	var out []storage.OutboxMessage
	for rows.Next() {
		var m storage.OutboxMessage
		var attempts int64
		var lu, da sql.NullTime
		if err := rows.Scan(&m.ID, &m.Topic, &m.PayloadJSON, &attempts, &m.NextAttemptAt, &lu, &da, &m.LastError); err != nil {
			rows.Close()
			return nil, err
		}
		m.Attempts = int(attempts)
		m.NextAttemptAt = m.NextAttemptAt.UTC()
		m.LockedUntil = fromNullTime(lu)
		m.DeliveredAt = fromNullTime(da)
		out = append(out, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if _, err := tx.ExecContext(ctx, `UPDATE outbox_messages SET locked_until=$1 WHERE id=$2`, lockUntil, out[i].ID); err != nil {
			return nil, err
		}
		out[i].LockedUntil = &lockUntil
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) MarkOutboxDelivered(ctx context.Context, id string, deliveredAt time.Time) error {
	defer s.lockTx()()
	_, err := s.db.ExecContext(ctx, `UPDATE outbox_messages SET delivered_at=$1, locked_until=NULL, payload_json='{}' WHERE id=$2`, deliveredAt.UTC().Truncate(time.Microsecond), id)
	return err
}

func (s *Store) MarkOutboxFailed(ctx context.Context, id string, attempts int, nextAttemptAt time.Time, lastErr string) error {
	defer s.lockTx()()
	_, err := s.db.ExecContext(ctx, `UPDATE outbox_messages SET attempts=$1, next_attempt_at=$2, locked_until=NULL, last_error=$3 WHERE id=$4`, int64(attempts), nextAttemptAt.UTC().Truncate(time.Microsecond), lastErr, id)
	return err
}

// --- Helpers ---

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func insertAuditTx(ctx context.Context, ex execer, ev storage.AuditEvent) error {
	if ev.ID == "" {
		ev.ID = crypto.NewUUIDv7()
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC().Truncate(time.Microsecond)
	} else {
		ev.OccurredAt = ev.OccurredAt.UTC().Truncate(time.Microsecond)
	}
	if ev.MetadataJSON == "" {
		ev.MetadataJSON = "{}"
	}
	_, err := ex.ExecContext(ctx, `INSERT INTO audit_events (id, occurred_at, event_type, actor_principal_id, subject_principal_id, application_id, ip_addr, outcome, reason_code, metadata_json) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		ev.ID, ev.OccurredAt, ev.EventType, nullString(ev.ActorPrincipalID), nullString(ev.SubjectPrincipalID), nullString(ev.ApplicationID), ev.IPAddr, ev.Outcome, ev.ReasonCode, ev.MetadataJSON)
	return err
}

func insertOutboxTx(ctx context.Context, ex execer, m storage.OutboxMessage) error {
	if m.ID == "" {
		m.ID = crypto.NewUUIDv7()
	}
	if m.NextAttemptAt.IsZero() {
		m.NextAttemptAt = time.Now().UTC().Truncate(time.Microsecond)
	} else {
		m.NextAttemptAt = m.NextAttemptAt.UTC().Truncate(time.Microsecond)
	}
	_, err := ex.ExecContext(ctx, `INSERT INTO outbox_messages (id, topic, payload_json, attempts, next_attempt_at, locked_until, delivered_at, last_error) VALUES ($1,$2,$3,$4,$5,NULL,NULL,'')`,
		m.ID, m.Topic, m.PayloadJSON, int64(m.Attempts), m.NextAttemptAt)
	return err
}

func scanPrincipal(row rowScanner) (storage.Principal, error) {
	var p storage.Principal
	var dis sql.NullTime
	err := row.Scan(&p.ID, &p.Kind, &p.Username, &p.UsernameNorm, &p.DisplayName, &p.Email, &p.EmailVerified, &p.Status, &p.IsSystemAdmin, &p.CreatedAt, &p.UpdatedAt, &dis)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.Principal{}, storage.ErrNotFound
	}
	p.CreatedAt = p.CreatedAt.UTC()
	p.UpdatedAt = p.UpdatedAt.UTC()
	p.DisabledAt = fromNullTime(dis)
	return p, err
}

func scanWebAuthn(row rowScanner) (storage.WebAuthnCredential, error) {
	var c storage.WebAuthnCredential
	var lu sql.NullTime
	err := row.Scan(&c.ID, &c.PrincipalID, &c.Name, &c.CredentialID, &c.PublicKeyCBOR, &c.AAGUID, &c.SignCount, &c.Discoverable, &c.BackupEligible, &c.BackupState, &c.Transports, &lu, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.WebAuthnCredential{}, storage.ErrNotFound
	}
	c.LastUsedAt = fromNullTime(lu)
	c.CreatedAt = c.CreatedAt.UTC()
	return c, err
}

func scanGroup(row rowScanner) (storage.Group, error) {
	var g storage.Group
	err := row.Scan(&g.ID, &g.Slug, &g.DisplayName, &g.Description, &g.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.Group{}, storage.ErrNotFound
	}
	g.CreatedAt = g.CreatedAt.UTC()
	return g, err
}

func scanApplication(row rowScanner) (storage.Application, error) {
	var a storage.Application
	var maxAge sql.NullInt64
	var kindsJSON, sourcesJSON string
	err := row.Scan(&a.ID, &a.Slug, &a.DisplayName, &a.Category, &a.Icon, &a.LaunchURL, &a.ShowInPortal, &a.Mode, &a.Preset, &a.AssurancePolicy, &maxAge, &kindsJSON, &sourcesJSON, &a.Enabled, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.Application{}, storage.ErrNotFound
	}
	if maxAge.Valid {
		v := int(maxAge.Int64)
		a.MaxAuthAgeSeconds = &v
	}
	_ = json.Unmarshal([]byte(kindsJSON), &a.AllowedPrincipalKinds)
	_ = json.Unmarshal([]byte(sourcesJSON), &a.AllowedAuthSources)
	a.CreatedAt = a.CreatedAt.UTC()
	a.UpdatedAt = a.UpdatedAt.UTC()
	return a, err
}

func isUniqueViolation(err error) bool {
	var dErr *decentdbdrv.DecentDBError
	if errors.As(err, &dErr) {
		return dErr.SQLState == "23505" || dErr.Code == 3
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate")
}

func splitSQLStatements(sqlText string) []string {
	lines := strings.Split(sqlText, "\n")
	var cleaned []string
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "--") {
			continue
		}
		cleaned = append(cleaned, l)
	}
	joined := strings.Join(cleaned, "\n")
	parts := strings.Split(joined, ";")
	var out []string
	for _, p := range parts {
		s := strings.TrimSpace(p)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func truncSQL(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

func nullString(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

func nullTime(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: t.UTC().Truncate(time.Microsecond), Valid: true}
}

func fromNullTime(nt sql.NullTime) *time.Time {
	if !nt.Valid {
		return nil
	}
	t := nt.Time.UTC()
	return &t
}

func nullInt(v *int) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*v), Valid: true}
}

func mustJSON(v any, fallback string) string {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return fallback
	}
	return string(b)
}

// --- Auth Lockouts ---

func (s *Store) CheckAuthLockout(ctx context.Context, lockKey string, now time.Time) (bool, time.Duration, error) {
	if lockKey == "" {
		return false, 0, nil
	}
	defer s.lockTx()()
	now = now.UTC().Truncate(time.Microsecond)
	var lockedUntil sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT locked_until FROM auth_lockouts WHERE lock_key=$1`, lockKey).Scan(&lockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	if lockedUntil.Valid && now.Before(lockedUntil.Time) {
		retry := lockedUntil.Time.Sub(now)
		if retry < time.Second {
			retry = time.Second
		}
		return true, retry, nil
	}
	return false, 0, nil
}

func (s *Store) RecordAuthFailure(ctx context.Context, params storage.AuthFailureParams) (bool, time.Duration, error) {
	if params.Threshold <= 0 || params.LockKey == "" {
		return false, 0, nil
	}
	defer s.lockTx()()
	now := params.Now.UTC().Truncate(time.Microsecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var failures, lockoutCount int64
	var windowEnd time.Time
	var lockedUntil sql.NullTime
	exists := true
	err = tx.QueryRowContext(ctx, `SELECT failures, window_end, locked_until, lockout_count FROM auth_lockouts WHERE lock_key=$1`,
		params.LockKey).Scan(&failures, &windowEnd, &lockedUntil, &lockoutCount)
	if errors.Is(err, sql.ErrNoRows) {
		exists = false
		windowEnd = now.Add(params.Window)
	} else if err != nil {
		return false, 0, err
	}

	if exists && now.After(windowEnd) && (!lockedUntil.Valid || now.After(lockedUntil.Time)) {
		failures = 0
		windowEnd = now.Add(params.Window)
	}
	failures++
	lockedNow := false
	var retryAfter time.Duration
	newLockedUntil := lockedUntil
	if int(failures) >= params.Threshold {
		lockoutCount++
		failures = 0
		dur := params.BaseDuration
		for i := int64(1); i < lockoutCount && dur < params.MaxDuration; i++ {
			dur *= 2
		}
		if dur > params.MaxDuration {
			dur = params.MaxDuration
		}
		if dur < time.Second {
			dur = time.Second
		}
		lu := now.Add(dur)
		newLockedUntil = sql.NullTime{Time: lu, Valid: true}
		windowEnd = now.Add(params.Window + dur)
		lockedNow = true
		retryAfter = dur
	}

	if !exists {
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_lockouts (lock_key, failures, window_end, locked_until, lockout_count, last_seen) VALUES ($1,$2,$3,$4,$5,$6)`,
			params.LockKey, failures, windowEnd, newLockedUntil, lockoutCount, now); err != nil {
			return false, 0, err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `UPDATE auth_lockouts SET failures=$1, window_end=$2, locked_until=$3, lockout_count=$4, last_seen=$5 WHERE lock_key=$6`,
			failures, windowEnd, newLockedUntil, lockoutCount, now, params.LockKey); err != nil {
			return false, 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, 0, err
	}
	return lockedNow, retryAfter, nil
}

func (s *Store) ResetAuthLockout(ctx context.Context, lockKey string) error {
	if lockKey == "" {
		return nil
	}
	defer s.lockTx()()
	_, err := s.db.ExecContext(ctx, `DELETE FROM auth_lockouts WHERE lock_key=$1`, lockKey)
	return err
}

func (s *Store) GetLockdownState(ctx context.Context) (storage.LockdownState, error) {
	defer s.lockTx()()
	var st storage.LockdownState
	var gen, evac sql.NullInt64
	var engaged sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT mode, reason, actor, source, generation, evacuation_epoch, engaged_at, updated_at FROM system_lockdown WHERE id = 1`).
		Scan(&st.Mode, &st.Reason, &st.Actor, &st.Source, &gen, &evac, &engaged, &st.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.LockdownState{Mode: storage.LockdownNormal}, nil
	}
	if err != nil {
		return storage.LockdownState{}, err
	}
	if st.Mode == "" {
		st.Mode = storage.LockdownNormal
	}
	if gen.Valid {
		st.Generation = gen.Int64
	}
	if evac.Valid {
		st.EvacuationEpoch = evac.Int64
	}
	st.EngagedAt = fromNullTime(engaged)
	st.UpdatedAt = st.UpdatedAt.UTC()
	return st, nil
}

func (s *Store) GetLockdownStats(ctx context.Context, now time.Time) (storage.LockdownStats, error) {
	defer s.lockTx()()
	now = now.UTC().Truncate(time.Microsecond)
	var stats storage.LockdownStats
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM browser_sessions WHERE revoked_at IS NULL AND expires_at > $1`, now).Scan(&stats.ActiveSessions); err != nil {
		return storage.LockdownStats{}, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oidc_grants WHERE revoked_at IS NULL AND expires_at > $1`, now).Scan(&stats.ActiveRefreshGrants); err != nil {
		return storage.LockdownStats{}, err
	}
	return stats, nil
}

func (s *Store) SetLockdownState(ctx context.Context, params storage.SetLockdownParams) (storage.SetLockdownResult, error) {
	switch params.Mode {
	case storage.LockdownNormal, storage.LockdownFreeze, storage.LockdownEvacuate:
	default:
		return storage.SetLockdownResult{}, fmt.Errorf("invalid lockdown mode %q", params.Mode)
	}
	now := params.Now.UTC().Truncate(time.Microsecond)
	if params.Now.IsZero() {
		now = time.Now().UTC().Truncate(time.Microsecond)
	}

	defer s.lockTx()()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return storage.SetLockdownResult{}, err
	}
	defer func() { _ = tx.Rollback() }()

	exists := true
	fromMode := storage.LockdownNormal
	var prevGenNull, prevEvacNull sql.NullInt64
	var prevEngaged sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT mode, generation, evacuation_epoch, engaged_at FROM system_lockdown WHERE id = 1`).Scan(&fromMode, &prevGenNull, &prevEvacNull, &prevEngaged); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			exists = false
			fromMode = storage.LockdownNormal
		} else {
			return storage.SetLockdownResult{}, err
		}
	}
	var prevGen, prevEvac int64
	if prevGenNull.Valid {
		prevGen = prevGenNull.Int64
	}
	if prevEvacNull.Valid {
		prevEvac = prevEvacNull.Int64
	}
	newGen := prevGen + 1
	newEvac := prevEvac
	if params.Mode == storage.LockdownEvacuate {
		newEvac++
	}

	var engagedAt *time.Time
	if params.Mode != storage.LockdownNormal {
		if fromMode == storage.LockdownNormal || params.Mode == storage.LockdownEvacuate || !prevEngaged.Valid {
			t := now
			engagedAt = &t
		} else {
			engagedAt = fromNullTime(prevEngaged)
		}
	}

	if exists {
		if _, err := tx.ExecContext(ctx, `DELETE FROM system_lockdown WHERE id = 1`); err != nil {
			return storage.SetLockdownResult{}, err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO system_lockdown (id, mode, reason, actor, source, generation, evacuation_epoch, engaged_at, updated_at) VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8)`,
		params.Mode, params.Reason, params.Actor, params.Source, newGen, newEvac, nullTime(engagedAt), now); err != nil {
		return storage.SetLockdownResult{}, err
	}

	res := storage.SetLockdownResult{
		FromMode: fromMode,
		State: storage.LockdownState{
			Mode:            params.Mode,
			Reason:          params.Reason,
			Actor:           params.Actor,
			Source:          params.Source,
			Generation:      newGen,
			EvacuationEpoch: newEvac,
			EngagedAt:       engagedAt,
			UpdatedAt:       now,
		},
	}

	if params.Mode == storage.LockdownEvacuate || (params.Mode == storage.LockdownFreeze && params.RevokeSessions) {
		revReason := "emergency_freeze"
		if params.Mode == storage.LockdownEvacuate {
			revReason = "emergency_evacuation"
		}
		sr, err := tx.ExecContext(ctx, `UPDATE browser_sessions SET revoked_at = $1 WHERE revoked_at IS NULL`, now)
		if err != nil {
			return storage.SetLockdownResult{}, err
		}
		res.SessionsRevoked, _ = sr.RowsAffected()

		gr, err := tx.ExecContext(ctx, `UPDATE oidc_grants SET revoked_at = $1, revocation_reason = $2 WHERE revoked_at IS NULL`, now, revReason)
		if err != nil {
			return storage.SetLockdownResult{}, err
		}
		res.GrantsRevoked, _ = gr.RowsAffected()
	}

	if params.Mode == storage.LockdownEvacuate {
		pr, err := tx.ExecContext(ctx, `DELETE FROM pending_auth_transactions WHERE consumed_at IS NULL`)
		if err != nil {
			return storage.SetLockdownResult{}, err
		}
		res.PendingTxPurged, _ = pr.RowsAffected()

		cr, err := tx.ExecContext(ctx, `DELETE FROM oidc_auth_codes WHERE consumed_at IS NULL`)
		if err != nil {
			return storage.SetLockdownResult{}, err
		}
		res.AuthCodesPurged, _ = cr.RowsAffected()

		kr, err := tx.ExecContext(ctx, `UPDATE signing_keys SET status = 'retired', rotated_at = $1, expires_at = $1 WHERE status != 'retired'`, now)
		if err != nil {
			return storage.SetLockdownResult{}, err
		}
		res.SigningKeysRetired, _ = kr.RowsAffected()

		for _, k := range params.ReplacementKeys {
			createdAt := k.CreatedAt.UTC().Truncate(time.Microsecond)
			if k.CreatedAt.IsZero() {
				createdAt = now
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO signing_keys (kid, alg, status, public_jwk_json, private_key_ciphertext, created_at, rotated_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,NULL,NULL)`,
				k.KID, k.Alg, storage.KeyStatusActive, k.PublicJWKJSON, k.PrivateKeyCiphertext, createdAt); err != nil {
				return storage.SetLockdownResult{}, err
			}
			res.SigningKeysInstalled++
		}
	}

	meta := mustJSON(map[string]any{
		"severity":               "CRITICAL",
		"from_mode":              res.FromMode,
		"to_mode":                params.Mode,
		"actor":                  params.Actor,
		"source":                 params.Source,
		"reason":                 params.Reason,
		"sessions_revoked":       res.SessionsRevoked,
		"grants_revoked":         res.GrantsRevoked,
		"pending_tx_purged":      res.PendingTxPurged,
		"auth_codes_purged":      res.AuthCodesPurged,
		"signing_keys_retired":   res.SigningKeysRetired,
		"signing_keys_installed": res.SigningKeysInstalled,
	}, "{}")
	if err := insertAuditTx(ctx, tx, storage.AuditEvent{
		ID:               crypto.NewUUIDv7(),
		OccurredAt:       now,
		EventType:        "security.lockdown_changed",
		ActorPrincipalID: params.ActorPrincipalID,
		IPAddr:           params.Source,
		Outcome:          storage.AuditOutcomeSuccess,
		ReasonCode:       params.Mode,
		MetadataJSON:     meta,
	}); err != nil {
		return storage.SetLockdownResult{}, err
	}

	if err := tx.Commit(); err != nil {
		return storage.SetLockdownResult{}, err
	}
	return res, nil
}

func (s *Store) PurgeExpiredAuthArtifacts(ctx context.Context, now time.Time, batchLimit int) (storage.PurgeResult, error) {
	defer s.lockTx()()
	now = now.UTC().Truncate(time.Microsecond)
	if batchLimit <= 0 {
		batchLimit = 500
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return storage.PurgeResult{}, err
	}
	defer func() { _ = tx.Rollback() }()

	txRows, err := tx.QueryContext(ctx,
		`SELECT id FROM pending_auth_transactions WHERE expires_at <= $1 OR consumed_at IS NOT NULL LIMIT $2`,
		now, batchLimit)
	if err != nil {
		return storage.PurgeResult{}, err
	}
	var txIDs []string
	for txRows.Next() {
		var id string
		if err := txRows.Scan(&id); err != nil {
			_ = txRows.Close()
			return storage.PurgeResult{}, err
		}
		txIDs = append(txIDs, id)
	}
	if err := txRows.Err(); err != nil {
		_ = txRows.Close()
		return storage.PurgeResult{}, err
	}
	_ = txRows.Close()

	var pendingDeleted int64
	for _, id := range txIDs {
		res, err := tx.ExecContext(ctx, `DELETE FROM pending_auth_transactions WHERE id=$1`, id)
		if err != nil {
			return storage.PurgeResult{}, err
		}
		n, _ := res.RowsAffected()
		pendingDeleted += n
	}

	codeRows, err := tx.QueryContext(ctx,
		`SELECT code_sha256 FROM oidc_auth_codes WHERE expires_at <= $1 OR consumed_at IS NOT NULL LIMIT $2`,
		now, batchLimit)
	if err != nil {
		return storage.PurgeResult{}, err
	}
	var codeHashes [][]byte
	for codeRows.Next() {
		var h []byte
		if err := codeRows.Scan(&h); err != nil {
			_ = codeRows.Close()
			return storage.PurgeResult{}, err
		}
		codeHashes = append(codeHashes, h)
	}
	if err := codeRows.Err(); err != nil {
		_ = codeRows.Close()
		return storage.PurgeResult{}, err
	}
	_ = codeRows.Close()

	var codesDeleted int64
	for _, h := range codeHashes {
		res, err := tx.ExecContext(ctx, `DELETE FROM oidc_auth_codes WHERE code_sha256=$1`, h)
		if err != nil {
			return storage.PurgeResult{}, err
		}
		n, _ := res.RowsAffected()
		codesDeleted += n
	}

	if err := tx.Commit(); err != nil {
		return storage.PurgeResult{}, err
	}
	return storage.PurgeResult{
		PendingTxDeleted: pendingDeleted,
		AuthCodesDeleted: codesDeleted,
	}, nil
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}
