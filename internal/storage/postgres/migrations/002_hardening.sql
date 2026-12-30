-- SPDX-License-Identifier: Apache-2.0
-- Schema v2 hardening migration (PostgreSQL): persistent TOTP replay tracking,
-- DB-backed auth lockouts, and secondary index parity.

ALTER TABLE credentials_totp
    ADD COLUMN IF NOT EXISTS last_used_step BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS auth_lockouts (
    lock_key TEXT PRIMARY KEY,
    failures BIGINT NOT NULL DEFAULT 0,
    window_end TIMESTAMPTZ NOT NULL,
    locked_until TIMESTAMPTZ,
    lockout_count BIGINT NOT NULL DEFAULT 0,
    last_seen TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_lockouts_last_seen ON auth_lockouts(last_seen);
CREATE INDEX IF NOT EXISTS idx_oidc_grants_prev_token ON oidc_grants(previous_token_sha256);
CREATE INDEX IF NOT EXISTS idx_oidc_grants_subject ON oidc_grants(subject_principal_id);
CREATE INDEX IF NOT EXISTS idx_oidc_grants_app ON oidc_grants(application_id);
CREATE INDEX IF NOT EXISTS idx_oidc_auth_codes_app ON oidc_auth_codes(application_id);
CREATE INDEX IF NOT EXISTS idx_pending_tx_app ON pending_auth_transactions(application_id);
CREATE INDEX IF NOT EXISTS idx_pending_tx_expires ON pending_auth_transactions(expires_at);
CREATE INDEX IF NOT EXISTS idx_audit_events_actor ON audit_events(actor_principal_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_subject ON audit_events(subject_principal_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_app ON audit_events(application_id);
CREATE INDEX IF NOT EXISTS idx_app_grants_group ON application_grants(group_id);
CREATE INDEX IF NOT EXISTS idx_app_grants_principal ON application_grants(principal_id);
