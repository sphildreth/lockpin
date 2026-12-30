-- SPDX-License-Identifier: Apache-2.0
-- Schema v5 security audit hardening migration (PostgreSQL):
-- lockdown fencing generation & evacuation epoch, session created_at,
-- and session-bound OIDC authorization codes and refresh token families.

ALTER TABLE system_lockdown ADD COLUMN IF NOT EXISTS generation BIGINT NOT NULL DEFAULT 0;
ALTER TABLE system_lockdown ADD COLUMN IF NOT EXISTS evacuation_epoch BIGINT NOT NULL DEFAULT 0;

ALTER TABLE browser_sessions ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ;
UPDATE browser_sessions SET created_at = last_seen_at WHERE created_at IS NULL;

ALTER TABLE oidc_auth_codes ADD COLUMN IF NOT EXISTS session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE oidc_grants ADD COLUMN IF NOT EXISTS session_id TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_oidc_grants_session ON oidc_grants(session_id);
