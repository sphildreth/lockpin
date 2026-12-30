-- SPDX-License-Identifier: Apache-2.0
-- Schema v5 security audit hardening migration (DecentDB):
-- lockdown fencing generation & evacuation epoch, session created_at,
-- and session-bound OIDC authorization codes and refresh token families.

ALTER TABLE system_lockdown ADD COLUMN generation INT64 DEFAULT 0;
ALTER TABLE system_lockdown ADD COLUMN evacuation_epoch INT64 DEFAULT 0;

ALTER TABLE browser_sessions ADD COLUMN created_at TIMESTAMPTZ;
UPDATE browser_sessions SET created_at = last_seen_at WHERE created_at IS NULL;

ALTER TABLE oidc_auth_codes ADD COLUMN session_id TEXT DEFAULT '';
ALTER TABLE oidc_grants ADD COLUMN session_id TEXT DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_oidc_grants_session ON oidc_grants(session_id);
