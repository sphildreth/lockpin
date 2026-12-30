-- SPDX-License-Identifier: Apache-2.0
-- Schema v3 security invariants migration (DecentDB): auth code replay family
-- tracking and multi-generation refresh token replay history.

ALTER TABLE oidc_auth_codes ADD COLUMN granted_family_id TEXT;

CREATE TABLE IF NOT EXISTS oidc_refresh_token_history (
    token_sha256 BLOB PRIMARY KEY,
    family_id TEXT NOT NULL,
    application_id TEXT NOT NULL,
    subject_principal_id TEXT NOT NULL,
    actor_principal_id TEXT NOT NULL,
    rotated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oidc_rt_history_family ON oidc_refresh_token_history(family_id);
CREATE INDEX IF NOT EXISTS idx_oidc_auth_codes_family ON oidc_auth_codes(granted_family_id);
