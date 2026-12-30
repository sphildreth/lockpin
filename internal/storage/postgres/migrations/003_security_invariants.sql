-- SPDX-License-Identifier: Apache-2.0
-- Schema v3 security invariants migration (PostgreSQL): ES256 signing alg,
-- auth code replay family tracking, and multi-generation refresh token replay history.

ALTER TABLE oidc_clients DROP CONSTRAINT IF EXISTS oidc_clients_signing_alg_check;
ALTER TABLE oidc_clients ADD CONSTRAINT oidc_clients_signing_alg_check CHECK (signing_alg IN ('RS256', 'EdDSA', 'ES256'));

ALTER TABLE signing_keys DROP CONSTRAINT IF EXISTS signing_keys_alg_check;
ALTER TABLE signing_keys ADD CONSTRAINT signing_keys_alg_check CHECK (alg IN ('RS256', 'EdDSA', 'ES256'));

ALTER TABLE oidc_auth_codes ADD COLUMN IF NOT EXISTS granted_family_id TEXT;

CREATE TABLE IF NOT EXISTS oidc_refresh_token_history (
    token_sha256 BYTEA PRIMARY KEY,
    family_id TEXT NOT NULL,
    application_id TEXT NOT NULL,
    subject_principal_id TEXT NOT NULL,
    actor_principal_id TEXT NOT NULL,
    rotated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oidc_rt_history_family ON oidc_refresh_token_history(family_id);
CREATE INDEX IF NOT EXISTS idx_oidc_auth_codes_family ON oidc_auth_codes(granted_family_id);
