-- SPDX-License-Identifier: Apache-2.0
-- LockPin canonical 16-table schema (PostgreSQL)

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS principals (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('human', 'service', 'synthetic')),
    username TEXT NOT NULL,
    username_norm TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL CHECK (status IN ('invited', 'active', 'disabled')),
    is_system_admin BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    disabled_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS principal_identities (
    id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    external_subject TEXT NOT NULL,
    linked_at TIMESTAMPTZ NOT NULL,
    UNIQUE (provider, external_subject)
);

CREATE INDEX IF NOT EXISTS idx_principal_identities_principal ON principal_identities(principal_id);

CREATE TABLE IF NOT EXISTS credentials_password (
    principal_id TEXT PRIMARY KEY REFERENCES principals(id) ON DELETE CASCADE,
    argon2id_hash TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS credentials_webauthn (
    id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    credential_id BYTEA NOT NULL UNIQUE,
    public_key_cbor BYTEA NOT NULL,
    aaguid BYTEA NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0,
    discoverable BOOLEAN NOT NULL DEFAULT FALSE,
    backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state BOOLEAN NOT NULL DEFAULT FALSE,
    transports TEXT NOT NULL DEFAULT '',
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_credentials_webauthn_principal ON credentials_webauthn(principal_id);

CREATE TABLE IF NOT EXISTS credentials_totp (
    principal_id TEXT PRIMARY KEY REFERENCES principals(id) ON DELETE CASCADE,
    secret_ciphertext BYTEA NOT NULL,
    digits INTEGER NOT NULL DEFAULT 6,
    period INTEGER NOT NULL DEFAULT 30,
    verified_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS credentials_recovery_codes (
    id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    code_sha256 BYTEA NOT NULL,
    consumed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_recovery_codes_principal ON credentials_recovery_codes(principal_id);

CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS group_members (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    added_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (group_id, principal_id)
);

CREATE INDEX IF NOT EXISTS idx_group_members_principal ON group_members(principal_id);

CREATE TABLE IF NOT EXISTS applications (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT '',
    icon TEXT NOT NULL DEFAULT '',
    launch_url TEXT NOT NULL DEFAULT '',
    show_in_portal BOOLEAN NOT NULL DEFAULT TRUE,
    mode TEXT NOT NULL CHECK (mode IN ('oidc', 'forward_auth', 'bookmark')),
    preset TEXT NOT NULL DEFAULT 'custom',
    assurance_policy TEXT NOT NULL CHECK (assurance_policy IN ('standard', 'mfa_required', 'passkey_required')),
    max_auth_age_seconds INTEGER,
    allowed_principal_kinds TEXT NOT NULL DEFAULT '["human"]',
    allowed_auth_sources TEXT NOT NULL DEFAULT '["local"]',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS oidc_clients (
    application_id TEXT PRIMARY KEY REFERENCES applications(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL UNIQUE,
    client_type TEXT NOT NULL CHECK (client_type IN ('confidential', 'public')),
    client_secret_hash TEXT,
    redirect_uris TEXT NOT NULL DEFAULT '[]',
    post_logout_redirect_uris TEXT NOT NULL DEFAULT '[]',
    grant_types TEXT NOT NULL DEFAULT '["authorization_code"]',
    require_pkce BOOLEAN NOT NULL DEFAULT TRUE,
    signing_alg TEXT NOT NULL CHECK (signing_alg IN ('RS256', 'EdDSA')),
    access_token_ttl_seconds INTEGER NOT NULL DEFAULT 900,
    refresh_token_ttl_seconds INTEGER NOT NULL DEFAULT 2592000,
    claims_mapping TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS application_grants (
    id TEXT PRIMARY KEY,
    application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    group_id TEXT REFERENCES groups(id) ON DELETE CASCADE,
    principal_id TEXT REFERENCES principals(id) ON DELETE CASCADE,
    app_roles TEXT NOT NULL DEFAULT '[]',
    CHECK (group_id IS NOT NULL OR principal_id IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_app_grants_app ON application_grants(application_id);
CREATE INDEX IF NOT EXISTS idx_app_grants_group ON application_grants(group_id);
CREATE INDEX IF NOT EXISTS idx_app_grants_principal ON application_grants(principal_id);

CREATE TABLE IF NOT EXISTS browser_sessions (
    id TEXT PRIMARY KEY,
    token_sha256 BYTEA NOT NULL UNIQUE,
    subject_principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    actor_principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    auth_source TEXT NOT NULL,
    amr TEXT NOT NULL DEFAULT '[]',
    last_password_at TIMESTAMPTZ,
    last_mfa_at TIMESTAMPTZ,
    last_webauthn_at TIMESTAMPTZ,
    last_seen_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    ip_addr TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    revoked_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_browser_sessions_subject ON browser_sessions(subject_principal_id);

CREATE TABLE IF NOT EXISTS pending_auth_transactions (
    id TEXT PRIMARY KEY,
    tx_ref_sha256 BYTEA NOT NULL UNIQUE,
    application_id TEXT REFERENCES applications(id) ON DELETE CASCADE,
    oidc_params_json TEXT NOT NULL DEFAULT '',
    webauthn_session_json TEXT,
    authenticated_principal_id TEXT,
    completed_amr TEXT NOT NULL DEFAULT '[]',
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS oidc_auth_codes (
    code_sha256 BYTEA PRIMARY KEY,
    application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    subject_principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    actor_principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    auth_source TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    scopes TEXT NOT NULL DEFAULT '[]',
    nonce TEXT NOT NULL DEFAULT '',
    amr TEXT NOT NULL DEFAULT '[]',
    auth_time TIMESTAMPTZ NOT NULL,
    code_challenge TEXT NOT NULL DEFAULT '',
    code_challenge_method TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS oidc_grants (
    id TEXT PRIMARY KEY,
    family_id TEXT NOT NULL,
    current_token_sha256 BYTEA NOT NULL UNIQUE,
    previous_token_sha256 BYTEA,
    application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    subject_principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    actor_principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    auth_source TEXT NOT NULL,
    scopes TEXT NOT NULL DEFAULT '[]',
    amr TEXT NOT NULL DEFAULT '[]',
    auth_time TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_oidc_grants_family ON oidc_grants(family_id);
CREATE INDEX IF NOT EXISTS idx_oidc_grants_prev_token ON oidc_grants(previous_token_sha256);

CREATE TABLE IF NOT EXISTS signing_keys (
    kid TEXT PRIMARY KEY,
    alg TEXT NOT NULL CHECK (alg IN ('RS256', 'EdDSA')),
    status TEXT NOT NULL CHECK (status IN ('active', 'verify_only', 'retired')),
    public_jwk_json TEXT NOT NULL,
    private_key_ciphertext BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    rotated_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS invitations (
    id TEXT PRIMARY KEY,
    token_sha256 BYTEA NOT NULL UNIQUE,
    principal_id TEXT REFERENCES principals(id) ON DELETE CASCADE,
    preset_groups_json TEXT NOT NULL DEFAULT '[]',
    created_by TEXT REFERENCES principals(id) ON DELETE SET NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL,
    event_type TEXT NOT NULL,
    actor_principal_id TEXT,
    subject_principal_id TEXT,
    application_id TEXT,
    ip_addr TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'error')),
    reason_code TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_audit_events_occurred ON audit_events(occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_type ON audit_events(event_type);

CREATE TABLE IF NOT EXISTS outbox_messages (
    id TEXT PRIMARY KEY,
    topic TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL,
    locked_until TIMESTAMPTZ,
    delivered_at TIMESTAMPTZ,
    last_error TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_outbox_pending ON outbox_messages(next_attempt_at) WHERE delivered_at IS NULL;
