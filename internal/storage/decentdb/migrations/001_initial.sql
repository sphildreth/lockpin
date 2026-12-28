-- SPDX-License-Identifier: Apache-2.0
-- LockPin canonical 16-table schema (DecentDB)

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INT64 PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS principals (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    username TEXT NOT NULL,
    username_norm TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    email TEXT NOT NULL,
    email_verified BOOL NOT NULL,
    status TEXT NOT NULL,
    is_system_admin BOOL NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    disabled_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS principal_identities (
    id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    external_subject TEXT NOT NULL,
    linked_at TIMESTAMPTZ NOT NULL,
    UNIQUE (provider, external_subject)
);

CREATE TABLE IF NOT EXISTS credentials_password (
    principal_id TEXT PRIMARY KEY,
    argon2id_hash TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS credentials_webauthn (
    id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL,
    name TEXT NOT NULL,
    credential_id BLOB NOT NULL UNIQUE,
    public_key_cbor BLOB NOT NULL,
    aaguid BLOB NOT NULL,
    sign_count INT64 NOT NULL,
    discoverable BOOL NOT NULL,
    backup_eligible BOOL NOT NULL,
    backup_state BOOL NOT NULL,
    transports TEXT NOT NULL,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS credentials_totp (
    principal_id TEXT PRIMARY KEY,
    secret_ciphertext BLOB NOT NULL,
    digits INT64 NOT NULL,
    period INT64 NOT NULL,
    verified_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS credentials_recovery_codes (
    id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL,
    code_sha256 BLOB NOT NULL,
    consumed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS group_members (
    group_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    added_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (group_id, principal_id)
);

CREATE TABLE IF NOT EXISTS applications (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    category TEXT NOT NULL,
    icon TEXT NOT NULL,
    launch_url TEXT NOT NULL,
    show_in_portal BOOL NOT NULL,
    mode TEXT NOT NULL,
    preset TEXT NOT NULL,
    assurance_policy TEXT NOT NULL,
    max_auth_age_seconds INT64,
    allowed_principal_kinds TEXT NOT NULL,
    allowed_auth_sources TEXT NOT NULL,
    enabled BOOL NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS oidc_clients (
    application_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL UNIQUE,
    client_type TEXT NOT NULL,
    client_secret_hash TEXT,
    redirect_uris TEXT NOT NULL,
    post_logout_redirect_uris TEXT NOT NULL,
    grant_types TEXT NOT NULL,
    require_pkce BOOL NOT NULL,
    signing_alg TEXT NOT NULL,
    access_token_ttl_seconds INT64 NOT NULL,
    refresh_token_ttl_seconds INT64 NOT NULL,
    claims_mapping TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS application_grants (
    id TEXT PRIMARY KEY,
    application_id TEXT NOT NULL,
    group_id TEXT,
    principal_id TEXT,
    app_roles TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS browser_sessions (
    id TEXT PRIMARY KEY,
    token_sha256 BLOB NOT NULL UNIQUE,
    subject_principal_id TEXT NOT NULL,
    actor_principal_id TEXT NOT NULL,
    auth_source TEXT NOT NULL,
    amr TEXT NOT NULL,
    last_password_at TIMESTAMPTZ,
    last_mfa_at TIMESTAMPTZ,
    last_webauthn_at TIMESTAMPTZ,
    last_seen_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    ip_addr TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS pending_auth_transactions (
    id TEXT PRIMARY KEY,
    tx_ref_sha256 BLOB NOT NULL UNIQUE,
    application_id TEXT,
    oidc_params_json TEXT NOT NULL,
    webauthn_session_json TEXT,
    authenticated_principal_id TEXT,
    completed_amr TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS oidc_auth_codes (
    code_sha256 BLOB PRIMARY KEY,
    application_id TEXT NOT NULL,
    subject_principal_id TEXT NOT NULL,
    actor_principal_id TEXT NOT NULL,
    auth_source TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    scopes TEXT NOT NULL,
    nonce TEXT NOT NULL,
    amr TEXT NOT NULL,
    auth_time TIMESTAMPTZ NOT NULL,
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS oidc_grants (
    id TEXT PRIMARY KEY,
    family_id TEXT NOT NULL,
    current_token_sha256 BLOB NOT NULL UNIQUE,
    previous_token_sha256 BLOB,
    application_id TEXT NOT NULL,
    subject_principal_id TEXT NOT NULL,
    actor_principal_id TEXT NOT NULL,
    auth_source TEXT NOT NULL,
    scopes TEXT NOT NULL,
    amr TEXT NOT NULL,
    auth_time TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS signing_keys (
    kid TEXT PRIMARY KEY,
    alg TEXT NOT NULL,
    status TEXT NOT NULL,
    public_jwk_json TEXT NOT NULL,
    private_key_ciphertext BLOB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    rotated_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS invitations (
    id TEXT PRIMARY KEY,
    token_sha256 BLOB NOT NULL UNIQUE,
    principal_id TEXT,
    preset_groups_json TEXT NOT NULL,
    created_by TEXT,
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
    ip_addr TEXT NOT NULL,
    outcome TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    metadata_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS outbox_messages (
    id TEXT PRIMARY KEY,
    topic TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    attempts INT64 NOT NULL,
    next_attempt_at TIMESTAMPTZ NOT NULL,
    locked_until TIMESTAMPTZ,
    delivered_at TIMESTAMPTZ,
    last_error TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_principal_identities_principal ON principal_identities(principal_id);
CREATE INDEX IF NOT EXISTS idx_credentials_webauthn_principal ON credentials_webauthn(principal_id);
CREATE INDEX IF NOT EXISTS idx_recovery_codes_principal ON credentials_recovery_codes(principal_id);
CREATE INDEX IF NOT EXISTS idx_group_members_principal ON group_members(principal_id);
CREATE INDEX IF NOT EXISTS idx_app_grants_app ON application_grants(application_id);
CREATE INDEX IF NOT EXISTS idx_browser_sessions_subject ON browser_sessions(subject_principal_id);
CREATE INDEX IF NOT EXISTS idx_oidc_grants_family ON oidc_grants(family_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_occurred ON audit_events(occurred_at);
CREATE INDEX IF NOT EXISTS idx_outbox_next_attempt ON outbox_messages(next_attempt_at);
