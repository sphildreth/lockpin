-- SPDX-License-Identifier: Apache-2.0
-- Schema v4 emergency lockdown migration (DecentDB): durable two-stage
-- auth_lockdown_mode state and refresh grant revocation_reason tracking.

ALTER TABLE oidc_grants ADD COLUMN revocation_reason TEXT DEFAULT '';

CREATE TABLE IF NOT EXISTS system_lockdown (
    id INT64 PRIMARY KEY,
    mode TEXT NOT NULL,
    reason TEXT NOT NULL,
    actor TEXT NOT NULL,
    source TEXT NOT NULL,
    engaged_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL
);
