-- SPDX-License-Identifier: Apache-2.0
-- Schema v4 emergency lockdown migration (PostgreSQL): durable two-stage
-- auth_lockdown_mode state and refresh grant revocation_reason tracking.

ALTER TABLE oidc_grants ADD COLUMN IF NOT EXISTS revocation_reason TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS system_lockdown (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    mode TEXT NOT NULL DEFAULT 'normal' CHECK (mode IN ('normal', 'freeze', 'evacuate')),
    reason TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    engaged_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL
);
