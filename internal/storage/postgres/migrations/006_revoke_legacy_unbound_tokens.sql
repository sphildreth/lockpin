-- SPDX-License-Identifier: Apache-2.0
-- Schema v6: revoke legacy authorization codes and refresh grants created
-- before session binding (empty session_id) so upgrades cannot leave
-- unbound bearer tokens usable after logout/end_session.

UPDATE oidc_grants
SET revoked_at = auth_time,
    revocation_reason = 'legacy_unbound_session'
WHERE (session_id IS NULL OR session_id = '')
  AND revoked_at IS NULL;

UPDATE oidc_auth_codes
SET consumed_at = auth_time
WHERE (session_id IS NULL OR session_id = '')
  AND consumed_at IS NULL;
