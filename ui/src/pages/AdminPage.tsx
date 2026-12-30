import { useEffect, useState } from 'react';
import {
  Alert,
  Anchor,
  AppShell,
  Badge,
  Button,
  Card,
  Checkbox,
  Code,
  Container,
  Divider,
  Group,
  Modal,
  NumberInput,
  Paper,
  PasswordInput,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Tabs,
  Text,
  Textarea,
  TextInput,
  Title,
} from '@mantine/core';
import {
  IconAlertTriangle,
  IconArrowLeft,
  IconDownload,
  IconEdit,
  IconEye,
  IconInfoCircle,
  IconKey,
  IconLayoutDashboard,
  IconLock,
  IconRefresh,
  IconShieldCheck,
  IconTrash,
  IconUsers,
} from '@tabler/icons-react';
import { Link, useNavigate } from 'react-router-dom';
import { ApiError, apiRequest, base64urlToBytes, bytesToBase64url, ensureCSRF, fetchSession } from '../api';
import { LockPinLogo } from '../components/LockPinLogo';

interface Principal {
  id: string;
  kind: string;
  username: string;
  display_name: string;
  email: string;
  email_verified?: boolean;
  status: string;
  is_system_admin: boolean;
}

interface GroupRow {
  id: string;
  slug: string;
  display_name: string;
}

interface OIDCInfo {
  client_id: string;
  client_type: string;
  redirect_uris: string[];
  post_logout_redirect_uris: string[];
  require_pkce: boolean;
  signing_alg: string;
}

interface AppRow {
  id: string;
  slug: string;
  display_name: string;
  category: string;
  icon: string;
  launch_url: string;
  show_in_portal: boolean;
  mode: string;
  preset: string;
  assurance_policy: string;
  max_auth_age_seconds?: number;
  enabled: boolean;
  oidc?: OIDCInfo;
}

interface GrantRow {
  id: string;
  application_id: string;
  group_id?: string;
  principal_id?: string;
  app_roles: string[];
}

interface KeyRow {
  kid: string;
  alg: string;
  status: string;
  created_at: string;
}

interface AuditRow {
  id: string;
  occurred_at: string;
  event_type: string;
  outcome: string;
  reason_code: string;
  ip_addr: string;
  actor_principal_id?: string;
  subject_principal_id?: string;
}

interface PresetRow {
  id: string;
  name: string;
  mode: string;
  description?: string;
  setup_notes?: string[];
}

interface OverviewData {
  system: {
    issuer: string;
    is_https: boolean;
    dev_insecure_localhost: boolean;
    storage_provider: string;
    personas_enabled: boolean;
    session_idle_timeout: string;
    session_max_lifetime: string;
    smtp_enabled: boolean;
    telegram_enabled: boolean;
    trusted_proxies_count: number;
    started_at: string;
    uptime_seconds: number;
  };
  stats: {
    principals_total: number;
    principals_active: number;
    principals_disabled: number;
    admins_count: number;
    groups_count: number;
    applications_total: number;
    applications_enabled: number;
    active_sessions_total: number;
    mfa_enrolled_users: number;
    signing_keys_active: number;
    signing_keys_verify_only: number;
    recent_errors_24h: number;
    recent_denied_24h: number;
  };
  concerns: Array<{
    severity: 'warning' | 'info' | 'error';
    code: string;
    title: string;
    detail: string;
  }>;
  recent_issues: Array<{
    id: string;
    occurred_at: string;
    event_type: string;
    outcome: string;
    reason_code?: string;
    subject_principal_id?: string;
    ip_addr: string;
  }>;
}

interface LockdownStatus {
  mode: 'normal' | 'freeze' | 'evacuate';
  reason: string;
  actor: string;
  source: string;
  engaged_at?: string;
  updated_at: string;
  boot_override_active: boolean;
  active_sessions: number;
  active_refresh_grants: number;
  active_kids: string[];
}

function formatUptime(sec: number): string {
  if (sec < 60) return `${sec}s`;
  const m = Math.floor(sec / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ${m % 60}m`;
  const d = Math.floor(h / 24);
  return `${d}d ${h % 24}h`;
}

export function AdminPage() {
  const navigate = useNavigate();
  const [currentAdminId, setCurrentAdminId] = useState('');
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [principals, setPrincipals] = useState<Principal[]>([]);
  const [groups, setGroups] = useState<GroupRow[]>([]);
  const [apps, setApps] = useState<AppRow[]>([]);
  const [keys, setKeys] = useState<KeyRow[]>([]);
  const [audit, setAudit] = useState<AuditRow[]>([]);
  const [auditSearch, setAuditSearch] = useState('');
  const [auditOutcome, setAuditOutcome] = useState<string>('');
  const [auditSubjectId, setAuditSubjectId] = useState<string>('');
  const [auditLimit, setAuditLimit] = useState<string>('100');
  const [auditSortBy, setAuditSortBy] = useState<string>('occurred_at');
  const [auditSortDir, setAuditSortDir] = useState<'asc' | 'desc'>('desc');
  const [presets, setPresets] = useState<PresetRow[]>([]);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [oneTimeSecret, setOneTimeSecret] = useState('');
  const [inviteURL, setInviteURL] = useState('');
  const [downloadingBackup, setDownloadingBackup] = useState(false);
  const [sendingTestAlert, setSendingTestAlert] = useState(false);
  const [reauthOpen, setReauthOpen] = useState(false);
  const [reauthPassword, setReauthPassword] = useState('');
  const [reauthTOTP, setReauthTOTP] = useState('');
  const [reauthError, setReauthError] = useState('');
  const [reauthLoading, setReauthLoading] = useState(false);

  // Create Principal form state
  const [newKind, setNewKind] = useState<'human' | 'service'>('human');
  const [newUsername, setNewUsername] = useState('');
  const [newDisplayName, setNewDisplayName] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newIsAdmin, setNewIsAdmin] = useState(false);

  // Create form states
  const [groupSlug, setGroupSlug] = useState('');
  const [groupName, setGroupName] = useState('');
  const [appSlug, setAppSlug] = useState('');
  const [appName, setAppName] = useState('');
  const [appPreset, setAppPreset] = useState('custom');
  const [appMode, setAppMode] = useState('oidc');
  const [appRedirect, setAppRedirect] = useState('');
  const [appLaunch, setAppLaunch] = useState('');
  const [appIcon, setAppIcon] = useState('');

  // Edit User modal state
  const [editingUser, setEditingUser] = useState<Principal | null>(null);
  const [editUsername, setEditUsername] = useState('');
  const [editDisplayName, setEditDisplayName] = useState('');
  const [editEmail, setEditEmail] = useState('');
  const [editIsAdmin, setEditIsAdmin] = useState(false);

  // Group Members modal state
  const [managingGroup, setManagingGroup] = useState<GroupRow | null>(null);
  const [groupMembers, setGroupMembers] = useState<Principal[]>([]);
  const [selectedPrincipalId, setSelectedPrincipalId] = useState<string | null>(null);

  // Edit Application modal state
  const [editingApp, setEditingApp] = useState<AppRow | null>(null);
  const [editAppSlug, setEditAppSlug] = useState('');
  const [editAppName, setEditAppName] = useState('');
  const [editAppCategory, setEditAppCategory] = useState('');
  const [editAppIcon, setEditAppIcon] = useState('');
  const [editAppLaunch, setEditAppLaunch] = useState('');
  const [editAppPortal, setEditAppPortal] = useState(true);
  const [editAppEnabled, setEditAppEnabled] = useState(true);
  const [editAppPolicy, setEditAppPolicy] = useState('standard');
  const [editAppMaxAge, setEditAppMaxAge] = useState<string | number>('');
  const [editAppRedirectURIs, setEditAppRedirectURIs] = useState('');
  const [editAppPostLogoutURIs, setEditAppPostLogoutURIs] = useState('');
  const [editAppRequirePKCE, setEditAppRequirePKCE] = useState(true);
  const [editAppSigningAlg, setEditAppSigningAlg] = useState('EdDSA');

  // Application Grants modal state
  const [grantApp, setGrantApp] = useState<AppRow | null>(null);
  const [appGrants, setAppGrants] = useState<GrantRow[]>([]);
  const [grantTargetType, setGrantTargetType] = useState<'group' | 'principal'>('group');
  const [grantTargetId, setGrantTargetId] = useState<string | null>(null);
  const [grantRoles, setGrantRoles] = useState('');
  const [exportingAudit, setExportingAudit] = useState(false);
  const [purgeAuditOpen, setPurgeAuditOpen] = useState(false);
  const [purgingAudit, setPurgingAudit] = useState(false);

  // Emergency Lockdown (Deadbolt Mode) state
  const [lockdown, setLockdown] = useState<LockdownStatus | null>(null);
  const [lockdownModal, setLockdownModal] = useState<'freeze' | 'evacuate' | 'lift' | null>(null);
  const [lockdownReason, setLockdownReason] = useState('');
  const [lockdownRevokeSessions, setLockdownRevokeSessions] = useState(false);
  const [lockdownConfirmText, setLockdownConfirmText] = useState('');
  const [lockdownBusy, setLockdownBusy] = useState(false);

  useEffect(() => {
    void loadAll();
  }, []);

  async function loadAll() {
    setError('');
    try {
      const s = await fetchSession();
      if (!s.authenticated || !s.principal?.is_system_admin) {
        setError('Administrator privileges required.');
        return;
      }
      setCurrentAdminId(s.principal.id);
      const [ov, p, g, a, k, au, pr, ld] = await Promise.all([
        apiRequest<OverviewData>('/api/v1/admin/overview'),
        apiRequest<Principal[]>('/api/v1/admin/principals'),
        apiRequest<GroupRow[]>('/api/v1/admin/groups'),
        apiRequest<AppRow[]>('/api/v1/admin/applications'),
        apiRequest<KeyRow[]>('/api/v1/admin/keys'),
        apiRequest<AuditRow[]>(
          `/api/v1/admin/audit?limit=${encodeURIComponent(auditLimit)}&sort_by=${encodeURIComponent(auditSortBy)}&sort_dir=${encodeURIComponent(auditSortDir)}` +
            (auditOutcome ? `&outcome=${encodeURIComponent(auditOutcome)}` : '') +
            (auditSubjectId ? `&subject_id=${encodeURIComponent(auditSubjectId)}` : '') +
            (auditSearch.trim() ? `&q=${encodeURIComponent(auditSearch.trim())}` : ''),
        ),
        apiRequest<PresetRow[]>('/api/v1/admin/presets'),
        apiRequest<LockdownStatus>('/api/v1/admin/lockdown'),
      ]);
      setOverview(ov);
      setPrincipals(p || []);
      setGroups(g || []);
      setApps(a || []);
      setKeys(k || []);
      setAudit(au || []);
      setPresets(pr || []);
      setLockdown(ld);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load admin console');
    }
  }

  async function onSubmitLockdown() {
    if (!lockdownModal) return;
    setError('');
    setNotice('');
    setLockdownBusy(true);
    try {
      if (lockdownModal === 'freeze') {
        await apiRequest('/api/v1/admin/lockdown/freeze', {
          method: 'POST',
          body: JSON.stringify({
            reason: lockdownReason.trim(),
            revoke_sessions: lockdownRevokeSessions,
          }),
        });
        setNotice('Emergency Lockdown Level 1 (Auth Freeze) engaged.');
        if (lockdownRevokeSessions) {
          navigate('/login', { replace: true });
          return;
        }
      } else if (lockdownModal === 'evacuate') {
        await apiRequest('/api/v1/admin/lockdown/evacuate', {
          method: 'POST',
          body: JSON.stringify({
            reason: lockdownReason.trim(),
            confirm: lockdownConfirmText.trim(),
          }),
        });
        setLockdownModal(null);
        navigate('/login', { replace: true });
        return;
      } else {
        await apiRequest('/api/v1/admin/lockdown/lift', {
          method: 'POST',
          body: JSON.stringify({
            reason: lockdownReason.trim(),
          }),
        });
        setNotice('Emergency Lockdown lifted — normal operation restored.');
      }
      setLockdownModal(null);
      setLockdownReason('');
      setLockdownRevokeSessions(false);
      setLockdownConfirmText('');
      await loadAll();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'admin_mfa_step_up_required') {
        setLockdownModal(null);
        setReauthOpen(true);
        setReauthError(err.message);
        return;
      }
      setError(err instanceof ApiError ? err.message : 'Lockdown transition failed');
    } finally {
      setLockdownBusy(false);
    }
  }

  async function onCreatePrincipal(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      await apiRequest('/api/v1/admin/principals', {
        method: 'POST',
        body: JSON.stringify({
          kind: newKind,
          username: newUsername.trim(),
          display_name: newDisplayName.trim(),
          email: newEmail.trim(),
          password: newKind === 'service' ? '' : newPassword,
          is_system_admin: newKind === 'human' ? newIsAdmin : false,
        }),
      });
      setNewUsername('');
      setNewDisplayName('');
      setNewEmail('');
      setNewPassword('');
      setNewIsAdmin(false);
      setNotice(`Created ${newKind} principal.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create principal');
    }
  }

  async function onPasskeyReauth() {
    setReauthError('');
    setReauthLoading(true);
    try {
      const begin = await apiRequest<{ publicKey: Record<string, unknown> }>(
        '/api/v1/account/reauth/webauthn/begin',
        { method: 'POST' },
      );
      const pk = begin.publicKey as unknown as {
        challenge: string;
        allowCredentials?: Array<{ id: string; type: PublicKeyCredentialType }>;
        rpId?: string;
        userVerification?: UserVerificationRequirement;
      };
      const assertion = (await navigator.credentials.get({
        publicKey: {
          ...pk,
          challenge: base64urlToBytes(pk.challenge),
          allowCredentials: pk.allowCredentials?.map((c) => ({
            ...c,
            id: base64urlToBytes(c.id),
          })),
        },
      })) as PublicKeyCredential | null;
      if (!assertion) return;
      const resp = assertion.response as AuthenticatorAssertionResponse;
      await apiRequest('/api/v1/account/reauth/webauthn/finish', {
        method: 'POST',
        body: JSON.stringify({
          id: assertion.id,
          rawId: bytesToBase64url(assertion.rawId),
          type: assertion.type,
          authenticatorAttachment: assertion.authenticatorAttachment || undefined,
          clientExtensionResults:
            typeof assertion.getClientExtensionResults === 'function'
              ? assertion.getClientExtensionResults()
              : {},
          response: {
            authenticatorData: bytesToBase64url(resp.authenticatorData),
            clientDataJSON: bytesToBase64url(resp.clientDataJSON),
            signature: bytesToBase64url(resp.signature),
            userHandle: resp.userHandle ? bytesToBase64url(resp.userHandle) : undefined,
          },
        }),
      });
      setReauthOpen(false);
      setError('');
      await loadAll();
    } catch (err) {
      setReauthError(err instanceof Error ? err.message : 'Passkey verification failed');
    } finally {
      setReauthLoading(false);
    }
  }

  async function onSubmitReauth(e: React.FormEvent) {
    e.preventDefault();
    setReauthError('');
    setReauthLoading(true);
    try {
      await apiRequest('/api/v1/account/reauth', {
        method: 'POST',
        body: JSON.stringify({
          password: reauthPassword,
          totp_code: reauthTOTP,
        }),
      });
      setReauthOpen(false);
      setReauthPassword('');
      setReauthTOTP('');
      setError('');
      await loadAll();
    } catch (err) {
      setReauthError(err instanceof ApiError ? err.message : 'Verification failed');
    } finally {
      setReauthLoading(false);
    }
  }

  async function onDownloadBackup() {
    setError('');
    setNotice('');
    setDownloadingBackup(true);
    try {
      const csrf = await ensureCSRF();
      const res = await fetch('/api/v1/admin/backup', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'X-LockPin-CSRF': csrf },
      });
      if (!res.ok) {
        let msg = `Backup failed (${res.status})`;
        try {
          const data = (await res.json()) as { error?: string };
          if (data.error) msg = data.error;
        } catch {
          // ignore
        }
        throw new Error(msg);
      }
      const disp = res.headers.get('content-disposition') || '';
      const match = disp.match(/filename="([^"]+)"/);
      const filename = match ? match[1] : 'lockpin-backup.ddb';
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setNotice(`Backup downloaded (${filename}).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to download backup');
    } finally {
      setDownloadingBackup(false);
    }
  }

  async function onSendTestAlert() {
    setError('');
    setNotice('');
    setSendingTestAlert(true);
    try {
      await apiRequest('/api/v1/admin/notifications/test', { method: 'POST' });
      setNotice('Test Telegram alert sent.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to send test alert');
    } finally {
      setSendingTestAlert(false);
    }
  }

  async function loadAudit(overrides?: {
    q?: string;
    outcome?: string;
    subject_id?: string;
    limit?: string;
    sort_by?: string;
    sort_dir?: 'asc' | 'desc';
  }) {
    const params = new URLSearchParams();
    const qVal = (overrides?.q ?? auditSearch).trim();
    const outcomeVal = overrides?.outcome ?? auditOutcome;
    const subjectVal = overrides?.subject_id ?? auditSubjectId;
    const limitVal = overrides?.limit ?? auditLimit;
    const sortByVal = overrides?.sort_by ?? auditSortBy;
    const sortDirVal = overrides?.sort_dir ?? auditSortDir;
    if (qVal) params.set('q', qVal);
    if (outcomeVal) params.set('outcome', outcomeVal);
    if (subjectVal) params.set('subject_id', subjectVal);
    if (limitVal) params.set('limit', limitVal);
    if (sortByVal) params.set('sort_by', sortByVal);
    if (sortDirVal) params.set('sort_dir', sortDirVal);
    try {
      const au = await apiRequest<AuditRow[]>(`/api/v1/admin/audit?${params.toString()}`);
      setAudit(au || []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load audit log');
    }
  }

  async function onExportAudit() {
    setError('');
    setNotice('');
    setExportingAudit(true);
    try {
      const res = await fetch('/api/v1/admin/audit/export', {
        method: 'GET',
        credentials: 'same-origin',
      });
      if (!res.ok) {
        let msg = `Export failed (${res.status})`;
        let code = '';
        try {
          const data = (await res.json()) as { error?: string; code?: string };
          if (data.error) msg = data.error;
          if (data.code) code = data.code;
        } catch {
          // ignore
        }
        if (code === 'admin_mfa_step_up_required') {
          setReauthOpen(true);
        }
        setError(msg);
        return;
      }
      const disp = res.headers.get('content-disposition') || '';
      const match = disp.match(/filename="([^"]+)"/);
      const filename = match ? match[1] : 'lockpin-audit.json';
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setNotice(`Audit log exported (${filename}).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to export audit log');
    } finally {
      setExportingAudit(false);
    }
  }

  async function onPurgeAudit() {
    setError('');
    setNotice('');
    setPurgingAudit(true);
    try {
      const res = await apiRequest<{ deleted: number }>('/api/v1/admin/audit', {
        method: 'DELETE',
      });
      setPurgeAuditOpen(false);
      await loadAll();
      setNotice(`Purged ${res.deleted} audit log entr${res.deleted === 1 ? 'y' : 'ies'}.`);
    } catch (err) {
      if (err instanceof ApiError && err.code === 'admin_mfa_step_up_required') {
        setPurgeAuditOpen(false);
        setReauthOpen(true);
      }
      setError(err instanceof ApiError ? err.message : 'Failed to purge audit log');
    } finally {
      setPurgingAudit(false);
    }
  }

  function toggleAuditSort(column: string) {
    const nextDir: 'asc' | 'desc' =
      auditSortBy === column ? (auditSortDir === 'asc' ? 'desc' : 'asc') : column === 'occurred_at' ? 'desc' : 'asc';
    setAuditSortBy(column);
    setAuditSortDir(nextDir);
    void loadAudit({ sort_by: column, sort_dir: nextDir });
  }

  function renderAuditSortHeader(label: string, column: string) {
    const active = auditSortBy === column;
    return (
      <Table.Th>
        <Anchor
          component="button"
          type="button"
          size="sm"
          fw={600}
          c={active ? undefined : 'dimmed'}
          onClick={() => toggleAuditSort(column)}
        >
          {label} {active ? (auditSortDir === 'asc' ? '↑' : '↓') : ''}
        </Anchor>
      </Table.Th>
    );
  }

  async function onCreateInvite() {
    setError('');
    try {
      const res = await apiRequest<{ enroll_url: string }>('/api/v1/admin/invitations', {
        method: 'POST',
        body: JSON.stringify({ ttl_hours: 24 }),
      });
      setInviteURL(res.enroll_url);
      setNotice('Single-use invitation link created (valid 24h).');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create invitation');
    }
  }

  function openEditUser(p: Principal) {
    setEditingUser(p);
    setEditUsername(p.username);
    setEditDisplayName(p.display_name);
    setEditEmail(p.email || '');
    setEditIsAdmin(p.is_system_admin);
    setError('');
  }

  async function onSaveUser(e: React.FormEvent) {
    e.preventDefault();
    if (!editingUser) return;
    setError('');
    try {
      await apiRequest(`/api/v1/admin/principals/${editingUser.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          username: editUsername,
          display_name: editDisplayName,
          email: editEmail,
          is_system_admin: editIsAdmin,
        }),
      });
      setEditingUser(null);
      setNotice(`Updated user ${editUsername}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update user');
    }
  }

  async function onToggleUserStatus(p: Principal) {
    setError('');
    try {
      const action = p.status === 'active' ? 'disable' : 'enable';
      await apiRequest(`/api/v1/admin/principals/${p.id}/${action}`, { method: 'POST' });
      setNotice(`${p.username} ${action === 'disable' ? 'disabled' : 'enabled'}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to change user status');
    }
  }

  async function onCreateGroup(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    try {
      await apiRequest('/api/v1/admin/groups', {
        method: 'POST',
        body: JSON.stringify({ slug: groupSlug, display_name: groupName || groupSlug }),
      });
      setGroupSlug('');
      setGroupName('');
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create group');
    }
  }

  async function openGroupMembers(g: GroupRow) {
    setManagingGroup(g);
    setSelectedPrincipalId(null);
    setError('');
    try {
      const members = await apiRequest<Principal[]>(`/api/v1/admin/groups/${g.id}/members`);
      setGroupMembers(members || []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load group members');
    }
  }

  async function onAddGroupMember() {
    if (!managingGroup || !selectedPrincipalId) return;
    setError('');
    try {
      await apiRequest(`/api/v1/admin/groups/${managingGroup.id}/members`, {
        method: 'POST',
        body: JSON.stringify({ principal_id: selectedPrincipalId }),
      });
      setSelectedPrincipalId(null);
      const members = await apiRequest<Principal[]>(`/api/v1/admin/groups/${managingGroup.id}/members`);
      setGroupMembers(members || []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to add member');
    }
  }

  async function onRemoveGroupMember(principalId: string) {
    if (!managingGroup) return;
    setError('');
    try {
      await apiRequest(`/api/v1/admin/groups/${managingGroup.id}/members/${principalId}`, {
        method: 'DELETE',
      });
      const members = await apiRequest<Principal[]>(`/api/v1/admin/groups/${managingGroup.id}/members`);
      setGroupMembers(members || []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to remove member');
    }
  }

  async function onDeleteGroup(g: GroupRow) {
    setError('');
    try {
      await apiRequest(`/api/v1/admin/groups/${g.id}`, { method: 'DELETE' });
      setNotice(`Deleted group ${g.slug}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to delete group');
    }
  }

  async function onCreateApp(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setOneTimeSecret('');
    try {
      const res = await apiRequest<{ client_secret?: string }>('/api/v1/admin/applications', {
        method: 'POST',
        body: JSON.stringify({
          slug: appSlug,
          display_name: appName || appSlug,
          mode: appMode,
          preset: appPreset,
          icon: appIcon,
          launch_url: appLaunch,
          redirect_uris: appRedirect ? [appRedirect] : [],
          show_in_portal: true,
          enabled: true,
        }),
      });
      if (res.client_secret) {
        setOneTimeSecret(res.client_secret);
      }
      setAppSlug('');
      setAppName('');
      setAppRedirect('');
      setAppLaunch('');
      setAppIcon('');
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create application');
    }
  }

  function openEditApp(a: AppRow) {
    setEditingApp(a);
    setEditAppSlug(a.slug);
    setEditAppName(a.display_name);
    setEditAppCategory(a.category || '');
    setEditAppIcon(a.icon || '');
    setEditAppLaunch(a.launch_url || '');
    setEditAppPortal(a.show_in_portal);
    setEditAppEnabled(a.enabled);
    setEditAppPolicy(a.assurance_policy || 'standard');
    setEditAppMaxAge(a.max_auth_age_seconds ?? '');
    setEditAppRedirectURIs((a.oidc?.redirect_uris || []).join('\n'));
    setEditAppPostLogoutURIs((a.oidc?.post_logout_redirect_uris || []).join('\n'));
    setEditAppRequirePKCE(a.oidc?.require_pkce ?? true);
    setEditAppSigningAlg(a.oidc?.signing_alg || 'EdDSA');
    setError('');
  }

  async function onSaveApp(e: React.FormEvent) {
    e.preventDefault();
    if (!editingApp) return;
    setError('');
    const parseLines = (raw: string) =>
      raw
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
    const maxAgeNum = typeof editAppMaxAge === 'number' ? editAppMaxAge : Number(editAppMaxAge);
    const body: Record<string, unknown> = {
      slug: editAppSlug,
      display_name: editAppName,
      category: editAppCategory,
      icon: editAppIcon,
      launch_url: editAppLaunch,
      show_in_portal: editAppPortal,
      enabled: editAppEnabled,
      assurance_policy: editAppPolicy,
      clear_max_auth_age: editAppMaxAge === '' || Number.isNaN(maxAgeNum) || maxAgeNum <= 0,
    };
    if (editAppMaxAge !== '' && !Number.isNaN(maxAgeNum) && maxAgeNum > 0) {
      body.max_auth_age_seconds = maxAgeNum;
    }
    if (editingApp.mode === 'oidc') {
      body.redirect_uris = parseLines(editAppRedirectURIs);
      body.post_logout_redirect_uris = parseLines(editAppPostLogoutURIs);
      body.require_pkce = editAppRequirePKCE;
      body.signing_alg = editAppSigningAlg;
    }
    try {
      await apiRequest(`/api/v1/admin/applications/${editingApp.id}`, {
        method: 'PUT',
        body: JSON.stringify(body),
      });
      setEditingApp(null);
      setNotice(`Updated application ${editAppName}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update application');
    }
  }

  async function onRotateAppSecret() {
    if (!editingApp) return;
    setError('');
    try {
      const res = await apiRequest<{ client_secret: string }>(
        `/api/v1/admin/applications/${editingApp.id}/rotate-secret`,
        { method: 'POST' },
      );
      setOneTimeSecret(res.client_secret);
      setNotice(`Rotated OIDC client secret for ${editingApp.display_name}. Copy it now.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to rotate client secret');
    }
  }

  async function onDeleteApp(a: AppRow) {
    setError('');
    try {
      await apiRequest(`/api/v1/admin/applications/${a.id}`, { method: 'DELETE' });
      setNotice(`Deleted application ${a.display_name}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to delete application');
    }
  }

  async function openAppGrants(a: AppRow) {
    setGrantApp(a);
    setGrantTargetId(null);
    setGrantRoles('');
    setError('');
    try {
      const rows = await apiRequest<GrantRow[]>(`/api/v1/admin/applications/${a.id}/grants`);
      setAppGrants(rows || []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load grants');
    }
  }

  async function onAddGrant(e: React.FormEvent) {
    e.preventDefault();
    if (!grantApp || !grantTargetId) return;
    setError('');
    const roles = grantRoles
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const body: Record<string, unknown> = { app_roles: roles };
    if (grantTargetType === 'group') {
      body.group_id = grantTargetId;
    } else {
      body.principal_id = grantTargetId;
    }
    try {
      await apiRequest(`/api/v1/admin/applications/${grantApp.id}/grants`, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      setGrantTargetId(null);
      setGrantRoles('');
      const rows = await apiRequest<GrantRow[]>(`/api/v1/admin/applications/${grantApp.id}/grants`);
      setAppGrants(rows || []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to add grant');
    }
  }

  async function onDeleteGrant(grantId: string) {
    if (!grantApp) return;
    setError('');
    try {
      await apiRequest(`/api/v1/admin/applications/${grantApp.id}/grants/${grantId}`, {
        method: 'DELETE',
      });
      const rows = await apiRequest<GrantRow[]>(`/api/v1/admin/applications/${grantApp.id}/grants`);
      setAppGrants(rows || []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to remove grant');
    }
  }

  async function onRotateKey(alg: 'RS256' | 'EdDSA' | 'ES256') {
    await apiRequest('/api/v1/admin/keys/rotate', {
      method: 'POST',
      body: JSON.stringify({ alg }),
    });
    setNotice(`Rotated active ${alg} signing key.`);
    await loadAll();
  }

  const groupLabelById = Object.fromEntries(groups.map((g) => [g.id, g.slug]));
  const userLabelById = Object.fromEntries(principals.map((p) => [p.id, p.username]));
  const memberIds = new Set(groupMembers.map((m) => m.id));

  return (
    <AppShell header={{ height: 60 }} padding="md">
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Group gap="sm">
            <LockPinLogo variant="icon" height={38} />
            <Badge color="cobalt">Admin</Badge>
          </Group>
          <Group gap="xs">
            <Button
              variant="subtle"
              size="xs"
              leftSection={<IconShieldCheck size={14} />}
              onClick={() => navigate('/about')}
            >
              Security &amp; Trust
            </Button>
            <Button
              variant="default"
              size="xs"
              leftSection={<IconArrowLeft size={14} />}
              onClick={() => navigate('/account')}
            >
              Back to portal
            </Button>
          </Group>
        </Group>
      </AppShell.Header>

      <AppShell.Main>
        <Container size="xl">
          <Stack gap="md">
            {lockdown && lockdown.mode !== 'normal' && (
              <Alert
                color="red"
                variant="filled"
                icon={<IconLock size={18} />}
                title={`Emergency Lockdown Active (${lockdown.mode === 'evacuate' ? 'LEVEL 2: EVACUATE' : 'LEVEL 1: AUTH FREEZE'})`}
              >
                <Group justify="space-between" align="center" wrap="wrap" gap="sm">
                  <Text size="sm">
                    {lockdown.reason || 'Authentication endpoints are halted.'}
                    {lockdown.actor ? ` · Engaged by ${lockdown.actor}` : ''}
                  </Text>
                  <Button
                    size="xs"
                    variant="white"
                    color="red"
                    onClick={() => {
                      setLockdownReason('');
                      setLockdownConfirmText('');
                      setLockdownRevokeSessions(false);
                      setLockdownModal('lift');
                    }}
                  >
                    Lift Lockdown
                  </Button>
                </Group>
              </Alert>
            )}
            {error && (
              <Alert color="red" role="alert" withCloseButton onClose={() => setError('')}>
                <Stack gap="xs">
                  <Text size="sm">{error}</Text>
                  {(error.toLowerCase().includes('mfa') ||
                    error.toLowerCase().includes('recent') ||
                    error.toLowerCase().includes('user verification')) && (
                    <Group gap="xs">
                      <Button size="compact-xs" variant="filled" onClick={() => setReauthOpen(true)}>
                        Verify now
                      </Button>
                      <Button size="compact-xs" variant="light" onClick={() => navigate('/account/security')}>
                        Open Account Security
                      </Button>
                      <Button size="compact-xs" variant="default" onClick={() => navigate('/login')}>
                        Sign in again
                      </Button>
                    </Group>
                  )}
                </Stack>
              </Alert>
            )}
            <Modal opened={reauthOpen} onClose={() => setReauthOpen(false)} title="Verify identity for Admin access">
              <form onSubmit={(e) => void onSubmitReauth(e)}>
                <Stack gap="sm">
                  <Text size="sm" c="dimmed">
                    Confirm your password and/or TOTP code to satisfy the administrator MFA freshness policy.
                  </Text>
                  {reauthError && (
                    <Alert color="red" variant="light">{reauthError}</Alert>
                  )}
                  <PasswordInput
                    label="Password"
                    placeholder="Enter password (optional if verifying with TOTP after passkey)"
                    value={reauthPassword}
                    onChange={(e) => setReauthPassword(e.currentTarget.value)}
                  />
                  <TextInput
                    label="TOTP code"
                    placeholder="123456 (optional after passkey sign-in)"
                    value={reauthTOTP}
                    onChange={(e) => setReauthTOTP(e.currentTarget.value)}
                  />
                  <Group justify="space-between">
                    <Button variant="light" loading={reauthLoading} onClick={() => void onPasskeyReauth()}>
                      Verify with Passkey
                    </Button>
                    <Group>
                      <Button variant="default" onClick={() => setReauthOpen(false)}>Cancel</Button>
                      <Button type="submit" loading={reauthLoading}>Verify &amp; continue</Button>
                    </Group>
                  </Group>
                </Stack>
              </form>
            </Modal>
            {notice && (
              <Alert color="green" withCloseButton onClose={() => setNotice('')}>
                {notice}
              </Alert>
            )}
            {inviteURL && (
              <Alert
                color="blue"
                title="Enrollment Link (copy now)"
                withCloseButton
                onClose={() => setInviteURL('')}
              >
                <Code block>{inviteURL}</Code>
              </Alert>
            )}
            {oneTimeSecret && (
              <Alert
                color="yellow"
                title="OIDC Client Secret (shown once — never re-displayed)"
                withCloseButton
                onClose={() => setOneTimeSecret('')}
              >
                <Code block>{oneTimeSecret}</Code>
              </Alert>
            )}

            <Tabs defaultValue="overview">
              <Tabs.List>
                <Tabs.Tab value="overview" leftSection={<IconLayoutDashboard size={15} />}>
                  Overview
                </Tabs.Tab>
                <Tabs.Tab value="principals">Principals &amp; Invites</Tabs.Tab>
                <Tabs.Tab value="groups">Groups</Tabs.Tab>
                <Tabs.Tab value="apps">Applications</Tabs.Tab>
                <Tabs.Tab value="keys">Signing Keys</Tabs.Tab>
                <Tabs.Tab value="audit">Audit Log</Tabs.Tab>
              </Tabs.List>

              <Tabs.Panel value="overview" pt="md">
                {overview && (
                  <Stack gap="md">
                    {overview.concerns.length === 0 ? (
                      <Alert color="green" title="System Healthy">
                        No configuration, MFA, signing key, or recent error concerns detected.
                      </Alert>
                    ) : (
                      <Stack gap="xs">
                        {overview.concerns.map((c) => (
                          <Alert
                            key={c.code}
                            color={c.severity === 'warning' || c.severity === 'error' ? 'yellow' : 'blue'}
                            icon={
                              c.severity === 'warning' || c.severity === 'error' ? (
                                <IconAlertTriangle size={16} />
                              ) : (
                                <IconInfoCircle size={16} />
                              )
                            }
                            title={c.title}
                          >
                            {c.detail}
                          </Alert>
                        ))}
                      </Stack>
                    )}

                    <Card withBorder radius="md" p="md">
                      <Stack gap="sm">
                        <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
                          <Stack gap={2}>
                            <Group gap="xs">
                              <IconLock size={18} />
                              <Title order={5}>Emergency Lockdown (Deadbolt Mode)</Title>
                              <Badge
                                color={
                                  lockdown?.mode === 'evacuate'
                                    ? 'red'
                                    : lockdown?.mode === 'freeze'
                                      ? 'orange'
                                      : 'teal'
                                }
                                variant="light"
                              >
                                {lockdown?.mode === 'evacuate'
                                  ? 'EVACUATE (LEVEL 2)'
                                  : lockdown?.mode === 'freeze'
                                    ? 'FREEZE (LEVEL 1)'
                                    : 'NORMAL'}
                              </Badge>
                            </Group>
                            <Text size="xs" c="dimmed">
                              Halt new authentications (Level 1) or wipe all sessions, revoke all
                              refresh tokens, and rotate signing keys (Level 2). Requires fresh
                              step-up verification (&lt;= 5 min).
                            </Text>
                          </Stack>
                          <Group gap="xs">
                            {lockdown?.mode === 'freeze' && (
                              <Button
                                size="xs"
                                color="teal"
                                variant="light"
                                onClick={() => {
                                  setLockdownReason('');
                                  setLockdownConfirmText('');
                                  setLockdownRevokeSessions(false);
                                  setLockdownModal('lift');
                                }}
                              >
                                Lift Lockdown
                              </Button>
                            )}
                            <Button
                              size="xs"
                              color="orange"
                              variant="light"
                              disabled={lockdown?.mode === 'freeze'}
                              onClick={() => {
                                setLockdownReason('');
                                setLockdownConfirmText('');
                                setLockdownRevokeSessions(false);
                                setLockdownModal('freeze');
                              }}
                            >
                              Level 1: Auth Freeze
                            </Button>
                            <Button
                              size="xs"
                              color="red"
                              onClick={() => {
                                setLockdownReason('');
                                setLockdownConfirmText('');
                                setLockdownRevokeSessions(false);
                                setLockdownModal('evacuate');
                              }}
                            >
                              Level 2: Hard Evacuation
                            </Button>
                          </Group>
                        </Group>
                        {lockdown && (
                          <Group gap="md" wrap="wrap">
                            <Text size="xs" c="dimmed">
                              Active sessions: <strong>{lockdown.active_sessions}</strong>
                            </Text>
                            <Text size="xs" c="dimmed">
                              Active refresh grants: <strong>{lockdown.active_refresh_grants}</strong>
                            </Text>
                            {lockdown.boot_override_active && (
                              <Badge color="orange" variant="outline" size="xs">
                                LOCKPIN_EMERGENCY_LIFT_ON_BOOT active — unset after recovery
                              </Badge>
                            )}
                          </Group>
                        )}
                      </Stack>
                    </Card>

                    <SimpleGrid cols={{ base: 2, sm: 3, lg: 6 }} spacing="md">
                      <Paper withBorder p="md" radius="md">
                        <Text size="xs" c="dimmed" tt="uppercase" fw={600}>Principals</Text>
                        <Title order={2} mt={4}>{overview.stats.principals_active}</Title>
                        <Text size="xs" c="dimmed">
                          {overview.stats.principals_total} total · {overview.stats.admins_count} admin(s)
                        </Text>
                      </Paper>
                      <Paper withBorder p="md" radius="md">
                        <Text size="xs" c="dimmed" tt="uppercase" fw={600}>Active Sessions</Text>
                        <Title order={2} mt={4}>{overview.stats.active_sessions_total}</Title>
                        <Text size="xs" c="dimmed">across all users</Text>
                      </Paper>
                      <Paper withBorder p="md" radius="md">
                        <Text size="xs" c="dimmed" tt="uppercase" fw={600}>Applications</Text>
                        <Title order={2} mt={4}>{overview.stats.applications_enabled}</Title>
                        <Text size="xs" c="dimmed">
                          {overview.stats.applications_total} total · {overview.stats.groups_count} group(s)
                        </Text>
                      </Paper>
                      <Paper withBorder p="md" radius="md">
                        <Text size="xs" c="dimmed" tt="uppercase" fw={600}>MFA Enrolled</Text>
                        <Title order={2} mt={4}>{overview.stats.mfa_enrolled_users}</Title>
                        <Text size="xs" c="dimmed">of {overview.stats.principals_total} principal(s)</Text>
                      </Paper>
                      <Paper withBorder p="md" radius="md">
                        <Text size="xs" c="dimmed" tt="uppercase" fw={600}>Signing Keys</Text>
                        <Title order={2} mt={4}>{overview.stats.signing_keys_active}</Title>
                        <Text size="xs" c="dimmed">
                          active · {overview.stats.signing_keys_verify_only} verify-only
                        </Text>
                      </Paper>
                      <Paper withBorder p="md" radius="md">
                        <Text size="xs" c="dimmed" tt="uppercase" fw={600}>Issues (24h)</Text>
                        <Title
                          order={2}
                          mt={4}
                          c={overview.stats.recent_errors_24h + overview.stats.recent_denied_24h > 0 ? 'orange' : undefined}
                        >
                          {overview.stats.recent_errors_24h + overview.stats.recent_denied_24h}
                        </Title>
                        <Text size="xs" c="dimmed">
                          {overview.stats.recent_errors_24h} err · {overview.stats.recent_denied_24h} denied
                        </Text>
                      </Paper>
                    </SimpleGrid>

                    <Card withBorder p="lg">
                      <Stack gap="sm">
                        <Group justify="space-between">
                          <Title order={5}>System Status</Title>
                          <Group gap="xs">
                            {overview.system.storage_provider === 'decentdb' && (
                              <Button
                                size="xs"
                                variant="light"
                                color="cobalt"
                                leftSection={<IconDownload size={14} />}
                                loading={downloadingBackup}
                                onClick={() => void onDownloadBackup()}
                              >
                                Download Backup
                              </Button>
                            )}
                            <Button size="xs" variant="light" leftSection={<IconRefresh size={14} />} onClick={() => void loadAll()}>
                              Refresh
                            </Button>
                          </Group>
                        </Group>
                        <Table withRowBorders={false} verticalSpacing={6}>
                          <Table.Tbody>
                            <Table.Tr>
                              <Table.Td c="dimmed" w={200}>Issuer</Table.Td>
                              <Table.Td>
                                <Group gap="xs">
                                  <Code>{overview.system.issuer}</Code>
                                  <Badge size="xs" color={overview.system.is_https ? 'green' : 'yellow'}>
                                    {overview.system.is_https ? 'HTTPS' : 'Dev HTTP'}
                                  </Badge>
                                </Group>
                              </Table.Td>
                            </Table.Tr>
                            <Table.Tr>
                              <Table.Td c="dimmed">Storage Provider</Table.Td>
                              <Table.Td><Badge variant="light">{overview.system.storage_provider}</Badge></Table.Td>
                            </Table.Tr>
                            <Table.Tr>
                              <Table.Td c="dimmed">Session Timeouts</Table.Td>
                              <Table.Td>
                                Idle {overview.system.session_idle_timeout} · Max {overview.system.session_max_lifetime}
                              </Table.Td>
                            </Table.Tr>
                            <Table.Tr>
                              <Table.Td c="dimmed">Trusted Proxies</Table.Td>
                              <Table.Td>{overview.system.trusted_proxies_count} CIDR(s)</Table.Td>
                            </Table.Tr>
                            <Table.Tr>
                              <Table.Td c="dimmed">SMTP Outbox</Table.Td>
                              <Table.Td>{overview.system.smtp_enabled ? 'Enabled' : 'Disabled'}</Table.Td>
                            </Table.Tr>
                            <Table.Tr>
                              <Table.Td c="dimmed">Telegram Alerts</Table.Td>
                              <Table.Td>
                                <Group gap="xs">
                                  <Badge size="xs" color={overview.system.telegram_enabled ? 'green' : 'gray'}>
                                    {overview.system.telegram_enabled ? 'Enabled' : 'Disabled'}
                                  </Badge>
                                  {overview.system.telegram_enabled && (
                                    <Button
                                      size="compact-xs"
                                      variant="light"
                                      loading={sendingTestAlert}
                                      onClick={() => void onSendTestAlert()}
                                    >
                                      Send Test Alert
                                    </Button>
                                  )}
                                </Group>
                              </Table.Td>
                            </Table.Tr>
                            <Table.Tr>
                              <Table.Td c="dimmed">Uptime</Table.Td>
                              <Table.Td>{formatUptime(overview.system.uptime_seconds)}</Table.Td>
                            </Table.Tr>
                          </Table.Tbody>
                        </Table>
                      </Stack>
                    </Card>

                    <Card withBorder p="lg">
                      <Stack gap="sm">
                        <Title order={5}>Recent Errors &amp; Denied Events</Title>
                        {overview.recent_issues.length === 0 ? (
                          <Text size="sm" c="dimmed">No error or denied events recorded.</Text>
                        ) : (
                          <Table>
                            <Table.Thead>
                              <Table.Tr>
                                <Table.Th>Time</Table.Th>
                                <Table.Th>Event</Table.Th>
                                <Table.Th>Outcome</Table.Th>
                                <Table.Th>Reason</Table.Th>
                                <Table.Th>Subject</Table.Th>
                                <Table.Th>IP</Table.Th>
                              </Table.Tr>
                            </Table.Thead>
                            <Table.Tbody>
                              {overview.recent_issues.map((ev) => (
                                <Table.Tr key={ev.id}>
                                  <Table.Td>{new Date(ev.occurred_at).toLocaleString()}</Table.Td>
                                  <Table.Td><Code>{ev.event_type}</Code></Table.Td>
                                  <Table.Td>
                                    <Badge color={ev.outcome === 'error' ? 'red' : 'orange'}>{ev.outcome}</Badge>
                                  </Table.Td>
                                  <Table.Td>{ev.reason_code || '—'}</Table.Td>
                                  <Table.Td>
                                    {ev.subject_principal_id ? (
                                      <Anchor component={Link} to={`/admin/principals/${ev.subject_principal_id}`} size="xs">
                                        View user
                                      </Anchor>
                                    ) : (
                                      '—'
                                    )}
                                  </Table.Td>
                                  <Table.Td>{ev.ip_addr || '—'}</Table.Td>
                                </Table.Tr>
                              ))}
                            </Table.Tbody>
                          </Table>
                        )}
                      </Stack>
                    </Card>
                  </Stack>
                )}
              </Tabs.Panel>

              <Tabs.Panel value="principals" pt="md">
                <Stack gap="md">
                  <Card withBorder p="lg">
                    <form onSubmit={(e) => void onCreatePrincipal(e)}>
                      <Stack gap="sm">
                        <Title order={5}>Create Principal</Title>
                        <Group grow>
                          <Select
                            label="Kind"
                            data={[
                              { value: 'human', label: 'Human user' },
                              { value: 'service', label: 'Service account (client_credentials)' },
                            ]}
                            value={newKind}
                            onChange={(v) => setNewKind((v as 'human' | 'service') || 'human')}
                          />
                          <TextInput
                            label="Username / Client ID"
                            placeholder={newKind === 'service' ? 'svc-my-app' : 'jdoe'}
                            value={newUsername}
                            onChange={(e) => setNewUsername(e.currentTarget.value)}
                            required
                          />
                          <TextInput
                            label="Display Name"
                            value={newDisplayName}
                            onChange={(e) => setNewDisplayName(e.currentTarget.value)}
                            required
                          />
                        </Group>
                        <Group grow>
                          <TextInput
                            label="Email"
                            value={newEmail}
                            onChange={(e) => setNewEmail(e.currentTarget.value)}
                          />
                          {newKind === 'human' && (
                            <PasswordInput
                              label="Initial Password (optional)"
                              value={newPassword}
                              onChange={(e) => setNewPassword(e.currentTarget.value)}
                            />
                          )}
                        </Group>
                        {newKind === 'human' && (
                          <Switch
                            label="System Administrator"
                            checked={newIsAdmin}
                            onChange={(e) => setNewIsAdmin(e.currentTarget.checked)}
                          />
                        )}
                        <Button type="submit" w="fit-content">
                          Create principal
                        </Button>
                      </Stack>
                    </form>
                  </Card>
                  <Card withBorder p="lg">
                  <Stack gap="sm">
                    <Group justify="space-between">
                      <Title order={5}>Principals</Title>
                      <Button size="xs" onClick={onCreateInvite}>
                        Create invitation link
                      </Button>
                    </Group>
                    <Table>
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th>Username</Table.Th>
                          <Table.Th>Display Name</Table.Th>
                          <Table.Th>Kind</Table.Th>
                          <Table.Th>Email</Table.Th>
                          <Table.Th>Status</Table.Th>
                          <Table.Th>Role</Table.Th>
                          <Table.Th>Actions</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {principals.map((p) => (
                          <Table.Tr key={p.id}>
                            <Table.Td>
                              <Anchor component={Link} to={`/admin/principals/${p.id}`} fw={500}>
                                {p.username}
                              </Anchor>
                            </Table.Td>
                            <Table.Td>{p.display_name}</Table.Td>
                            <Table.Td>{p.kind}</Table.Td>
                            <Table.Td>{p.email || '—'}</Table.Td>
                            <Table.Td>
                              <Badge color={p.status === 'active' ? 'green' : 'red'}>{p.status}</Badge>
                            </Table.Td>
                            <Table.Td>{p.is_system_admin ? 'System Admin' : 'User'}</Table.Td>
                            <Table.Td>
                              <Group gap="xs">
                                <Button
                                  size="xs"
                                  variant="light"
                                  leftSection={<IconEye size={14} />}
                                  onClick={() => navigate(`/admin/principals/${p.id}`)}
                                >
                                  View
                                </Button>
                                <Button
                                  size="xs"
                                  variant="light"
                                  leftSection={<IconEdit size={14} />}
                                  onClick={() => openEditUser(p)}
                                >
                                  Edit
                                </Button>
                                <Button
                                  size="xs"
                                  variant="subtle"
                                  color={p.status === 'active' ? 'red' : 'green'}
                                  disabled={p.id === currentAdminId && p.status === 'active'}
                                  onClick={() => onToggleUserStatus(p)}
                                >
                                  {p.status === 'active' ? 'Disable' : 'Enable'}
                                </Button>
                              </Group>
                            </Table.Td>
                          </Table.Tr>
                        ))}
                      </Table.Tbody>
                    </Table>
                  </Stack>
                </Card>
                </Stack>
              </Tabs.Panel>

              <Tabs.Panel value="groups" pt="md">
                <Stack gap="md">
                  <Card withBorder p="lg">
                    <form onSubmit={onCreateGroup}>
                      <Group align="flex-end">
                        <TextInput
                          label="Slug"
                          placeholder="proxmox-admins"
                          required
                          value={groupSlug}
                          onChange={(e) => setGroupSlug(e.currentTarget.value)}
                        />
                        <TextInput
                          label="Display name"
                          placeholder="Proxmox Admins"
                          value={groupName}
                          onChange={(e) => setGroupName(e.currentTarget.value)}
                        />
                        <Button type="submit">Create group</Button>
                      </Group>
                    </form>
                  </Card>
                  <Card withBorder p="lg">
                    <Table>
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th>Slug</Table.Th>
                          <Table.Th>Display Name</Table.Th>
                          <Table.Th>Actions</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {groups.map((g) => (
                          <Table.Tr key={g.id}>
                            <Table.Td>
                              <Code>{g.slug}</Code>
                            </Table.Td>
                            <Table.Td>{g.display_name}</Table.Td>
                            <Table.Td>
                              <Group gap="xs">
                                <Button
                                  size="xs"
                                  variant="light"
                                  leftSection={<IconUsers size={14} />}
                                  onClick={() => openGroupMembers(g)}
                                >
                                  Members
                                </Button>
                                <Button
                                  size="xs"
                                  variant="subtle"
                                  color="red"
                                  leftSection={<IconTrash size={14} />}
                                  onClick={() => onDeleteGroup(g)}
                                >
                                  Delete
                                </Button>
                              </Group>
                            </Table.Td>
                          </Table.Tr>
                        ))}
                      </Table.Tbody>
                    </Table>
                  </Card>
                </Stack>
              </Tabs.Panel>

              <Tabs.Panel value="apps" pt="md">
                <Stack gap="md">
                  <Card withBorder p="lg">
                    <form onSubmit={onCreateApp}>
                      <Stack gap="sm">
                        <Title order={5}>Add Application</Title>
                        <Group grow>
                          <TextInput
                            label="Slug"
                            required
                            value={appSlug}
                            onChange={(e) => setAppSlug(e.currentTarget.value)}
                          />
                          <TextInput
                            label="Display Name"
                            required
                            value={appName}
                            onChange={(e) => setAppName(e.currentTarget.value)}
                          />
                          <Select
                            label="Mode"
                            data={[
                              { value: 'oidc', label: 'OIDC Client' },
                              { value: 'forward_auth', label: 'Forward Auth' },
                              { value: 'bookmark', label: 'Bookmark Tile' },
                            ]}
                            value={appMode}
                            onChange={(v) => setAppMode(v || 'oidc')}
                          />
                          <Select
                            label="Preset"
                            data={presets.map((p) => ({ value: p.id, label: p.name }))}
                            value={appPreset}
                            onChange={(v) => setAppPreset(v || 'custom')}
                          />
                        </Group>
                        {(() => {
                          const selected = presets.find((p) => p.id === appPreset);
                          if (!selected || (!selected.description && (!selected.setup_notes || selected.setup_notes.length === 0))) {
                            return null;
                          }
                          return (
                            <Alert color="blue" variant="light" title={selected.name} icon={<IconInfoCircle size={16} />}>
                              <Stack gap={4}>
                                {selected.description && <Text size="xs">{selected.description}</Text>}
                                {selected.setup_notes?.map((note) => (
                                  <Text key={note} size="xs" c="dimmed">
                                    • {note}
                                  </Text>
                                ))}
                              </Stack>
                            </Alert>
                          );
                        })()}
                        <Group grow>
                          <TextInput
                            label="Launch URL"
                            placeholder="https://pve.lab.example.com"
                            value={appLaunch}
                            onChange={(e) => setAppLaunch(e.currentTarget.value)}
                          />
                          <TextInput
                            label="Branding Image URL"
                            placeholder="https://example.com/logo.png"
                            value={appIcon}
                            onChange={(e) => setAppIcon(e.currentTarget.value)}
                          />
                          {appMode === 'oidc' && (
                            <TextInput
                              label="Redirect URI (exact match)"
                              placeholder="https://pve.lab.example.com/"
                              value={appRedirect}
                              onChange={(e) => setAppRedirect(e.currentTarget.value)}
                            />
                          )}
                        </Group>
                        <Button type="submit" w="fit-content">
                          Create application
                        </Button>
                      </Stack>
                    </form>
                  </Card>
                  <Card withBorder p="lg">
                    <Table>
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th>Name</Table.Th>
                          <Table.Th>Slug</Table.Th>
                          <Table.Th>Mode</Table.Th>
                          <Table.Th>Preset</Table.Th>
                          <Table.Th>Policy</Table.Th>
                          <Table.Th>Status</Table.Th>
                          <Table.Th>Actions</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {apps.map((a) => (
                          <Table.Tr key={a.id}>
                            <Table.Td>{a.display_name}</Table.Td>
                            <Table.Td>
                              <Code>{a.slug}</Code>
                            </Table.Td>
                            <Table.Td>{a.mode}</Table.Td>
                            <Table.Td>{a.preset}</Table.Td>
                            <Table.Td>{a.assurance_policy}</Table.Td>
                            <Table.Td>
                              <Badge color={a.enabled ? 'green' : 'gray'}>
                                {a.enabled ? 'enabled' : 'disabled'}
                              </Badge>
                            </Table.Td>
                            <Table.Td>
                              <Group gap="xs">
                                <Button
                                  size="xs"
                                  variant="light"
                                  leftSection={<IconEdit size={14} />}
                                  onClick={() => openEditApp(a)}
                                >
                                  Edit
                                </Button>
                                <Button
                                  size="xs"
                                  variant="default"
                                  leftSection={<IconShieldCheck size={14} />}
                                  onClick={() => openAppGrants(a)}
                                >
                                  Grants
                                </Button>
                                <Button
                                  size="xs"
                                  variant="subtle"
                                  color="red"
                                  leftSection={<IconTrash size={14} />}
                                  onClick={() => onDeleteApp(a)}
                                >
                                  Delete
                                </Button>
                              </Group>
                            </Table.Td>
                          </Table.Tr>
                        ))}
                      </Table.Tbody>
                    </Table>
                  </Card>
                </Stack>
              </Tabs.Panel>

              <Tabs.Panel value="keys" pt="md">
                <Card withBorder p="lg">
                  <Stack gap="sm">
                    <Group justify="space-between">
                      <Title order={5}>OIDC Signing Keys</Title>
                      <Group>
                        <Button
                          size="xs"
                          leftSection={<IconKey size={14} />}
                          onClick={() => onRotateKey('EdDSA')}
                        >
                          Rotate EdDSA
                        </Button>
                        <Button
                          size="xs"
                          variant="light"
                          leftSection={<IconKey size={14} />}
                          onClick={() => onRotateKey('ES256')}
                        >
                          Rotate ES256
                        </Button>
                        <Button
                          size="xs"
                          variant="default"
                          leftSection={<IconKey size={14} />}
                          onClick={() => onRotateKey('RS256')}
                        >
                          Rotate RS256
                        </Button>
                      </Group>
                    </Group>
                    <Table>
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th>KID</Table.Th>
                          <Table.Th>Alg</Table.Th>
                          <Table.Th>Status</Table.Th>
                          <Table.Th>Created</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {keys.map((k) => (
                          <Table.Tr key={k.kid}>
                            <Table.Td>
                              <Code>{k.kid}</Code>
                            </Table.Td>
                            <Table.Td>{k.alg}</Table.Td>
                            <Table.Td>
                              <Badge color={k.status === 'active' ? 'green' : 'gray'}>
                                {k.status}
                              </Badge>
                            </Table.Td>
                            <Table.Td>{new Date(k.created_at).toLocaleString()}</Table.Td>
                          </Table.Tr>
                        ))}
                      </Table.Tbody>
                    </Table>
                  </Stack>
                </Card>
              </Tabs.Panel>

              <Tabs.Panel value="audit" pt="md">
                <Card withBorder p="lg">
                  <Stack gap="sm">
                    <Group justify="space-between" align="flex-end" wrap="wrap">
                      <Title order={5}>Audit Events ({audit.length})</Title>
                      <Group gap="xs">
                        <Button
                          size="xs"
                          variant="subtle"
                          onClick={() => {
                            setAuditSearch('');
                            setAuditOutcome('');
                            setAuditSubjectId('');
                            setAuditLimit('100');
                            setAuditSortBy('occurred_at');
                            setAuditSortDir('desc');
                            void loadAudit({
                              q: '',
                              outcome: '',
                              subject_id: '',
                              limit: '100',
                              sort_by: 'occurred_at',
                              sort_dir: 'desc',
                            });
                          }}
                        >
                          Clear
                        </Button>
                        <Button
                          size="xs"
                          variant="default"
                          leftSection={<IconRefresh size={14} />}
                          onClick={() => void loadAudit()}
                        >
                          Refresh
                        </Button>
                        <Button
                          size="xs"
                          variant="default"
                          leftSection={<IconDownload size={14} />}
                          loading={exportingAudit}
                          onClick={() => void onExportAudit()}
                        >
                          Export
                        </Button>
                        <Button
                          size="xs"
                          color="red"
                          variant="light"
                          leftSection={<IconTrash size={14} />}
                          onClick={() => setPurgeAuditOpen(true)}
                        >
                          Purge
                        </Button>
                      </Group>
                    </Group>

                    <Group grow align="flex-end" wrap="wrap">
                      <TextInput
                        label="Search"
                        placeholder="Event, reason, IP, or metadata..."
                        value={auditSearch}
                        onChange={(e) => {
                          const v = e.currentTarget.value;
                          setAuditSearch(v);
                          void loadAudit({ q: v });
                        }}
                      />
                      <Select
                        label="Outcome"
                        placeholder="All outcomes"
                        clearable
                        data={[
                          { value: 'success', label: 'success' },
                          { value: 'denied', label: 'denied' },
                          { value: 'error', label: 'error' },
                        ]}
                        value={auditOutcome || null}
                        onChange={(v) => {
                          const next = v || '';
                          setAuditOutcome(next);
                          void loadAudit({ outcome: next });
                        }}
                      />
                      <Select
                        label="User"
                        placeholder="All users"
                        clearable
                        searchable
                        data={principals.map((p) => ({
                          value: p.id,
                          label: `${p.username} (${p.display_name || p.username})`,
                        }))}
                        value={auditSubjectId || null}
                        onChange={(v) => {
                          const next = v || '';
                          setAuditSubjectId(next);
                          void loadAudit({ subject_id: next });
                        }}
                      />
                      <Select
                        label="Max rows"
                        maw={120}
                        data={['50', '100', '250', '500']}
                        value={auditLimit}
                        onChange={(v) => {
                          const next = v || '100';
                          setAuditLimit(next);
                          void loadAudit({ limit: next });
                        }}
                      />
                    </Group>

                    <Table>
                      <Table.Thead>
                        <Table.Tr>
                          {renderAuditSortHeader('Time', 'occurred_at')}
                          {renderAuditSortHeader('Event', 'event_type')}
                          {renderAuditSortHeader('Outcome', 'outcome')}
                          {renderAuditSortHeader('Reason', 'reason_code')}
                          <Table.Th>Subject</Table.Th>
                          {renderAuditSortHeader('IP', 'ip_addr')}
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {audit.length === 0 ? (
                          <Table.Tr>
                            <Table.Td colSpan={6}>
                              <Text size="sm" c="dimmed" ta="center" py="md">
                                No audit events match the current filters.
                              </Text>
                            </Table.Td>
                          </Table.Tr>
                        ) : (
                          audit.map((ev) => {
                            const subj = ev.subject_principal_id
                              ? principals.find((p) => p.id === ev.subject_principal_id)
                              : undefined;
                            return (
                              <Table.Tr key={ev.id}>
                                <Table.Td>{new Date(ev.occurred_at).toLocaleString()}</Table.Td>
                                <Table.Td>
                                  <Code>{ev.event_type}</Code>
                                </Table.Td>
                                <Table.Td>
                                  <Badge
                                    color={
                                      ev.outcome === 'success'
                                        ? 'green'
                                        : ev.outcome === 'denied'
                                          ? 'orange'
                                          : 'red'
                                    }
                                  >
                                    {ev.outcome}
                                  </Badge>
                                </Table.Td>
                                <Table.Td>{ev.reason_code || '—'}</Table.Td>
                                <Table.Td>
                                  {ev.subject_principal_id ? (
                                    <Anchor component={Link} to={`/admin/principals/${ev.subject_principal_id}`} size="xs">
                                      {subj ? subj.username : ev.subject_principal_id.slice(0, 8)}
                                    </Anchor>
                                  ) : (
                                    '—'
                                  )}
                                </Table.Td>
                                <Table.Td>{ev.ip_addr || '—'}</Table.Td>
                              </Table.Tr>
                            );
                          })
                        )}
                      </Table.Tbody>
                    </Table>
                  </Stack>
                </Card>
              </Tabs.Panel>
            </Tabs>
          </Stack>
        </Container>
      </AppShell.Main>

      {/* Edit User Modal */}
      <Modal
        opened={editingUser !== null}
        onClose={() => setEditingUser(null)}
        title={`Edit User: ${editingUser?.username || ''}`}
      >
        <form onSubmit={onSaveUser}>
          <Stack gap="sm">
            <TextInput
              label="Username"
              required
              value={editUsername}
              onChange={(e) => setEditUsername(e.currentTarget.value)}
            />
            <TextInput
              label="Display Name"
              required
              value={editDisplayName}
              onChange={(e) => setEditDisplayName(e.currentTarget.value)}
            />
            <TextInput
              label="Email"
              type="email"
              value={editEmail}
              onChange={(e) => setEditEmail(e.currentTarget.value)}
            />
            <Switch
              label="System Administrator"
              checked={editIsAdmin}
              disabled={editingUser?.id === currentAdminId}
              onChange={(e) => setEditIsAdmin(e.currentTarget.checked)}
            />
            <Group justify="flex-end" mt="xs">
              <Button variant="default" onClick={() => setEditingUser(null)}>
                Cancel
              </Button>
              <Button type="submit">Save changes</Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      {/* Group Members Modal */}
      <Modal
        opened={managingGroup !== null}
        onClose={() => setManagingGroup(null)}
        title={`Members of ${managingGroup?.display_name || managingGroup?.slug || ''}`}
        size="lg"
      >
        <Stack gap="md">
          <Group align="flex-end">
            <Select
              label="Add user to group"
              placeholder="Select user"
              searchable
              style={{ flex: 1 }}
              data={principals
                .filter((p) => !memberIds.has(p.id))
                .map((p) => ({ value: p.id, label: `${p.username} (${p.display_name})` }))}
              value={selectedPrincipalId}
              onChange={setSelectedPrincipalId}
            />
            <Button disabled={!selectedPrincipalId} onClick={onAddGroupMember}>
              Add member
            </Button>
          </Group>
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Username</Table.Th>
                <Table.Th>Display Name</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {groupMembers.length === 0 ? (
                <Table.Tr>
                  <Table.Td colSpan={3}>
                    <Text size="sm" c="dimmed">
                      No members in this group.
                    </Text>
                  </Table.Td>
                </Table.Tr>
              ) : (
                groupMembers.map((m) => (
                  <Table.Tr key={m.id}>
                    <Table.Td>{m.username}</Table.Td>
                    <Table.Td>{m.display_name}</Table.Td>
                    <Table.Td>
                      <Button
                        size="xs"
                        color="red"
                        variant="subtle"
                        onClick={() => onRemoveGroupMember(m.id)}
                      >
                        Remove
                      </Button>
                    </Table.Td>
                  </Table.Tr>
                ))
              )}
            </Table.Tbody>
          </Table>
        </Stack>
      </Modal>

      {/* Edit Application Modal */}
      <Modal
        opened={editingApp !== null}
        onClose={() => setEditingApp(null)}
        title={`Edit Application: ${editingApp?.display_name || ''}`}
        size="lg"
      >
        <form onSubmit={onSaveApp}>
          <Stack gap="sm">
            <Group grow>
              <TextInput
                label="Slug"
                required
                value={editAppSlug}
                onChange={(e) => setEditAppSlug(e.currentTarget.value)}
              />
              <TextInput
                label="Display Name"
                required
                value={editAppName}
                onChange={(e) => setEditAppName(e.currentTarget.value)}
              />
            </Group>
            <Group grow>
              <TextInput
                label="Category"
                value={editAppCategory}
                onChange={(e) => setEditAppCategory(e.currentTarget.value)}
              />
              <TextInput
                label="Launch URL"
                value={editAppLaunch}
                onChange={(e) => setEditAppLaunch(e.currentTarget.value)}
              />
            </Group>
            <Group align="flex-end">
              <TextInput
                label="Branding Image URL"
                placeholder="https://example.com/logo.png or /logo.svg"
                style={{ flex: 1 }}
                value={editAppIcon}
                onChange={(e) => setEditAppIcon(e.currentTarget.value)}
              />
              {editAppIcon.trim() !== '' && (
                <img
                  src={editAppIcon.trim()}
                  alt="Branding preview"
                  style={{ height: 36, maxWidth: 96, objectFit: 'contain', borderRadius: 4 }}
                />
              )}
            </Group>
            <Group grow>
              <Select
                label="Assurance Policy"
                data={[
                  { value: 'standard', label: 'Standard' },
                  { value: 'mfa_required', label: 'MFA Required' },
                  { value: 'passkey_required', label: 'Passkey Required' },
                ]}
                value={editAppPolicy}
                onChange={(v) => setEditAppPolicy(v || 'standard')}
              />
              <NumberInput
                label="Max Auth Age (seconds)"
                placeholder="Optional (e.g. 900)"
                min={0}
                value={editAppMaxAge}
                onChange={setEditAppMaxAge}
              />
            </Group>
            <Group>
              <Switch
                label="Show in portal"
                checked={editAppPortal}
                onChange={(e) => setEditAppPortal(e.currentTarget.checked)}
              />
              <Switch
                label="Enabled"
                checked={editAppEnabled}
                onChange={(e) => setEditAppEnabled(e.currentTarget.checked)}
              />
            </Group>

            {editingApp?.mode === 'oidc' && (
              <>
                <Divider label="OIDC Client Settings" />
                {editingApp.oidc?.client_id && (
                  <Text size="sm">
                    Client ID: <Code>{editingApp.oidc.client_id}</Code>
                  </Text>
                )}
                <Textarea
                  label="Redirect URIs (one exact URL per line)"
                  autosize
                  minRows={2}
                  value={editAppRedirectURIs}
                  onChange={(e) => setEditAppRedirectURIs(e.currentTarget.value)}
                />
                <Textarea
                  label="Post-Logout Redirect URIs (one exact URL per line)"
                  autosize
                  minRows={2}
                  value={editAppPostLogoutURIs}
                  onChange={(e) => setEditAppPostLogoutURIs(e.currentTarget.value)}
                />
                <Group grow align="flex-end">
                  <Select
                    label="Signing Algorithm"
                    data={[
                      { value: 'EdDSA', label: 'EdDSA' },
                      { value: 'ES256', label: 'ES256' },
                      { value: 'RS256', label: 'RS256' },
                    ]}
                    value={editAppSigningAlg}
                    onChange={(v) => setEditAppSigningAlg(v || 'EdDSA')}
                  />
                  <Switch
                    label="Require S256 PKCE"
                    checked={editAppRequirePKCE}
                    onChange={(e) => setEditAppRequirePKCE(e.currentTarget.checked)}
                  />
                </Group>
                {editingApp.oidc?.client_type === 'confidential' && (
                  <Button
                    variant="outline"
                    color="orange"
                    leftSection={<IconKey size={14} />}
                    w="fit-content"
                    onClick={onRotateAppSecret}
                  >
                    Rotate client secret
                  </Button>
                )}
              </>
            )}

            {editingApp?.mode === 'forward_auth' && (
              <>
                <Divider label="Caddy forward_auth Snippet" />
                <Code block>
                  {`forward_auth ${window.location.host} {\n    uri /auth/forward?app=${editAppSlug}\n    copy_headers X-LockPin-Sub X-LockPin-User X-LockPin-Email X-LockPin-Groups\n}`}
                </Code>
              </>
            )}

            <Group justify="flex-end" mt="xs">
              <Button variant="default" onClick={() => setEditingApp(null)}>
                Cancel
              </Button>
              <Button type="submit">Save application</Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      {/* Application Grants Modal */}
      <Modal
        opened={grantApp !== null}
        onClose={() => setGrantApp(null)}
        title={`Access Grants: ${grantApp?.display_name || ''}`}
        size="lg"
      >
        <Stack gap="md">
          <form onSubmit={onAddGrant}>
            <Stack gap="xs">
              <Group grow align="flex-end">
                <Select
                  label="Assign to"
                  data={[
                    { value: 'group', label: 'Group' },
                    { value: 'principal', label: 'User' },
                  ]}
                  value={grantTargetType}
                  onChange={(v) => {
                    setGrantTargetType((v as 'group' | 'principal') || 'group');
                    setGrantTargetId(null);
                  }}
                />
                <Select
                  label={grantTargetType === 'group' ? 'Group' : 'User'}
                  placeholder={`Select ${grantTargetType}`}
                  searchable
                  data={
                    grantTargetType === 'group'
                      ? groups.map((g) => ({ value: g.id, label: g.slug }))
                      : principals.map((p) => ({ value: p.id, label: p.username }))
                  }
                  value={grantTargetId}
                  onChange={setGrantTargetId}
                />
              </Group>
              <Group align="flex-end">
                <TextInput
                  label="App roles (comma-separated, optional)"
                  placeholder="Administrator, Viewer"
                  style={{ flex: 1 }}
                  value={grantRoles}
                  onChange={(e) => setGrantRoles(e.currentTarget.value)}
                />
                <Button type="submit" disabled={!grantTargetId}>
                  Add grant
                </Button>
              </Group>
            </Stack>
          </form>

          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Target</Table.Th>
                <Table.Th>Roles</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {appGrants.length === 0 ? (
                <Table.Tr>
                  <Table.Td colSpan={3}>
                    <Text size="sm" c="dimmed">
                      No grants assigned (deny-by-default).
                    </Text>
                  </Table.Td>
                </Table.Tr>
              ) : (
                appGrants.map((gr) => (
                  <Table.Tr key={gr.id}>
                    <Table.Td>
                      {gr.group_id ? (
                        <Group gap="xs">
                          <Badge size="xs" variant="light">
                            group
                          </Badge>
                          <Code>{groupLabelById[gr.group_id] || gr.group_id}</Code>
                        </Group>
                      ) : (
                        <Group gap="xs">
                          <Badge size="xs" variant="outline">
                            user
                          </Badge>
                          <Code>{userLabelById[gr.principal_id || ''] || gr.principal_id}</Code>
                        </Group>
                      )}
                    </Table.Td>
                    <Table.Td>
                      {(gr.app_roles || []).length === 0 ? (
                        <Text size="xs" c="dimmed">
                          —
                        </Text>
                      ) : (
                        <Group gap={4}>
                          {gr.app_roles.map((r) => (
                            <Badge key={r} size="xs" color="cobalt">
                              {r}
                            </Badge>
                          ))}
                        </Group>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Button
                        size="xs"
                        color="red"
                        variant="subtle"
                        onClick={() => onDeleteGrant(gr.id)}
                      >
                        Remove
                      </Button>
                    </Table.Td>
                  </Table.Tr>
                ))
              )}
            </Table.Tbody>
          </Table>
        </Stack>
      </Modal>

      {/* Emergency Lockdown (Deadbolt Mode) Confirmation Modal */}
      <Modal
        opened={lockdownModal !== null}
        onClose={() => setLockdownModal(null)}
        title={
          lockdownModal === 'evacuate'
            ? 'Emergency Lockdown — Level 2: Hard Evacuation'
            : lockdownModal === 'freeze'
              ? 'Emergency Lockdown — Level 1: Auth Freeze'
              : 'Lift Emergency Lockdown'
        }
        size="md"
        centered
      >
        <Stack gap="md">
          <Alert
            color={lockdownModal === 'evacuate' ? 'red' : lockdownModal === 'freeze' ? 'orange' : 'teal'}
            icon={<IconAlertTriangle size={16} />}
            title={
              lockdownModal === 'evacuate'
                ? 'Destructive action — your admin session will be terminated'
                : lockdownModal === 'freeze'
                  ? 'Halts all new logins, authorizations, tokens, and forward-auth'
                  : 'Restores normal authentication traffic'
            }
          >
            {lockdownModal === 'evacuate'
              ? 'Immediately revokes every browser session and refresh token family, purges pending auth codes/challenges, rotates signing keys, and removes pre-incident keys from JWKS. Web recovery is disabled — you must lift evacuation via the CLI escape hatch.'
              : lockdownModal === 'freeze'
                ? 'Blocks /login, /authorize, /token, /userinfo, and /auth/forward with neutral 503 responses. Existing valid admin sessions remain able to lift freeze unless you revoke sessions below.'
                : 'Transitions auth_lockdown_mode back to normal so /login, /authorize, and /token resume immediately.'}
          </Alert>

          <Paper withBorder p="sm" radius="md">
            <Stack gap={4}>
              <Text size="xs" fw={600} tt="uppercase" c="dimmed">
                Out-of-Band CLI Escape Hatch (Save Before Confirming)
              </Text>
              <Code block>lockpin lockdown lift --reason &quot;Incident resolved&quot;</Code>
            </Stack>
          </Paper>

          <TextInput
            label="Incident / Change Reason"
            placeholder={
              lockdownModal === 'lift' ? 'Incident resolved' : 'Describe why lockdown is being engaged'
            }
            value={lockdownReason}
            onChange={(e) => setLockdownReason(e.currentTarget.value)}
          />

          {lockdownModal === 'freeze' && (
            <Checkbox
              label="Revoke active sessions & refresh tokens"
              description="Optional: also terminate all existing sessions and refresh token families (including yours)."
              checked={lockdownRevokeSessions}
              onChange={(e) => setLockdownRevokeSessions(e.currentTarget.checked)}
            />
          )}

          {lockdownModal === 'evacuate' && (
            <TextInput
              label='Type "EVACUATE" to confirm'
              placeholder="EVACUATE"
              value={lockdownConfirmText}
              onChange={(e) => setLockdownConfirmText(e.currentTarget.value)}
              required
            />
          )}

          <Group justify="flex-end">
            <Button variant="default" onClick={() => setLockdownModal(null)}>
              Cancel
            </Button>
            <Button
              color={lockdownModal === 'evacuate' ? 'red' : lockdownModal === 'freeze' ? 'orange' : 'teal'}
              loading={lockdownBusy}
              disabled={lockdownModal === 'evacuate' && lockdownConfirmText.trim() !== 'EVACUATE'}
              onClick={() => void onSubmitLockdown()}
            >
              {lockdownModal === 'evacuate'
                ? 'Execute Hard Evacuation'
                : lockdownModal === 'freeze'
                  ? 'Engage Auth Freeze'
                  : 'Lift Lockdown'}
            </Button>
          </Group>
        </Stack>
      </Modal>

      {/* Purge Audit Log Confirmation Modal */}
      <Modal
        opened={purgeAuditOpen}
        onClose={() => setPurgeAuditOpen(false)}
        title="Purge Audit Log"
      >
        <Stack gap="md">
          <Alert icon={<IconAlertTriangle size={16} />} color="red" title="Permanent action">
            This will permanently delete all audit log entries. This action cannot be undone.
            Consider exporting a copy first.
          </Alert>
          <Group justify="flex-end">
            <Button variant="default" onClick={() => setPurgeAuditOpen(false)}>
              Cancel
            </Button>
            <Button
              color="red"
              loading={purgingAudit}
              onClick={() => void onPurgeAudit()}
            >
              Purge All Logs
            </Button>
          </Group>
        </Stack>
      </Modal>
    </AppShell>
  );
}
