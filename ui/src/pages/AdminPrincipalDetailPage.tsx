import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  AppShell,
  Badge,
  Button,
  Card,
  Center,
  Code,
  Container,
  Group,
  Image,
  Loader,
  Modal,
  Paper,
  SimpleGrid,
  Stack,
  Table,
  Text,
  Title,
} from '@mantine/core';
import {
  IconArrowLeft,
  IconKey,
  IconLogout2,
  IconShieldCheck,
  IconTrash,
  IconUsers,
} from '@tabler/icons-react';
import { useNavigate, useParams } from 'react-router-dom';
import { ApiError, apiRequest, fetchSession } from '../api';
import { LockPinLogo } from '../components/LockPinLogo';

interface PrincipalDetail {
  principal: {
    id: string;
    kind: string;
    username: string;
    display_name: string;
    email: string;
    email_verified: boolean;
    status: string;
    is_system_admin: boolean;
    created_at: string;
    updated_at: string;
    disabled_at?: string | null;
  };
  identities: {
    id: string;
    provider: string;
    external_subject: string;
    linked_at: string;
  }[];
  groups: {
    id: string;
    slug: string;
    display_name: string;
  }[];
  grants: {
    id: string;
    application_id: string;
    application_slug: string;
    application_name: string;
    application_mode: string;
    application_icon?: string;
    application_enabled: boolean;
    source: 'direct' | 'group';
    group_id?: string;
    group_slug?: string;
    group_name?: string;
    app_roles: string[];
  }[];
  security: {
    has_password: boolean;
    password_updated_at?: string | null;
    totp_enabled: boolean;
    totp_verified_at?: string | null;
    passkeys: {
      id: string;
      name: string;
      created_at: string;
      last_used_at?: string | null;
      backup_state: boolean;
    }[];
    recovery_codes_remaining: number;
  };
  sessions: {
    id: string;
    ip_addr: string;
    user_agent: string;
    amr: string[];
    last_seen_at: string;
    expires_at: string;
    last_password_at?: string | null;
    last_mfa_at?: string | null;
    last_webauthn_at?: string | null;
    is_current: boolean;
  }[];
  recent_audit: {
    id: string;
    occurred_at: string;
    event_type: string;
    outcome: string;
    ip_addr: string;
    reason_code?: string;
  }[];
  stats: {
    active_sessions_count: number;
    last_seen_at?: string | null;
    groups_count: number;
    grants_count: number;
    authorized_apps_count: number;
    passkeys_count: number;
    recovery_codes_remaining: number;
    recent_audit_count: number;
  };
}

function fmtDate(val?: string | null): string {
  if (!val) return '—';
  const d = new Date(val);
  return Number.isNaN(d.getTime()) ? val : d.toLocaleString();
}

export function AdminPrincipalDetailPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const [detail, setDetail] = useState<PrincipalDetail | null>(null);
  const [currentAdminId, setCurrentAdminId] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [confirmRevokeAll, setConfirmRevokeAll] = useState(false);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    if (!id) return;
    setLoading(true);
    try {
      const s = await fetchSession();
      if (!s.authenticated) {
        navigate('/login', { replace: true });
        return;
      }
      if (!s.principal?.is_system_admin) {
        navigate('/account', { replace: true });
        return;
      }
      setCurrentAdminId(s.principal.id);
      const data = await apiRequest<PrincipalDetail>(`/api/v1/admin/principals/${id}`);
      setDetail(data);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Failed to load principal profile');
    } finally {
      setLoading(false);
    }
  }, [id, navigate]);

  useEffect(() => {
    void load();
  }, [load]);

  async function onToggleStatus() {
    if (!detail) return;
    const p = detail.principal;
    const action = p.status === 'active' ? 'disable' : 'enable';
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await apiRequest(`/api/v1/admin/principals/${p.id}/${action}`, { method: 'POST' });
      setNotice(`Account ${action}d.`);
      await load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : `Failed to ${action} account`);
    } finally {
      setBusy(false);
    }
  }

  async function onRevokeAllSessions() {
    if (!detail) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const res = await apiRequest<{ revoked_count: number; self_revoked: boolean }>(
        `/api/v1/admin/principals/${detail.principal.id}/sessions/revoke-all`,
        { method: 'POST' },
      );
      setConfirmRevokeAll(false);
      if (res.self_revoked) {
        navigate('/login', { replace: true });
        return;
      }
      setNotice(`Invalidated ${res.revoked_count} active session(s).`);
      await load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Failed to invalidate sessions');
    } finally {
      setBusy(false);
    }
  }

  async function onRevokeOneSession(sessionId: string) {
    if (!detail) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const res = await apiRequest<{ revoked: boolean; self_revoked: boolean }>(
        `/api/v1/admin/principals/${detail.principal.id}/sessions/${sessionId}`,
        { method: 'DELETE' },
      );
      if (res.self_revoked) {
        navigate('/login', { replace: true });
        return;
      }
      setNotice('Session revoked.');
      await load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Failed to revoke session');
    } finally {
      setBusy(false);
    }
  }

  async function onRevokeDirectGrant(applicationId: string, grantId: string) {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await apiRequest(`/api/v1/admin/applications/${applicationId}/grants/${grantId}`, {
        method: 'DELETE',
      });
      setNotice('Direct grant removed.');
      await load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Failed to remove grant');
    } finally {
      setBusy(false);
    }
  }

  const p = detail?.principal;
  const stats = detail?.stats;

  return (
    <AppShell header={{ height: 60 }} padding="md">
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Group gap="sm">
            <LockPinLogo variant="icon" height={38} />
            <Badge color="cobalt">Admin</Badge>
          </Group>
          <Button
            variant="default"
            size="xs"
            leftSection={<IconArrowLeft size={14} />}
            onClick={() => navigate('/admin')}
          >
            Back to Admin
          </Button>
        </Group>
      </AppShell.Header>

      <AppShell.Main>
        <Container size="xl">
          <Stack gap="md">
            {error && (
              <Alert color="red" role="alert" withCloseButton onClose={() => setError('')}>
                {error}
              </Alert>
            )}
            {notice && (
              <Alert color="green" withCloseButton onClose={() => setNotice('')}>
                {notice}
              </Alert>
            )}

            {loading && !detail ? (
              <Center py="xl">
                <Loader aria-label="Loading profile" />
              </Center>
            ) : !detail || !p || !stats ? (
              <Card withBorder p="lg">
                <Text c="dimmed">Principal not found.</Text>
              </Card>
            ) : (
              <>
                <Card withBorder p="lg">
                  <Group justify="space-between" align="flex-start" wrap="wrap" gap="md">
                    <Stack gap={4}>
                      <Group gap="sm">
                        <Title order={3}>{p.display_name || p.username}</Title>
                        <Badge color={p.status === 'active' ? 'green' : 'red'}>{p.status}</Badge>
                        <Badge color={p.is_system_admin ? 'cobalt' : 'gray'} variant="light">
                          {p.is_system_admin ? 'System Admin' : 'User'}
                        </Badge>
                        <Badge variant="outline">{p.kind}</Badge>
                      </Group>
                      <Text size="sm" c="dimmed">
                        @{p.username} · {p.email || 'no email'}
                        {p.email && (
                          <>
                            {' '}
                            <Badge size="xs" color={p.email_verified ? 'green' : 'yellow'} variant="light">
                              {p.email_verified ? 'Verified' : 'Unverified'}
                            </Badge>
                          </>
                        )}
                      </Text>
                      <Text size="xs" c="dimmed">
                        ID: <Code>{p.id}</Code>
                      </Text>
                    </Stack>

                    <Group gap="xs">
                      <Button
                        variant="light"
                        color={p.status === 'active' ? 'orange' : 'green'}
                        disabled={busy || (p.id === currentAdminId && p.status === 'active')}
                        onClick={onToggleStatus}
                      >
                        {p.status === 'active' ? 'Disable Account' : 'Enable Account'}
                      </Button>
                      <Button
                        color="red"
                        leftSection={<IconLogout2 size={16} />}
                        disabled={busy || stats.active_sessions_count === 0}
                        onClick={() => setConfirmRevokeAll(true)}
                      >
                        Invalidate All Sessions
                      </Button>
                    </Group>
                  </Group>
                </Card>

                <SimpleGrid cols={{ base: 1, sm: 2, md: 5 }} spacing="md">
                  <Paper withBorder p="md" radius="md">
                    <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                      Active Sessions
                    </Text>
                    <Title order={2} mt={4}>
                      {stats.active_sessions_count}
                    </Title>
                    <Text size="xs" c="dimmed" mt={4}>
                      Last seen: {fmtDate(stats.last_seen_at)}
                    </Text>
                  </Paper>

                  <Paper withBorder p="md" radius="md">
                    <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                      Authorized Apps
                    </Text>
                    <Title order={2} mt={4}>
                      {stats.authorized_apps_count}
                    </Title>
                    <Text size="xs" c="dimmed" mt={4}>
                      {stats.grants_count} total grant(s)
                    </Text>
                  </Paper>

                  <Paper withBorder p="md" radius="md">
                    <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                      Groups
                    </Text>
                    <Title order={2} mt={4}>
                      {stats.groups_count}
                    </Title>
                    <Text size="xs" c="dimmed" mt={4}>
                      Flat memberships
                    </Text>
                  </Paper>

                  <Paper withBorder p="md" radius="md">
                    <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                      Security Factors
                    </Text>
                    <Group gap={6} mt={8} wrap="wrap">
                      <Badge size="xs" color={detail.security.has_password ? 'green' : 'gray'}>
                        Password
                      </Badge>
                      <Badge size="xs" color={detail.security.totp_enabled ? 'green' : 'gray'}>
                        TOTP
                      </Badge>
                      <Badge size="xs" color={stats.passkeys_count > 0 ? 'green' : 'gray'}>
                        {stats.passkeys_count} Passkey(s)
                      </Badge>
                    </Group>
                    <Text size="xs" c="dimmed" mt={6}>
                      {stats.recovery_codes_remaining} recovery code(s) left
                    </Text>
                  </Paper>

                  <Paper withBorder p="md" radius="md">
                    <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                      Recent Events
                    </Text>
                    <Title order={2} mt={4}>
                      {stats.recent_audit_count}
                    </Title>
                    <Text size="xs" c="dimmed" mt={4}>
                      Latest 25 audit rows
                    </Text>
                  </Paper>
                </SimpleGrid>

                <SimpleGrid cols={{ base: 1, lg: 2 }} spacing="md">
                  <Card withBorder p="lg">
                    <Stack gap="sm">
                      <Group gap="xs">
                        <IconShieldCheck size={18} />
                        <Title order={5}>Profile &amp; Credentials</Title>
                      </Group>
                      <Table withRowBorders={false} verticalSpacing={6}>
                        <Table.Tbody>
                          <Table.Tr>
                            <Table.Td c="dimmed" w={160}>Created</Table.Td>
                            <Table.Td>{fmtDate(p.created_at)}</Table.Td>
                          </Table.Tr>
                          <Table.Tr>
                            <Table.Td c="dimmed">Updated</Table.Td>
                            <Table.Td>{fmtDate(p.updated_at)}</Table.Td>
                          </Table.Tr>
                          {p.disabled_at && (
                            <Table.Tr>
                              <Table.Td c="dimmed">Disabled</Table.Td>
                              <Table.Td>{fmtDate(p.disabled_at)}</Table.Td>
                            </Table.Tr>
                          )}
                          <Table.Tr>
                            <Table.Td c="dimmed">Password Updated</Table.Td>
                            <Table.Td>
                              {detail.security.has_password
                                ? fmtDate(detail.security.password_updated_at)
                                : 'Not set'}
                            </Table.Td>
                          </Table.Tr>
                          <Table.Tr>
                            <Table.Td c="dimmed">TOTP MFA</Table.Td>
                            <Table.Td>
                              {detail.security.totp_enabled
                                ? `Enabled (${fmtDate(detail.security.totp_verified_at)})`
                                : 'Disabled'}
                            </Table.Td>
                          </Table.Tr>
                          <Table.Tr>
                            <Table.Td c="dimmed">Recovery Codes</Table.Td>
                            <Table.Td>{detail.security.recovery_codes_remaining} unused</Table.Td>
                          </Table.Tr>
                        </Table.Tbody>
                      </Table>

                      <Title order={6} mt="xs">Linked Identities</Title>
                      {detail.identities.length === 0 ? (
                        <Text size="sm" c="dimmed">No linked identities.</Text>
                      ) : (
                        <Table>
                          <Table.Thead>
                            <Table.Tr>
                              <Table.Th>Provider</Table.Th>
                              <Table.Th>Subject</Table.Th>
                              <Table.Th>Linked</Table.Th>
                            </Table.Tr>
                          </Table.Thead>
                          <Table.Tbody>
                            {detail.identities.map((ident) => (
                              <Table.Tr key={ident.id}>
                                <Table.Td><Badge variant="light">{ident.provider}</Badge></Table.Td>
                                <Table.Td><Code>{ident.external_subject}</Code></Table.Td>
                                <Table.Td>{fmtDate(ident.linked_at)}</Table.Td>
                              </Table.Tr>
                            ))}
                          </Table.Tbody>
                        </Table>
                      )}

                      <Title order={6} mt="xs">Passkeys / Security Keys</Title>
                      {detail.security.passkeys.length === 0 ? (
                        <Text size="sm" c="dimmed">No passkeys registered.</Text>
                      ) : (
                        <Table>
                          <Table.Thead>
                            <Table.Tr>
                              <Table.Th>Name</Table.Th>
                              <Table.Th>Created</Table.Th>
                              <Table.Th>Last Used</Table.Th>
                            </Table.Tr>
                          </Table.Thead>
                          <Table.Tbody>
                            {detail.security.passkeys.map((pk) => (
                              <Table.Tr key={pk.id}>
                                <Table.Td>
                                  <Group gap="xs">
                                    <IconKey size={14} />
                                    <Text size="sm">{pk.name}</Text>
                                    {pk.backup_state && <Badge size="xs" variant="light">Synced</Badge>}
                                  </Group>
                                </Table.Td>
                                <Table.Td>{fmtDate(pk.created_at)}</Table.Td>
                                <Table.Td>{fmtDate(pk.last_used_at)}</Table.Td>
                              </Table.Tr>
                            ))}
                          </Table.Tbody>
                        </Table>
                      )}
                    </Stack>
                  </Card>

                  <Card withBorder p="lg">
                    <Stack gap="sm">
                      <Group gap="xs">
                        <IconUsers size={18} />
                        <Title order={5}>Groups &amp; Application Grants</Title>
                      </Group>
                      <Group gap="xs" wrap="wrap">
                        {detail.groups.length === 0 ? (
                          <Text size="sm" c="dimmed">No group memberships.</Text>
                        ) : (
                          detail.groups.map((g) => (
                            <Badge key={g.id} variant="light" color="cobalt">
                              {g.display_name || g.slug} ({g.slug})
                            </Badge>
                          ))
                        )}
                      </Group>

                      {detail.grants.length === 0 ? (
                        <Text size="sm" c="dimmed" mt="xs">
                          No application grants (deny-by-default).
                        </Text>
                      ) : (
                        <Table mt="xs">
                          <Table.Thead>
                            <Table.Tr>
                              <Table.Th>Application</Table.Th>
                              <Table.Th>Source</Table.Th>
                              <Table.Th>Roles</Table.Th>
                              <Table.Th />
                            </Table.Tr>
                          </Table.Thead>
                          <Table.Tbody>
                            {detail.grants.map((g) => (
                              <Table.Tr key={`${g.id}-${g.source}-${g.group_id || ''}`}>
                                <Table.Td>
                                  <Group gap="xs" wrap="nowrap">
                                    {g.application_icon && (
                                      <Image
                                        src={g.application_icon}
                                        alt=""
                                        w={20}
                                        h={20}
                                        fit="contain"
                                      />
                                    )}
                                    <Stack gap={0}>
                                      <Group gap={6}>
                                        <Text size="sm" fw={500}>{g.application_name}</Text>
                                        {!g.application_enabled && (
                                          <Badge size="xs" color="gray">Disabled</Badge>
                                        )}
                                      </Group>
                                      <Text size="xs" c="dimmed">
                                        {g.application_slug} · {g.application_mode}
                                      </Text>
                                    </Stack>
                                  </Group>
                                </Table.Td>
                                <Table.Td>
                                  {g.source === 'direct' ? (
                                    <Badge size="sm" color="green" variant="light">Direct</Badge>
                                  ) : (
                                    <Badge size="sm" color="blue" variant="light">
                                      Group: {g.group_slug}
                                    </Badge>
                                  )}
                                </Table.Td>
                                <Table.Td>
                                  <Group gap={4} wrap="wrap">
                                    {g.app_roles.length === 0 ? (
                                      <Text size="xs" c="dimmed">—</Text>
                                    ) : (
                                      g.app_roles.map((role) => (
                                        <Badge key={role} size="xs" variant="outline">
                                          {role}
                                        </Badge>
                                      ))
                                    )}
                                  </Group>
                                </Table.Td>
                                <Table.Td>
                                  {g.source === 'direct' && (
                                    <Button
                                      size="xs"
                                      variant="subtle"
                                      color="red"
                                      leftSection={<IconTrash size={12} />}
                                      disabled={busy}
                                      onClick={() => onRevokeDirectGrant(g.application_id, g.id)}
                                    >
                                      Revoke
                                    </Button>
                                  )}
                                </Table.Td>
                              </Table.Tr>
                            ))}
                          </Table.Tbody>
                        </Table>
                      )}
                    </Stack>
                  </Card>
                </SimpleGrid>

                <Card withBorder p="lg">
                  <Stack gap="sm">
                    <Group justify="space-between">
                      <Title order={5}>Active Sessions ({stats.active_sessions_count})</Title>
                      <Button
                        size="xs"
                        color="red"
                        variant="light"
                        leftSection={<IconLogout2 size={14} />}
                        disabled={busy || stats.active_sessions_count === 0}
                        onClick={() => setConfirmRevokeAll(true)}
                      >
                        Invalidate All Sessions
                      </Button>
                    </Group>
                    {detail.sessions.length === 0 ? (
                      <Text size="sm" c="dimmed">No active browser sessions.</Text>
                    ) : (
                      <Table>
                        <Table.Thead>
                          <Table.Tr>
                            <Table.Th>IP Address</Table.Th>
                            <Table.Th>User Agent</Table.Th>
                            <Table.Th>AMR</Table.Th>
                            <Table.Th>Last Seen</Table.Th>
                            <Table.Th>Expires</Table.Th>
                            <Table.Th />
                          </Table.Tr>
                        </Table.Thead>
                        <Table.Tbody>
                          {detail.sessions.map((sess) => (
                            <Table.Tr key={sess.id}>
                              <Table.Td>
                                <Group gap="xs">
                                  <Code>{sess.ip_addr || '—'}</Code>
                                  {sess.is_current && (
                                    <Badge size="xs" color="cobalt">Current</Badge>
                                  )}
                                </Group>
                              </Table.Td>
                              <Table.Td maw={320}>
                                <Text size="xs" lineClamp={1} title={sess.user_agent}>
                                  {sess.user_agent || '—'}
                                </Text>
                              </Table.Td>
                              <Table.Td>
                                <Group gap={4} wrap="wrap">
                                  {sess.amr.map((m) => (
                                    <Badge key={m} size="xs" variant="light">{m}</Badge>
                                  ))}
                                </Group>
                              </Table.Td>
                              <Table.Td>{fmtDate(sess.last_seen_at)}</Table.Td>
                              <Table.Td>{fmtDate(sess.expires_at)}</Table.Td>
                              <Table.Td>
                                <Button
                                  size="xs"
                                  variant="subtle"
                                  color="red"
                                  disabled={busy}
                                  onClick={() => onRevokeOneSession(sess.id)}
                                >
                                  Revoke
                                </Button>
                              </Table.Td>
                            </Table.Tr>
                          ))}
                        </Table.Tbody>
                      </Table>
                    )}
                  </Stack>
                </Card>

                <Card withBorder p="lg">
                  <Stack gap="sm">
                    <Title order={5}>Recent Activity</Title>
                    {detail.recent_audit.length === 0 ? (
                      <Text size="sm" c="dimmed">No audit events recorded for this user.</Text>
                    ) : (
                      <Table>
                        <Table.Thead>
                          <Table.Tr>
                            <Table.Th>Time</Table.Th>
                            <Table.Th>Event</Table.Th>
                            <Table.Th>Outcome</Table.Th>
                            <Table.Th>Reason</Table.Th>
                            <Table.Th>IP</Table.Th>
                          </Table.Tr>
                        </Table.Thead>
                        <Table.Tbody>
                          {detail.recent_audit.map((ev) => (
                            <Table.Tr key={ev.id}>
                              <Table.Td>{fmtDate(ev.occurred_at)}</Table.Td>
                              <Table.Td><Code>{ev.event_type}</Code></Table.Td>
                              <Table.Td>
                                <Badge color={ev.outcome === 'success' ? 'green' : 'red'}>
                                  {ev.outcome}
                                </Badge>
                              </Table.Td>
                              <Table.Td>{ev.reason_code || '—'}</Table.Td>
                              <Table.Td>{ev.ip_addr || '—'}</Table.Td>
                            </Table.Tr>
                          ))}
                        </Table.Tbody>
                      </Table>
                    )}
                  </Stack>
                </Card>
              </>
            )}
          </Stack>
        </Container>
      </AppShell.Main>

      <Modal
        opened={confirmRevokeAll}
        onClose={() => setConfirmRevokeAll(false)}
        title="Invalidate All Sessions"
        centered
      >
        <Stack gap="md">
          <Text size="sm">
            Immediately invalidate all {stats?.active_sessions_count ?? 0} active browser session(s)
            for <strong>{p?.display_name || p?.username}</strong>? They will be signed out and
            required to authenticate again.
            {p?.id === currentAdminId && ' This includes your current admin session.'}
          </Text>
          <Group justify="flex-end" gap="xs">
            <Button variant="default" onClick={() => setConfirmRevokeAll(false)} disabled={busy}>
              Cancel
            </Button>
            <Button color="red" loading={busy} onClick={onRevokeAllSessions}>
              Invalidate All Sessions
            </Button>
          </Group>
        </Stack>
      </Modal>
    </AppShell>
  );
}
