import { useEffect, useState } from 'react';
import {
  Alert,
  AppShell,
  Badge,
  Button,
  Card,
  Code,
  Container,
  Group,
  Image,
  Modal,
  Paper,
  PasswordInput,
  SimpleGrid,
  Stack,
  Table,
  Tabs,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import {
  IconAlertTriangle,
  IconApps,
  IconExternalLink,
  IconInfoCircle,
  IconKey,
  IconLogout,
  IconSettings,
  IconShieldCheck,
  IconTrash,
} from '@tabler/icons-react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  ApiError,
  SessionInfo,
  apiRequest,
  base64urlToBytes,
  bytesToBase64url,
  fetchSession,
} from '../api';
import { LockPinLogo } from '../components/LockPinLogo';

interface PortalApp {
  id: string;
  slug: string;
  display_name: string;
  category: string;
  icon?: string;
  launch_url: string;
  mode: string;
}

interface CredInfo {
  webauthn: Array<{ id: string; name: string; created_at: string; last_used_at?: string }>;
  totp_enrolled: boolean;
  recovery_codes_remaining: number;
}

interface ActiveSession {
  id: string;
  amr: string[];
  ip_addr: string;
  user_agent: string;
  last_seen_at: string;
}

interface AccountOverview {
  current_ip: string;
  last_auth_at?: string | null;
  previous_login_at?: string | null;
  previous_login_ip?: string;
  ip_changed: boolean;
  stats: {
    active_sessions_count: number;
    authorized_apps_count: number;
    passkeys_count: number;
    totp_enabled: boolean;
    recovery_codes_remaining: number;
    recent_failed_logins_7d: number;
  };
  concerns: Array<{
    severity: 'warning' | 'info' | 'error';
    code: string;
    title: string;
    detail: string;
  }>;
  recent_activity: Array<{
    id: string;
    occurred_at: string;
    event_type: string;
    outcome: string;
    ip_addr: string;
    reason_code?: string;
  }>;
}

export function AccountPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const activeTab = location.pathname.includes('/security') ? 'security' : 'apps';

  const [session, setSession] = useState<SessionInfo | null>(null);
  const [overview, setOverview] = useState<AccountOverview | null>(null);
  const [apps, setApps] = useState<PortalApp[]>([]);
  const [creds, setCreds] = useState<CredInfo | null>(null);
  const [sessions, setSessions] = useState<ActiveSession[]>([]);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const [passkeyName, setPasskeyName] = useState('');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [totpSetup, setTotpSetup] = useState<{ secret: string; qr_png_base64: string } | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [reauthOpen, setReauthOpen] = useState(false);
  const [reauthPassword, setReauthPassword] = useState('');
  const [reauthTOTP, setReauthTOTP] = useState('');
  const [reauthError, setReauthError] = useState('');

  async function onPasskeyReauth() {
    setReauthError('');
    try {
      const begin = await apiRequest<{ publicKey: Record<string, unknown> }>(
        '/api/v1/account/reauth/webauthn/begin',
        { method: 'POST' },
      );
      const pk = begin.publicKey as unknown as {
        challenge: string;
        allowCredentials?: Array<{ id: string; type: PublicKeyCredentialType }>;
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
      setMessage('Re-authenticated with passkey. You may now retry your security action.');
    } catch (err) {
      setReauthError(err instanceof Error ? err.message : 'Passkey verification failed');
    }
  }

  async function onSubmitReauth(e: React.FormEvent) {
    e.preventDefault();
    setReauthError('');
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
      setMessage('Re-authenticated. You may now retry your security action.');
    } catch (err) {
      setReauthError(err instanceof Error ? err.message : 'Re-authentication failed');
    }
  }

  useEffect(() => {
    void loadAll();
  }, []);

  async function loadAll() {
    try {
      const s = await fetchSession();
      if (!s.authenticated) {
        navigate('/login', { replace: true });
        return;
      }
      setSession(s);
      const [ovData, appList, credData, sessList] = await Promise.all([
        apiRequest<AccountOverview>('/api/v1/account/overview'),
        apiRequest<PortalApp[]>('/api/v1/account/apps'),
        apiRequest<CredInfo>('/api/v1/account/credentials'),
        apiRequest<ActiveSession[]>('/api/v1/account/sessions'),
      ]);
      setOverview(ovData);
      setApps(appList || []);
      setCreds(credData);
      setSessions(sessList || []);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        navigate('/login', { replace: true });
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to load account');
    }
  }

  async function onLogout() {
    await apiRequest('/api/v1/logout', { method: 'POST' });
    navigate('/login', { replace: true });
  }

  async function onChangePassword(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setMessage('');
    try {
      await apiRequest('/api/v1/account/password', {
        method: 'POST',
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword,
        }),
      });
      setCurrentPassword('');
      setNewPassword('');
      setMessage('Password updated. Other active sessions have been signed out.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update password');
    }
  }

  async function onBeginTOTP() {
    setError('');
    try {
      const res = await apiRequest<{ secret: string; qr_png_base64: string }>(
        '/api/v1/account/totp/begin',
        { method: 'POST' },
      );
      setTotpSetup(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start TOTP setup');
    }
  }

  async function onConfirmTOTP(e: React.FormEvent) {
    e.preventDefault();
    if (!totpSetup) return;
    setError('');
    try {
      const res = await apiRequest<{ recovery_codes: string[] }>('/api/v1/account/totp/confirm', {
        method: 'POST',
        body: JSON.stringify({ secret: totpSetup.secret, code: totpCode }),
      });
      setTotpSetup(null);
      setTotpCode('');
      setRecoveryCodes(res.recovery_codes);
      setMessage('TOTP enrolled. Save your recovery codes now—they are shown once.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid verification code');
    }
  }

  async function onRegisterPasskey() {
    setError('');
    setMessage('');
    try {
      const begin = await apiRequest<{ publicKey: Record<string, unknown> }>(
        '/api/v1/account/webauthn/begin',
        { method: 'POST', body: JSON.stringify({ discoverable: true }) },
      );
      const pk = begin.publicKey as unknown as {
        challenge: string;
        rp: PublicKeyCredentialRpEntity;
        user: { id: string; name: string; displayName: string };
        pubKeyCredParams: PublicKeyCredentialParameters[];
        excludeCredentials?: Array<{ id: string; type: PublicKeyCredentialType }>;
        authenticatorSelection?: AuthenticatorSelectionCriteria;
      };
      const created = (await navigator.credentials.create({
        publicKey: {
          ...pk,
          challenge: base64urlToBytes(pk.challenge),
          user: { ...pk.user, id: base64urlToBytes(pk.user.id) },
          excludeCredentials: pk.excludeCredentials?.map((c) => ({
            ...c,
            id: base64urlToBytes(c.id),
          })),
        },
      })) as PublicKeyCredential | null;
      if (!created) return;
      const resp = created.response as AuthenticatorAttestationResponse;
      await apiRequest(
        `/api/v1/account/webauthn/finish?name=${encodeURIComponent(passkeyName || 'Passkey')}&discoverable=true`,
        {
          method: 'POST',
          body: JSON.stringify({
            id: created.id,
            rawId: bytesToBase64url(created.rawId),
            type: created.type,
            authenticatorAttachment: created.authenticatorAttachment || undefined,
            clientExtensionResults:
              typeof created.getClientExtensionResults === 'function'
                ? created.getClientExtensionResults()
                : {},
            response: {
              attestationObject: bytesToBase64url(resp.attestationObject),
              clientDataJSON: bytesToBase64url(resp.clientDataJSON),
              transports: typeof resp.getTransports === 'function' ? resp.getTransports() : undefined,
            },
          }),
        },
      );
      setPasskeyName('');
      setMessage('Passkey registered.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passkey registration failed');
    }
  }

  return (
    <AppShell header={{ height: 60 }} padding="md">
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Group gap="sm">
            <LockPinLogo variant="icon" height={38} />
            <Badge variant="light">{session?.principal?.username}</Badge>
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
            {session?.principal?.is_system_admin && (
              <Button
                variant="light"
                size="xs"
                leftSection={<IconSettings size={14} />}
                onClick={() => navigate('/admin')}
              >
                Admin
              </Button>
            )}
            <Button
              variant="default"
              size="xs"
              leftSection={<IconLogout size={14} />}
              onClick={onLogout}
            >
              Sign out
            </Button>
          </Group>
        </Group>
      </AppShell.Header>

      <AppShell.Main>
        <Container size="lg">
          <Stack gap="md">
            {error && (
              <Alert color="red" variant="light" role="alert">
                <Stack gap="xs">
                  <Text size="sm">{error}</Text>
                  {error.toLowerCase().includes('recent authentication') && (
                    <Group gap="xs">
                      <Button size="compact-xs" variant="light" onClick={() => setReauthOpen(true)}>
                        Re-authenticate now
                      </Button>
                    </Group>
                  )}
                </Stack>
              </Alert>
            )}
            <Modal opened={reauthOpen} onClose={() => setReauthOpen(false)} title="Confirm your identity">
              <form onSubmit={(e) => void onSubmitReauth(e)}>
                <Stack gap="sm">
                  {reauthError && (
                    <Alert color="red" variant="light">{reauthError}</Alert>
                  )}
                  <PasswordInput
                    label="Current password"
                    placeholder={creds?.totp_enrolled ? 'Optional if verifying with TOTP after passkey' : undefined}
                    value={reauthPassword}
                    onChange={(e) => setReauthPassword(e.currentTarget.value)}
                    required={!creds?.totp_enrolled}
                  />
                  {creds?.totp_enrolled && (
                    <TextInput
                      label="TOTP code"
                      placeholder="123456"
                      value={reauthTOTP}
                      onChange={(e) => setReauthTOTP(e.currentTarget.value)}
                    />
                  )}
                  <Group justify="space-between">
                    {creds && creds.webauthn.length > 0 ? (
                      <Button variant="light" onClick={() => void onPasskeyReauth()}>
                        Verify with Passkey
                      </Button>
                    ) : <span />}
                    <Button type="submit">Verify</Button>
                  </Group>
                </Stack>
              </form>
            </Modal>
            {message && (
              <Alert color="green" variant="light">
                {message}
              </Alert>
            )}

            {overview && (
              <Stack gap="sm">
                {overview.concerns.map((c) => (
                  <Alert
                    key={c.code}
                    color={c.severity === 'warning' || c.severity === 'error' ? 'yellow' : 'blue'}
                    variant="light"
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
                <SimpleGrid cols={{ base: 1, sm: 2, md: 4 }} spacing="md">
                  <Paper withBorder p="md" radius="md">
                    <Text size="xs" c="dimmed" tt="uppercase" fw={600}>Last Authenticated</Text>
                    <Text fw={600} mt={4}>
                      {overview.last_auth_at ? new Date(overview.last_auth_at).toLocaleString() : '—'}
                    </Text>
                    <Text size="xs" c="dimmed" mt={2}>
                      {overview.previous_login_at
                        ? `Previous: ${new Date(overview.previous_login_at).toLocaleString()}`
                        : 'First recorded sign-in'}
                    </Text>
                  </Paper>
                  <Paper withBorder p="md" radius="md">
                    <Group justify="space-between" wrap="nowrap">
                      <Text size="xs" c="dimmed" tt="uppercase" fw={600}>Current IP</Text>
                      {overview.ip_changed && (
                        <Badge size="xs" color="yellow">Changed</Badge>
                      )}
                    </Group>
                    <Code mt={4}>{overview.current_ip || '—'}</Code>
                    <Text size="xs" c="dimmed" mt={4}>
                      {overview.previous_login_ip
                        ? `Previous: ${overview.previous_login_ip}`
                        : 'No prior IP recorded'}
                    </Text>
                  </Paper>
                  <Paper withBorder p="md" radius="md">
                    <Text size="xs" c="dimmed" tt="uppercase" fw={600}>MFA Protection</Text>
                    <Group gap={6} mt={6} wrap="wrap">
                      <Badge size="xs" color={overview.stats.totp_enabled ? 'green' : 'gray'}>
                        TOTP {overview.stats.totp_enabled ? 'On' : 'Off'}
                      </Badge>
                      <Badge size="xs" color={overview.stats.passkeys_count > 0 ? 'green' : 'gray'}>
                        {overview.stats.passkeys_count} Passkey(s)
                      </Badge>
                    </Group>
                    <Text size="xs" c="dimmed" mt={4}>
                      {overview.stats.recovery_codes_remaining} recovery code(s) left
                    </Text>
                  </Paper>
                  <Paper withBorder p="md" radius="md">
                    <Text size="xs" c="dimmed" tt="uppercase" fw={600}>Active Sessions</Text>
                    <Title order={3} mt={2}>{overview.stats.active_sessions_count}</Title>
                    <Text size="xs" c="dimmed">
                      {overview.stats.authorized_apps_count} app(s) assigned
                    </Text>
                  </Paper>
                </SimpleGrid>
              </Stack>
            )}

            <Tabs
              value={activeTab}
              onChange={(val) => navigate(val === 'security' ? '/account/security' : '/account')}
            >
              <Tabs.List>
                <Tabs.Tab value="apps" leftSection={<IconApps size={16} />}>
                  Applications
                </Tabs.Tab>
                <Tabs.Tab value="security" leftSection={<IconShieldCheck size={16} />}>
                  Security &amp; Sessions
                </Tabs.Tab>
              </Tabs.List>

              <Tabs.Panel value="apps" pt="md">
                {apps.length === 0 ? (
                  <Card withBorder p="xl" ta="center">
                    <Text c="dimmed">
                      No applications are assigned to your account yet. Contact your administrator.
                    </Text>
                  </Card>
                ) : (
                  <SimpleGrid cols={{ base: 1, sm: 2, md: 3 }} spacing="md">
                    {apps.map((app) => (
                      <Card key={app.id} withBorder shadow="xs" radius="md" p="lg">
                        <Stack gap="xs" justify="space-between" h="100%">
                          <Stack gap={4}>
                            <Group justify="space-between" wrap="nowrap">
                              <Group gap="xs" wrap="nowrap">
                                {app.icon && (
                                  <img
                                    src={app.icon}
                                    alt={`${app.display_name} logo`}
                                    style={{ width: 28, height: 28, objectFit: 'contain', borderRadius: 4, flexShrink: 0 }}
                                  />
                                )}
                                <Title order={5}>{app.display_name}</Title>
                              </Group>
                              <Badge size="xs" variant="outline">
                                {app.mode}
                              </Badge>
                            </Group>
                            {app.category && (
                              <Text size="xs" c="dimmed">
                                {app.category}
                              </Text>
                            )}
                          </Stack>
                          {app.launch_url && (
                            <Button
                              component="a"
                              href={app.launch_url}
                              target="_blank"
                              rel="noopener noreferrer"
                              variant="light"
                              rightSection={<IconExternalLink size={14} />}
                              fullWidth
                            >
                              Launch
                            </Button>
                          )}
                        </Stack>
                      </Card>
                    ))}
                  </SimpleGrid>
                )}
              </Tabs.Panel>

              <Tabs.Panel value="security" pt="md">
                <Stack gap="lg">
                  {recoveryCodes && (
                    <Alert color="yellow" title="Save your recovery codes now">
                      <Code block>{recoveryCodes.join('\n')}</Code>
                    </Alert>
                  )}

                  <Card withBorder p="lg">
                    <Stack gap="sm">
                      <Title order={5}>Passkeys &amp; Security Keys</Title>
                      <Group>
                        <TextInput
                          placeholder="Key label (e.g. YubiKey 5)"
                          value={passkeyName}
                          onChange={(e) => setPasskeyName(e.currentTarget.value)}
                          style={{ flex: 1 }}
                        />
                        <Button leftSection={<IconKey size={16} />} onClick={onRegisterPasskey}>
                          Add passkey
                        </Button>
                      </Group>
                      {(creds?.webauthn || []).length > 0 && (
                        <Table>
                          <Table.Thead>
                            <Table.Tr>
                              <Table.Th>Name</Table.Th>
                              <Table.Th>Created</Table.Th>
                              <Table.Th />
                            </Table.Tr>
                          </Table.Thead>
                          <Table.Tbody>
                            {creds!.webauthn.map((c) => (
                              <Table.Tr key={c.id}>
                                <Table.Td>{c.name}</Table.Td>
                                <Table.Td>{new Date(c.created_at).toLocaleDateString()}</Table.Td>
                                <Table.Td>
                                  <Button
                                    size="xs"
                                    color="red"
                                    variant="subtle"
                                    leftSection={<IconTrash size={14} />}
                                    onClick={async () => {
                                      await apiRequest(`/api/v1/account/webauthn/${c.id}`, {
                                        method: 'DELETE',
                                      });
                                      await loadAll();
                                    }}
                                  >
                                    Remove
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
                      <Group justify="space-between">
                        <Title order={5}>Authenticator App (TOTP)</Title>
                        <Badge color={creds?.totp_enrolled ? 'green' : 'gray'}>
                          {creds?.totp_enrolled ? 'Enabled' : 'Not configured'}
                        </Badge>
                      </Group>
                      {creds?.totp_enrolled && (
                        <Text size="sm" c="dimmed">
                          Unused recovery codes remaining: {creds.recovery_codes_remaining}
                        </Text>
                      )}
                      {!totpSetup ? (
                        <Group>
                          <Button variant="light" onClick={onBeginTOTP}>
                            {creds?.totp_enrolled ? 'Rotate authenticator app' : 'Set up TOTP'}
                          </Button>
                          {creds?.totp_enrolled && (
                            <Button
                              variant="default"
                              onClick={async () => {
                                const res = await apiRequest<{ recovery_codes: string[] }>(
                                  '/api/v1/account/recovery-codes/regenerate',
                                  { method: 'POST' },
                                );
                                setRecoveryCodes(res.recovery_codes);
                                await loadAll();
                              }}
                            >
                              Regenerate recovery codes
                            </Button>
                          )}
                        </Group>
                      ) : (
                        <form onSubmit={onConfirmTOTP}>
                          <Stack gap="sm" align="flex-start">
                            <Image
                              src={`data:image/png;base64,${totpSetup.qr_png_base64}`}
                              alt="TOTP QR code"
                              w={200}
                              h={200}
                            />
                            <Code>{totpSetup.secret}</Code>
                            <Group>
                              <TextInput
                                placeholder="6-digit code"
                                required
                                value={totpCode}
                                onChange={(e) => setTotpCode(e.currentTarget.value)}
                              />
                              <Button type="submit">Confirm</Button>
                            </Group>
                          </Stack>
                        </form>
                      )}
                    </Stack>
                  </Card>

                  <Card withBorder p="lg">
                    <form onSubmit={onChangePassword}>
                      <Stack gap="sm">
                        <Title order={5}>Change Password</Title>
                        <PasswordInput
                          label="Current password"
                          autoComplete="current-password"
                          required
                          value={currentPassword}
                          onChange={(e) => setCurrentPassword(e.currentTarget.value)}
                        />
                        <PasswordInput
                          label="New password (minimum 12 characters)"
                          autoComplete="new-password"
                          minLength={12}
                          required
                          value={newPassword}
                          onChange={(e) => setNewPassword(e.currentTarget.value)}
                        />
                        <Button type="submit" w="fit-content">
                          Update password
                        </Button>
                      </Stack>
                    </form>
                  </Card>

                  <Card withBorder p="lg">
                    <Stack gap="sm">
                      <Title order={5}>Active Sessions</Title>
                      <Table>
                        <Table.Thead>
                          <Table.Tr>
                            <Table.Th>IP Address</Table.Th>
                            <Table.Th>Methods</Table.Th>
                            <Table.Th>Last Seen</Table.Th>
                            <Table.Th />
                          </Table.Tr>
                        </Table.Thead>
                        <Table.Tbody>
                          {sessions.map((s) => (
                            <Table.Tr key={s.id}>
                              <Table.Td>{s.ip_addr || '—'}</Table.Td>
                              <Table.Td>{(s.amr || []).join(', ')}</Table.Td>
                              <Table.Td>{new Date(s.last_seen_at).toLocaleString()}</Table.Td>
                              <Table.Td>
                                <Button
                                  size="xs"
                                  variant="subtle"
                                  color="red"
                                  onClick={async () => {
                                    await apiRequest(`/api/v1/account/sessions/${s.id}`, {
                                      method: 'DELETE',
                                    });
                                    await loadAll();
                                  }}
                                >
                                  Revoke
                                </Button>
                              </Table.Td>
                            </Table.Tr>
                          ))}
                        </Table.Tbody>
                      </Table>
                    </Stack>
                  </Card>

                  {overview && (
                    <Card withBorder p="lg">
                      <Stack gap="sm">
                        <Title order={5}>Recent Activity</Title>
                        {overview.recent_activity.length === 0 ? (
                          <Text size="sm" c="dimmed">No recent security events recorded.</Text>
                        ) : (
                          <Table>
                            <Table.Thead>
                              <Table.Tr>
                                <Table.Th>Time</Table.Th>
                                <Table.Th>Event</Table.Th>
                                <Table.Th>Outcome</Table.Th>
                                <Table.Th>IP</Table.Th>
                              </Table.Tr>
                            </Table.Thead>
                            <Table.Tbody>
                              {overview.recent_activity.map((ev) => (
                                <Table.Tr key={ev.id}>
                                  <Table.Td>{new Date(ev.occurred_at).toLocaleString()}</Table.Td>
                                  <Table.Td><Code>{ev.event_type}</Code></Table.Td>
                                  <Table.Td>
                                    <Badge color={ev.outcome === 'success' ? 'green' : ev.outcome === 'denied' ? 'orange' : 'red'}>
                                      {ev.outcome}
                                    </Badge>
                                  </Table.Td>
                                  <Table.Td>{ev.ip_addr || '—'}</Table.Td>
                                </Table.Tr>
                              ))}
                            </Table.Tbody>
                          </Table>
                        )}
                      </Stack>
                    </Card>
                  )}
                </Stack>
              </Tabs.Panel>
            </Tabs>
          </Stack>
        </Container>
      </AppShell.Main>
    </AppShell>
  );
}
