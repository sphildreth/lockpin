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
  Select,
  Stack,
  Table,
  Tabs,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { IconArrowLeft, IconKey, IconRefresh } from '@tabler/icons-react';
import { useNavigate } from 'react-router-dom';
import { ApiError, apiRequest, fetchSession } from '../api';

interface Principal {
  id: string;
  kind: string;
  username: string;
  display_name: string;
  email: string;
  status: string;
  is_system_admin: boolean;
}

interface GroupRow {
  id: string;
  slug: string;
  display_name: string;
}

interface AppRow {
  id: string;
  slug: string;
  display_name: string;
  mode: string;
  preset: string;
  assurance_policy: string;
  launch_url: string;
  enabled: boolean;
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
}

interface PresetRow {
  id: string;
  name: string;
  mode: string;
}

export function AdminPage() {
  const navigate = useNavigate();
  const [principals, setPrincipals] = useState<Principal[]>([]);
  const [groups, setGroups] = useState<GroupRow[]>([]);
  const [apps, setApps] = useState<AppRow[]>([]);
  const [keys, setKeys] = useState<KeyRow[]>([]);
  const [audit, setAudit] = useState<AuditRow[]>([]);
  const [presets, setPresets] = useState<PresetRow[]>([]);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [oneTimeSecret, setOneTimeSecret] = useState('');
  const [inviteURL, setInviteURL] = useState('');

  // Form states
  const [groupSlug, setGroupSlug] = useState('');
  const [groupName, setGroupName] = useState('');
  const [appSlug, setAppSlug] = useState('');
  const [appName, setAppName] = useState('');
  const [appPreset, setAppPreset] = useState('custom');
  const [appMode, setAppMode] = useState('oidc');
  const [appRedirect, setAppRedirect] = useState('');
  const [appLaunch, setAppLaunch] = useState('');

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
      const [p, g, a, k, au, pr] = await Promise.all([
        apiRequest<Principal[]>('/api/v1/admin/principals'),
        apiRequest<GroupRow[]>('/api/v1/admin/groups'),
        apiRequest<AppRow[]>('/api/v1/admin/applications'),
        apiRequest<KeyRow[]>('/api/v1/admin/keys'),
        apiRequest<AuditRow[]>('/api/v1/admin/audit?limit=50'),
        apiRequest<PresetRow[]>('/api/v1/admin/presets'),
      ]);
      setPrincipals(p || []);
      setGroups(g || []);
      setApps(a || []);
      setKeys(k || []);
      setAudit(au || []);
      setPresets(pr || []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load admin console');
    }
  }

  async function onCreateInvite() {
    setError('');
    const res = await apiRequest<{ enroll_url: string }>('/api/v1/admin/invitations', {
      method: 'POST',
      body: JSON.stringify({ ttl_hours: 24 }),
    });
    setInviteURL(res.enroll_url);
    setNotice('Single-use invitation link created (valid 24h).');
  }

  async function onCreateGroup(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    await apiRequest('/api/v1/admin/groups', {
      method: 'POST',
      body: JSON.stringify({ slug: groupSlug, display_name: groupName || groupSlug }),
    });
    setGroupSlug('');
    setGroupName('');
    await loadAll();
  }

  async function onCreateApp(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setOneTimeSecret('');
    const res = await apiRequest<{ client_secret?: string }>('/api/v1/admin/applications', {
      method: 'POST',
      body: JSON.stringify({
        slug: appSlug,
        display_name: appName || appSlug,
        mode: appMode,
        preset: appPreset,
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
    await loadAll();
  }

  async function onRotateKey(alg: 'RS256' | 'EdDSA') {
    await apiRequest('/api/v1/admin/keys/rotate', {
      method: 'POST',
      body: JSON.stringify({ alg }),
    });
    setNotice(`Rotated active ${alg} signing key.`);
    await loadAll();
  }

  return (
    <AppShell header={{ height: 60 }} padding="md">
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Group gap="sm">
            <Image src="/logo-with-text.png" alt="LockPin" h={30} w="auto" fit="contain" />
            <Badge color="indigo">Admin</Badge>
          </Group>
          <Button
            variant="default"
            size="xs"
            leftSection={<IconArrowLeft size={14} />}
            onClick={() => navigate('/account')}
          >
            Back to portal
          </Button>
        </Group>
      </AppShell.Header>

      <AppShell.Main>
        <Container size="xl">
          <Stack gap="md">
            {error && (
              <Alert color="red" role="alert">
                {error}
              </Alert>
            )}
            {notice && <Alert color="green">{notice}</Alert>}
            {inviteURL && (
              <Alert color="blue" title="Enrollment Link (copy now)">
                <Code block>{inviteURL}</Code>
              </Alert>
            )}
            {oneTimeSecret && (
              <Alert color="yellow" title="OIDC Client Secret (shown once — never re-displayed)">
                <Code block>{oneTimeSecret}</Code>
              </Alert>
            )}

            <Tabs defaultValue="principals">
              <Tabs.List>
                <Tabs.Tab value="principals">Principals &amp; Invites</Tabs.Tab>
                <Tabs.Tab value="groups">Groups</Tabs.Tab>
                <Tabs.Tab value="apps">Applications</Tabs.Tab>
                <Tabs.Tab value="keys">Signing Keys</Tabs.Tab>
                <Tabs.Tab value="audit">Audit Log</Tabs.Tab>
              </Tabs.List>

              <Tabs.Panel value="principals" pt="md">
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
                          <Table.Th>Kind</Table.Th>
                          <Table.Th>Email</Table.Th>
                          <Table.Th>Status</Table.Th>
                          <Table.Th>Role</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {principals.map((p) => (
                          <Table.Tr key={p.id}>
                            <Table.Td>{p.username}</Table.Td>
                            <Table.Td>{p.kind}</Table.Td>
                            <Table.Td>{p.email || '—'}</Table.Td>
                            <Table.Td>
                              <Badge color={p.status === 'active' ? 'green' : 'red'}>{p.status}</Badge>
                            </Table.Td>
                            <Table.Td>{p.is_system_admin ? 'System Admin' : 'User'}</Table.Td>
                          </Table.Tr>
                        ))}
                      </Table.Tbody>
                    </Table>
                  </Stack>
                </Card>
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
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {groups.map((g) => (
                          <Table.Tr key={g.id}>
                            <Table.Td>
                              <Code>{g.slug}</Code>
                            </Table.Td>
                            <Table.Td>{g.display_name}</Table.Td>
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
                        <Group grow>
                          <TextInput
                            label="Launch URL"
                            placeholder="https://pve.lab.example.com"
                            value={appLaunch}
                            onChange={(e) => setAppLaunch(e.currentTarget.value)}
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
                          onClick={() => onRotateKey('RS256')}
                        >
                          Rotate RS256
                        </Button>
                        <Button
                          size="xs"
                          variant="light"
                          leftSection={<IconKey size={14} />}
                          onClick={() => onRotateKey('EdDSA')}
                        >
                          Rotate EdDSA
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
                    <Group justify="space-between">
                      <Title order={5}>Recent Audit Events</Title>
                      <Button
                        size="xs"
                        variant="default"
                        leftSection={<IconRefresh size={14} />}
                        onClick={loadAll}
                      >
                        Refresh
                      </Button>
                    </Group>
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
                        {audit.map((ev) => (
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
                            <Table.Td>{ev.ip_addr || '—'}</Table.Td>
                          </Table.Tr>
                        ))}
                      </Table.Tbody>
                    </Table>
                  </Stack>
                </Card>
              </Tabs.Panel>
            </Tabs>
          </Stack>
        </Container>
      </AppShell.Main>
    </AppShell>
  );
}
