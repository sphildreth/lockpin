import { useEffect, useState } from 'react';
import {
  Alert,
  Anchor,
  AppShell,
  Badge,
  Button,
  Card,
  Center,
  Code,
  Container,
  Group,
  Loader,
  Paper,
  SimpleGrid,
  Stack,
  Table,
  Text,
  Title,
} from '@mantine/core';
import {
  IconAlertTriangle,
  IconArrowLeft,
  IconCheck,
  IconLock,
  IconLogout,
  IconSettings,
  IconShieldCheck,
} from '@tabler/icons-react';
import { useNavigate } from 'react-router-dom';
import { ApiError, SessionInfo, apiRequest, fetchSession } from '../api';
import { LockPinLogo } from '../components/LockPinLogo';

type PostureStatus = 'enforced' | 'degraded';

interface SessionPosture {
  assurance: string;
  created_at: string;
  expires_at: string;
  age_seconds: number;
  expires_in_seconds: number;
  cookie_isolated: boolean;
  cookie_status: string;
}

interface PostureCheck {
  id: string;
  label: string;
  status: PostureStatus;
  detail: string;
}

interface PostureGroup {
  id: string;
  title: string;
  checks: PostureCheck[];
}

interface StandardAlignment {
  spec: string;
  title: string;
  alignment: string;
  aligned: boolean;
  summary: string;
}

interface AboutPostureResponse {
  display_name: string;
  canonical_origin: string;
  overall_status: PostureStatus;
  session_posture: SessionPosture;
  attestations: PostureGroup[];
  standards: StandardAlignment[];
}

function formatDuration(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  if (h < 24) return remM > 0 ? `${h}h ${remM}m` : `${h}h`;
  const d = Math.floor(h / 24);
  const remH = h % 24;
  return remH > 0 ? `${d}d ${remH}h` : `${d}d`;
}

export function AboutPage() {
  const navigate = useNavigate();
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [posture, setPosture] = useState<AboutPostureResponse | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        const s = await fetchSession();
        if (!active) return;
        if (!s.authenticated) {
          navigate('/login', { replace: true });
          return;
        }
        setSession(s);
        const data = await apiRequest<AboutPostureResponse>('/api/about/posture', {
          cache: 'no-store',
        });
        if (!active) return;
        setPosture(data);
      } catch (err) {
        if (!active) return;
        if (err instanceof ApiError && err.status === 401) {
          navigate('/login', { replace: true });
          return;
        }
        setError(err instanceof Error ? err.message : 'Unable to load security posture');
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [navigate]);

  async function onLogout() {
    try {
      await apiRequest('/api/v1/logout', { method: 'POST' });
    } catch {
      // ignore error and clear UI state by navigating to login
    }
    navigate('/login', { replace: true });
  }

  return (
    <AppShell header={{ height: 60 }} padding="md">
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Group gap="sm">
            <LockPinLogo variant="icon" height={38} />
            {session?.principal?.username && (
              <Badge variant="light">{session.principal.username}</Badge>
            )}
          </Group>
          <Group gap="xs">
            <Button
              variant="default"
              size="xs"
              leftSection={<IconArrowLeft size={14} />}
              onClick={() => navigate('/account')}
            >
              Portal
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
          <Stack gap="lg">
            <Group justify="space-between" align="flex-end" wrap="wrap">
              <Stack gap={2}>
                <Group gap="xs">
                  <IconShieldCheck size={24} />
                  <Title order={2}>Security &amp; Trust</Title>
                </Group>
                <Text size="sm" c="dimmed">
                  Live runtime security attestations, your active session posture, and standards
                  alignment for {posture?.display_name || 'LockPin'}.
                </Text>
              </Stack>
              {posture && (
                <Badge
                  size="lg"
                  variant="light"
                  color={posture.overall_status === 'enforced' ? 'teal' : 'orange'}
                  leftSection={
                    posture.overall_status === 'enforced' ? (
                      <IconCheck size={14} />
                    ) : (
                      <IconAlertTriangle size={14} />
                    )
                  }
                >
                  {posture.overall_status === 'enforced'
                    ? 'All Attestations Enforced'
                    : 'Degraded / Dev Mode Detected'}
                </Badge>
              )}
            </Group>

            {error && (
              <Alert color="red" variant="light" role="alert" icon={<IconAlertTriangle size={16} />}>
                {error}
              </Alert>
            )}

            {loading ? (
              <Center py="xl">
                <Loader aria-label="Loading security posture" />
              </Center>
            ) : posture ? (
              <>
                {posture.overall_status === 'degraded' && (
                  <Alert
                    color="orange"
                    variant="light"
                    icon={<IconAlertTriangle size={16} />}
                    title="One or more runtime safeguards are degraded"
                  >
                    Review the live system security attestations below. Degraded items reflect active
                    runtime configuration (such as non-HTTPS dev mode, permissive proxy trust, or
                    legacy client overrides).
                  </Alert>
                )}

                {/* Section A: Caller's Current Session Posture */}
                <Card withBorder radius="md" p="lg">
                  <Stack gap="md">
                    <Group justify="space-between" wrap="wrap">
                      <Stack gap={2}>
                        <Title order={4}>Your Active Session Posture</Title>
                        <Text size="xs" c="dimmed">
                          Facts strictly scoped to your currently authenticated browser session.
                        </Text>
                      </Stack>
                      <Button
                        size="xs"
                        variant="light"
                        leftSection={<IconLock size={14} />}
                        onClick={() => navigate('/account/security')}
                      >
                        Manage Active Sessions &amp; Security
                      </Button>
                    </Group>

                    <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
                      <Paper withBorder p="sm" radius="md">
                        <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                          Authentication Assurance
                        </Text>
                        <Text size="sm" fw={600} mt={4}>
                          {posture.session_posture.assurance}
                        </Text>
                      </Paper>

                      <Paper withBorder p="sm" radius="md">
                        <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                          Session Age / Expiration
                        </Text>
                        <Text size="sm" fw={600} mt={4}>
                          Age: {formatDuration(posture.session_posture.age_seconds)} · Expires in{' '}
                          {formatDuration(posture.session_posture.expires_in_seconds)}
                        </Text>
                        <Text size="xs" c="dimmed">
                          Expires {new Date(posture.session_posture.expires_at).toLocaleString()}
                        </Text>
                      </Paper>

                      <Paper withBorder p="sm" radius="md">
                        <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                          Cookie Hardening
                        </Text>
                        <Group gap="xs" mt={4}>
                          <Badge
                            size="sm"
                            variant="light"
                            color={posture.session_posture.cookie_isolated ? 'teal' : 'orange'}
                          >
                            {posture.session_posture.cookie_isolated ? 'Enforced' : 'Degraded'}
                          </Badge>
                          <Text size="xs" c="dimmed">
                            {posture.session_posture.cookie_status}
                          </Text>
                        </Group>
                      </Paper>
                    </SimpleGrid>

                    {posture.canonical_origin && (
                      <Group gap="xs">
                        <Text size="xs" c="dimmed">
                          Canonical origin:
                        </Text>
                        <Code>{posture.canonical_origin}</Code>
                      </Group>
                    )}
                  </Stack>
                </Card>

                {/* Section B: Live Computed System Security Attestations */}
                <Stack gap="sm">
                  <Stack gap={2}>
                    <Title order={4}>Live System Security Attestations</Title>
                    <Text size="xs" c="dimmed">
                      Evaluated dynamically from running server configuration. Sensitive details,
                      key material, network ranges, and numeric thresholds are intentionally redacted.
                    </Text>
                  </Stack>

                  <SimpleGrid cols={{ base: 1, md: 2 }} spacing="md">
                    {posture.attestations.map((group) => (
                      <Card key={group.id} withBorder radius="md" p="md">
                        <Stack gap="sm">
                          <Title order={5}>{group.title}</Title>
                          <Stack gap="xs">
                            {group.checks.map((check) => (
                              <Group
                                key={check.id}
                                justify="space-between"
                                align="flex-start"
                                wrap="nowrap"
                                gap="sm"
                              >
                                <Stack gap={0} style={{ minWidth: 0 }}>
                                  <Text size="sm" fw={500}>
                                    {check.label}
                                  </Text>
                                  <Text size="xs" c="dimmed">
                                    {check.detail}
                                  </Text>
                                </Stack>
                                <Badge
                                  size="sm"
                                  variant="light"
                                  color={check.status === 'enforced' ? 'teal' : 'orange'}
                                  style={{ flexShrink: 0 }}
                                >
                                  {check.status === 'enforced' ? 'Enforced' : 'Degraded'}
                                </Badge>
                              </Group>
                            ))}
                          </Stack>
                        </Stack>
                      </Card>
                    ))}
                  </SimpleGrid>
                </Stack>

                {/* Section C: Standards & Specifications Alignment Matrix */}
                <Card withBorder radius="md" p="lg">
                  <Stack gap="sm">
                    <Stack gap={2}>
                      <Title order={4}>Standards &amp; Specifications Alignment</Title>
                      <Text size="xs" c="dimmed">
                        Maps active platform safeguards to published specifications. Entries denote
                        implementation alignment, not third-party audited certification.
                      </Text>
                    </Stack>

                    <Table.ScrollContainer minWidth={640}>
                      <Table striped highlightOnHover verticalSpacing="sm">
                        <Table.Thead>
                          <Table.Tr>
                            <Table.Th>Specification</Table.Th>
                            <Table.Th>Scope</Table.Th>
                            <Table.Th w={160} style={{ whiteSpace: 'nowrap' }}>
                              Posture
                            </Table.Th>
                            <Table.Th>Active Controls</Table.Th>
                          </Table.Tr>
                        </Table.Thead>
                        <Table.Tbody>
                          {posture.standards.map((std) => (
                            <Table.Tr key={std.spec}>
                              <Table.Td fw={600} style={{ whiteSpace: 'nowrap' }}>
                                {std.spec}
                              </Table.Td>
                              <Table.Td>{std.title}</Table.Td>
                              <Table.Td style={{ whiteSpace: 'nowrap' }}>
                                <Badge
                                  variant="light"
                                  color={std.aligned ? 'teal' : 'orange'}
                                  size="sm"
                                  styles={{
                                    root: { overflow: 'visible', maxWidth: 'none' },
                                    label: { overflow: 'visible', textOverflow: 'clip' },
                                  }}
                                >
                                  {std.alignment}
                                </Badge>
                              </Table.Td>
                              <Table.Td>
                                <Text size="xs" c="dimmed">
                                  {std.summary}
                                </Text>
                              </Table.Td>
                            </Table.Tr>
                          ))}
                        </Table.Tbody>
                      </Table>
                    </Table.ScrollContainer>

                    <Group justify="flex-end">
                      <Anchor href="/notices" size="xs" c="dimmed">
                        Open-Source Licenses &amp; Notices
                      </Anchor>
                    </Group>
                  </Stack>
                </Card>
              </>
            ) : null}
          </Stack>
        </Container>
      </AppShell.Main>
    </AppShell>
  );
}
