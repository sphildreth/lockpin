import { useEffect, useState } from 'react';
import {
  Anchor,
  Badge,
  Code,
  Group,
  Modal,
  Paper,
  Stack,
  Text,
} from '@mantine/core';
import { IconLock, IconShieldCheck, IconWorld } from '@tabler/icons-react';

interface PublicAboutInfo {
  display_name: string;
  version?: string;
  canonical_origin: string;
  capabilities: string[];
  cookie_notice: string;
  tier2_callout: string;
}

const STATIC_DEFAULTS: PublicAboutInfo = {
  display_name: 'LockPin',
  version: '',
  canonical_origin: '',
  capabilities: [
    'OpenID Connect Core',
    'OAuth 2.0 + S256 PKCE (Required by Default)',
    'Phishing-Resistant WebAuthn / Passkeys',
    'Strict Session Isolation',
  ],
  cookie_notice:
    'Only strictly necessary, HttpOnly cryptographic session cookies are used for authentication — no third-party tracking.',
  tier2_callout:
    'Sign in to view live system security attestations and your active session posture.',
};

export function PublicTrustFooter() {
  const [opened, setOpened] = useState(false);
  const [info, setInfo] = useState<PublicAboutInfo>(STATIC_DEFAULTS);

  useEffect(() => {
    let active = true;
    fetch('/api/about/public', { credentials: 'same-origin' })
      .then((res) => {
        if (!res.ok) return null;
        return res.json() as Promise<Partial<PublicAboutInfo>>;
      })
      .then((data) => {
        if (!active || !data) return;
        setInfo({
          display_name: data.display_name || STATIC_DEFAULTS.display_name,
          version: data.version || '',
          // Never fall back to window.location.origin; strictly display server-configured origin.
          canonical_origin: data.canonical_origin || '',
          capabilities:
            Array.isArray(data.capabilities) && data.capabilities.length > 0
              ? data.capabilities
              : STATIC_DEFAULTS.capabilities,
          cookie_notice: data.cookie_notice || STATIC_DEFAULTS.cookie_notice,
          tier2_callout: data.tier2_callout || STATIC_DEFAULTS.tier2_callout,
        });
      })
      .catch(() => {
        // Keep static defaults without reflecting client-controlled Host headers.
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <>
      <Group justify="center" gap="xs" mt="xs" wrap="wrap">
        <Text size="xs" c="dimmed">
          {info.display_name}
          {info.version ? ` v${info.version.replace(/^v/, '')}` : ''}
        </Text>
        <Text size="xs" c="dimmed" aria-hidden="true">
          ·
        </Text>
        <Anchor
          component="button"
          type="button"
          size="xs"
          c="dimmed"
          onClick={() => setOpened(true)}
        >
          Security &amp; Standards
        </Anchor>
        <Text size="xs" c="dimmed" aria-hidden="true">
          ·
        </Text>
        <Anchor href="/notices" size="xs" c="dimmed">
          Licenses &amp; Notices
        </Anchor>
      </Group>

      <Modal
        opened={opened}
        onClose={() => setOpened(false)}
        title={
          <Group gap="xs">
            <IconShieldCheck size={18} />
            <Text fw={600}>{info.display_name} — Security &amp; Standards</Text>
          </Group>
        }
        size="md"
        centered
      >
        <Stack gap="md">
          <Paper withBorder p="sm" radius="md">
            <Stack gap={4}>
              <Group gap={6}>
                {info.canonical_origin.startsWith('https://') ? (
                  <IconLock size={14} />
                ) : (
                  <IconWorld size={14} />
                )}
                <Text size="xs" fw={600} tt="uppercase" c="dimmed">
                  Expected Login Origin
                </Text>
              </Group>
              {info.canonical_origin ? (
                <Code block>{info.canonical_origin}</Code>
              ) : (
                <Text size="xs" c="dimmed">
                  Configured canonical origin unavailable.
                </Text>
              )}
              <Text size="xs" c="dimmed">
                Verify your browser address bar matches this configured domain. Passkeys and
                WebAuthn credentials are cryptographically bound to it.
              </Text>
            </Stack>
          </Paper>

          <Stack gap={6}>
            <Text size="xs" fw={600} tt="uppercase" c="dimmed">
              Protocol Summary
            </Text>
            <Group gap="xs">
              {info.capabilities.map((cap) => (
                <Badge key={cap} variant="light" color="cobalt" size="sm" radius="sm">
                  {cap}
                </Badge>
              ))}
            </Group>
          </Stack>

          <Stack gap={4}>
            <Text size="xs" fw={600} tt="uppercase" c="dimmed">
              Cookie &amp; Privacy Notice
            </Text>
            <Text size="xs" c="dimmed">
              {info.cookie_notice}
            </Text>
          </Stack>

          <Paper withBorder bg="transparent" p="xs" radius="sm">
            <Text size="xs" c="dimmed" ta="center">
              {info.tier2_callout}
            </Text>
          </Paper>
        </Stack>
      </Modal>
    </>
  );
}
