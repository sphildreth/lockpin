import { useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Center,
  Container,
  Group,
  Stack,
  Text,
  Title,
} from '@mantine/core';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { ApiError, apiRequest } from '../api';
import { LockPinLogo } from '../components/LockPinLogo';
import { PublicTrustFooter } from '../components/PublicTrustFooter';

interface TxInfo {
  tx_id: string;
  kind: string;
  step: string;
  app_display_name?: string;
  username?: string;
  redirect_to?: string;
}

export function ConsentPage() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const txID = params.get('tx') || '';
  const [tx, setTx] = useState<TxInfo | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!txID) return;
    apiRequest<TxInfo>(`/api/v1/auth/tx?tx=${encodeURIComponent(txID)}`)
      .then(setTx)
      .catch((err) => {
        setError(err instanceof ApiError ? err.message : 'Authorization request expired');
      });
  }, [txID]);

  return (
    <Center mih="100vh" bg="var(--mantine-color-default-hover)" p="md">
      <Container size={420} w="100%">
        <Card withBorder shadow="sm" p="xl">
          <Stack gap="md">
            <Center>
              <LockPinLogo height={36} />
            </Center>
            <Title order={3}>Authorize Application</Title>
            {error && (
              <Alert color="red" variant="light" role="alert">
                {error}
              </Alert>
            )}
            {tx ? (
              <>
                <Text size="sm">
                  Continue signing in{tx.username ? ` as ${tx.username}` : ''} to{' '}
                  <strong>{tx.app_display_name || 'this application'}</strong>?
                </Text>
                <Group justify="flex-end">
                  <Button variant="default" onClick={() => navigate('/account')}>
                    Cancel
                  </Button>
                  <Button
                    onClick={() => {
                      const target = tx.redirect_to || `/oidc/authorize/resume?tx=${encodeURIComponent(tx.tx_id)}`;
                      window.location.assign(target);
                    }}
                  >
                    Approve &amp; continue
                  </Button>
                </Group>
              </>
            ) : (
              <>
                <Text size="sm" c="dimmed">
                  All assigned applications in this self-hosted LockPin instance are pre-approved by your administrator.
                </Text>
                <Button onClick={() => navigate('/account')}>Return to portal</Button>
              </>
            )}
            <PublicTrustFooter />
          </Stack>
        </Card>
      </Container>
    </Center>
  );
}
