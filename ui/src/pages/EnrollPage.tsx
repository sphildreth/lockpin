import { useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Center,
  Container,
  PasswordInput,
  Stack,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { IconAlertCircle, IconUserPlus } from '@tabler/icons-react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { ApiError, apiRequest, fetchSession } from '../api';
import { LockPinLogo } from '../components/LockPinLogo';
import { PublicTrustFooter } from '../components/PublicTrustFooter';

export function EnrollPage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const token = params.get('token') || '';
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void fetchSession();
  }, []);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      await apiRequest('/api/v1/auth/enroll', {
        method: 'POST',
        body: JSON.stringify({
          token,
          username,
          display_name: displayName || username,
          email,
          password,
        }),
      });
      navigate('/account/security', { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Enrollment failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Center mih="100vh" bg="var(--mantine-color-default-hover)" p="md">
      <Container size={440} w="100%">
        <Card withBorder shadow="sm" radius="md" p="xl">
          <Stack gap="md">
            <Center>
              <LockPinLogo height={44} />
            </Center>
            <Title order={3} ta="center">Complete Account Enrollment</Title>
            {!token && (
              <Alert icon={<IconAlertCircle size={16} />} color="orange" variant="light">
                Missing invitation token in URL. Open the full enrollment link provided by your administrator.
              </Alert>
            )}
            {error && (
              <Alert icon={<IconAlertCircle size={16} />} color="red" variant="light" role="alert">
                {error}
              </Alert>
            )}
            <form onSubmit={onSubmit}>
              <Stack gap="sm">
                <TextInput
                  label="Username"
                  required
                  value={username}
                  onChange={(e) => setUsername(e.currentTarget.value)}
                />
                <TextInput
                  label="Display name"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.currentTarget.value)}
                />
                <TextInput
                  label="Email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.currentTarget.value)}
                />
                <PasswordInput
                  label="Password (minimum 12 characters)"
                  autoComplete="new-password"
                  required
                  minLength={12}
                  value={password}
                  onChange={(e) => setPassword(e.currentTarget.value)}
                />
                <Button
                  type="submit"
                  leftSection={<IconUserPlus size={16} />}
                  loading={busy}
                  disabled={!token}
                  fullWidth
                >
                  Create account
                </Button>
              </Stack>
            </form>
            <Text size="xs" c="dimmed" ta="center">
              After creating your account you can register passkeys or an authenticator app.
            </Text>
            <PublicTrustFooter />
          </Stack>
        </Card>
      </Container>
    </Center>
  );
}
