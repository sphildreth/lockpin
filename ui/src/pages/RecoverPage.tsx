import { useState } from 'react';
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
import { useNavigate } from 'react-router-dom';
import { ApiError, apiRequest } from '../api';
import { LockPinLogo } from '../components/LockPinLogo';
import { PublicTrustFooter } from '../components/PublicTrustFooter';

interface AuthState {
  step: string;
  redirect_to?: string;
}

export function RecoverPage() {
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [recoveryCode, setRecoveryCode] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function onRecover(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const pwState = await apiRequest<AuthState>('/api/v1/auth/password', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });
      if (pwState.step === 'complete') {
        navigate(pwState.redirect_to || '/account/security');
        return;
      }
      const recState = await apiRequest<AuthState>('/api/v1/auth/recovery', {
        method: 'POST',
        body: JSON.stringify({ code: recoveryCode.trim() }),
      });
      if (recState.step === 'complete') {
        navigate(recState.redirect_to || '/account/security');
        return;
      }
      navigate('/login');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Account recovery failed');
    } finally {
      setLoading(false);
    }
  }

  return (
    <Center mih="100vh" bg="var(--mantine-color-default-hover)" p="md">
      <Container size={420} w="100%">
        <Card withBorder shadow="sm" p="xl">
          <Stack gap="md">
            <Center>
              <LockPinLogo height={36} />
            </Center>
            <Title order={3}>Account Recovery</Title>
            <Text size="sm" c="dimmed">
              Use a single-use recovery code along with your password to regain access and update your MFA factors. If you have lost your password as well, ask your LockPin administrator for a new enrollment link.
            </Text>
            {error && (
              <Alert color="red" variant="light" role="alert">
                {error}
              </Alert>
            )}
            <form onSubmit={(e) => void onRecover(e)}>
              <Stack gap="sm">
                <TextInput
                  label="Username"
                  value={username}
                  onChange={(e) => setUsername(e.currentTarget.value)}
                  required
                  autoComplete="username"
                />
                <PasswordInput
                  label="Password"
                  value={password}
                  onChange={(e) => setPassword(e.currentTarget.value)}
                  required
                  autoComplete="current-password"
                />
                <TextInput
                  label="Single-use recovery code"
                  placeholder="XXXX-XXXX"
                  value={recoveryCode}
                  onChange={(e) => setRecoveryCode(e.currentTarget.value)}
                  required
                  autoComplete="one-time-code"
                />
                <Button type="submit" loading={loading} fullWidth>
                  Recover &amp; sign in
                </Button>
              </Stack>
            </form>
            <Button variant="subtle" onClick={() => navigate('/login')}>
              Back to sign in
            </Button>
            <PublicTrustFooter />
          </Stack>
        </Card>
      </Container>
    </Center>
  );
}
