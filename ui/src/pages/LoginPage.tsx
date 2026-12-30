import { useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Center,
  Container,
  Divider,
  PasswordInput,
  Stack,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { IconAlertCircle, IconKey, IconLock, IconShieldLock } from '@tabler/icons-react';
import { useNavigate } from 'react-router-dom';
import { LockPinLogo } from '../components/LockPinLogo';
import { PublicTrustFooter } from '../components/PublicTrustFooter';
import {
  ApiError,
  apiRequest,
  base64urlToBytes,
  bytesToBase64url,
  fetchSession,
} from '../api';

interface TxState {
  tx_id: string;
  kind: string;
  step: 'identify' | 'authenticate' | 'mfa' | 'step_up_passkey' | 'consent' | 'complete';
  allowed_methods: string[];
  app_display_name?: string;
  app_icon_url?: string;
  username?: string;
  redirect_to?: string;
  reason?: string;
}

export function LoginPage() {
  const navigate = useNavigate();
  const [tx, setTx] = useState<TxState | null>(null);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [recoveryMode, setRecoveryMode] = useState(false);
  const [recoveryCode, setRecoveryCode] = useState('');
  const [appIconFailed, setAppIconFailed] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void (async () => {
      try {
        await fetchSession();
        const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
        const txRef = hashParams.get('tx') || '';
        let state: TxState;
        try {
          state = txRef
            ? await apiRequest<TxState>('/api/v1/auth/tx', {
                headers: { 'X-LockPin-Tx': txRef },
              })
            : await apiRequest<TxState>('/api/v1/auth/tx');
        } finally {
          if (txRef) {
            window.history.replaceState(null, '', window.location.pathname + window.location.search);
          }
        }
        if (state.step === 'complete' && state.redirect_to) {
          handleRedirect(state.redirect_to);
          return;
        }
        setTx(state);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to start login');
      }
    })();
  }, []);

  function handleRedirect(target: string) {
    if (target.startsWith('/oidc/') || target.startsWith('http://') || target.startsWith('https://')) {
      window.location.assign(target);
      return;
    }
    navigate(target, { replace: true });
  }

  async function onPasswordSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const next = await apiRequest<TxState>('/api/v1/auth/password', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });
      setPassword('');
      if (next.step === 'complete' && next.redirect_to) {
        handleRedirect(next.redirect_to);
        return;
      }
      setTx(next);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Sign-in failed');
    } finally {
      setBusy(false);
    }
  }

  async function onMFASubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const path = recoveryMode ? '/api/v1/auth/recovery' : '/api/v1/auth/totp';
      const body = recoveryMode ? { code: recoveryCode } : { code: totpCode };
      const next = await apiRequest<TxState>(path, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      if (next.step === 'complete' && next.redirect_to) {
        handleRedirect(next.redirect_to);
        return;
      }
      setTx(next);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Verification failed');
    } finally {
      setBusy(false);
    }
  }

  async function onPasskeyClick() {
    setError('');
    setBusy(true);
    try {
      const begin = await apiRequest<{ publicKey: Record<string, unknown> }>(
        '/api/v1/auth/webauthn/begin',
        { method: 'POST' },
      );
      const pk = begin.publicKey as unknown as {
        challenge: string;
        allowCredentials?: Array<{ id: string; type: PublicKeyCredentialType; transports?: AuthenticatorTransport[] }>;
        rpId?: string;
        timeout?: number;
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
      if (!assertion) {
        setError('Passkey ceremony cancelled');
        return;
      }
      const resp = assertion.response as AuthenticatorAssertionResponse;
      const next = await apiRequest<TxState>('/api/v1/auth/webauthn/finish', {
        method: 'POST',
        body: JSON.stringify({
          id: assertion.id,
          rawId: bytesToBase64url(assertion.rawId),
          type: assertion.type,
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
      if (next.step === 'complete' && next.redirect_to) {
        handleRedirect(next.redirect_to);
        return;
      }
      setTx(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passkey authentication failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Center mih="100vh" bg="var(--mantine-color-default-hover)" p="md">
      <Container size={420} w="100%">
        <Card withBorder shadow="sm" radius="md" p="xl">
          <Stack gap="md">
            <Center>
              <LockPinLogo height={120} />
            </Center>
            <Stack gap={2} ta="center">
              <Title order={3}>
                {tx?.step === 'step_up_passkey'
                  ? 'Verify your passkey'
                  : tx?.step === 'mfa'
                    ? 'Two-factor verification'
                    : 'Sign in'}
              </Title>
              {tx?.app_icon_url && !appIconFailed && (
                <Center mt={4} mb={2}>
                  <img
                    src={tx.app_icon_url}
                    alt={tx.app_display_name ? `${tx.app_display_name} logo` : 'Application logo'}
                    style={{ maxHeight: 48, maxWidth: 160, objectFit: 'contain', borderRadius: 6 }}
                    onError={() => setAppIconFailed(true)}
                  />
                </Center>
              )}
              {tx?.app_display_name && (
                <Text size="sm" c="dimmed">
                  Continue to <strong>{tx.app_display_name}</strong>
                </Text>
              )}
              {tx?.username && (tx.step === 'mfa' || tx.step === 'step_up_passkey') && (
                <Text size="xs" c="dimmed">
                  Account: {tx.username}
                </Text>
              )}
            </Stack>

            {error && (
              <Alert icon={<IconAlertCircle size={16} />} color="red" variant="light" role="alert">
                {error}
              </Alert>
            )}

            {(!tx || tx.step === 'identify' || tx.step === 'authenticate') && (
              <form onSubmit={onPasswordSubmit}>
                <Stack gap="sm">
                  <TextInput
                    label="Username"
                    autoComplete="username"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.currentTarget.value)}
                  />
                  <PasswordInput
                    label="Password"
                    autoComplete="current-password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.currentTarget.value)}
                  />
                  <Button type="submit" leftSection={<IconLock size={16} />} loading={busy} fullWidth>
                    Sign in
                  </Button>
                </Stack>
              </form>
            )}

            {(!tx || tx.step === 'identify' || tx.step === 'authenticate') &&
              tx?.allowed_methods?.includes('passkey') && (
                <>
                  <Divider label="or" labelPosition="center" />
                  <Button
                    variant="default"
                    leftSection={<IconKey size={16} />}
                    loading={busy}
                    onClick={onPasskeyClick}
                    fullWidth
                  >
                    Sign in with a passkey
                  </Button>
                </>
              )}

            {tx?.step === 'step_up_passkey' && (
              <Stack gap="sm">
                <Text size="sm" c="dimmed">
                  This application requires a fresh passkey verification.
                </Text>
                <Button
                  leftSection={<IconShieldLock size={16} />}
                  loading={busy}
                  onClick={onPasskeyClick}
                  fullWidth
                >
                  Verify passkey
                </Button>
              </Stack>
            )}

            {tx?.step === 'mfa' && (
              <Stack gap="sm">
                {tx.allowed_methods?.includes('passkey') && (
                  <Button
                    variant="light"
                    leftSection={<IconKey size={16} />}
                    loading={busy}
                    onClick={onPasskeyClick}
                    fullWidth
                  >
                    Verify with passkey
                  </Button>
                )}
                {tx.allowed_methods?.includes('totp') && (
                  <form onSubmit={onMFASubmit}>
                    <Stack gap="sm">
                      {!recoveryMode ? (
                        <TextInput
                          label="Authenticator code"
                          placeholder="123456"
                          inputMode="numeric"
                          autoComplete="one-time-code"
                          required
                          value={totpCode}
                          onChange={(e) => setTotpCode(e.currentTarget.value)}
                        />
                      ) : (
                        <TextInput
                          label="Recovery code"
                          placeholder="XXXXX-XXXXX"
                          required
                          value={recoveryCode}
                          onChange={(e) => setRecoveryCode(e.currentTarget.value)}
                        />
                      )}
                      <Button type="submit" loading={busy} fullWidth>
                        Verify
                      </Button>
                      <Button
                        variant="subtle"
                        size="xs"
                        onClick={() => setRecoveryMode((v) => !v)}
                      >
                        {recoveryMode ? 'Use authenticator app instead' : 'Use a recovery code'}
                      </Button>
                    </Stack>
                  </form>
                )}
              </Stack>
            )}

            <PublicTrustFooter />
          </Stack>
        </Card>
      </Container>
    </Center>
  );
}
