import { Button, Card, Center, Container, Stack, Text, Title } from '@mantine/core';
import { useNavigate } from 'react-router-dom';

export function RecoverPage() {
  const navigate = useNavigate();
  return (
    <Center mih="100vh" bg="var(--mantine-color-default-hover)" p="md">
      <Container size={420} w="100%">
        <Card withBorder shadow="sm" p="xl">
          <Stack gap="md">
            <Title order={3}>Account Recovery</Title>
            <Text size="sm" c="dimmed">
              If you have a single-use recovery code, enter it during the two-factor verification prompt on the sign-in page. Otherwise, ask your LockPin administrator to issue a new enrollment link.
            </Text>
            <Button onClick={() => navigate('/login')}>Back to sign in</Button>
          </Stack>
        </Card>
      </Container>
    </Center>
  );
}
