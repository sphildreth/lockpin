import { Button, Card, Center, Container, Stack, Text, Title } from '@mantine/core';
import { useNavigate } from 'react-router-dom';

export function ConsentPage() {
  const navigate = useNavigate();
  return (
    <Center mih="100vh" bg="var(--mantine-color-default-hover)" p="md">
      <Container size={420} w="100%">
        <Card withBorder shadow="sm" p="xl">
          <Stack gap="md">
            <Title order={3}>Authorization</Title>
            <Text size="sm" c="dimmed">
              All assigned applications in this self-hosted LockPin instance are pre-approved by your administrator.
            </Text>
            <Button onClick={() => navigate('/account')}>Return to portal</Button>
          </Stack>
        </Card>
      </Container>
    </Center>
  );
}
