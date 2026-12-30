import { Image, useComputedColorScheme } from '@mantine/core';

interface LockPinLogoProps {
  height?: number;
  variant?: 'full' | 'icon';
}

export function LockPinLogo({ height = 40, variant = 'full' }: LockPinLogoProps) {
  const colorScheme = useComputedColorScheme('light', {
    getInitialValueInEffect: true,
  });

  if (variant === 'icon') {
    return (
      <Image
        src="/icon-192x192.png"
        alt="LockPin"
        h={height}
        w={height}
        fit="contain"
        radius="sm"
      />
    );
  }

  const src = colorScheme === 'dark' ? '/logo-dark.svg' : '/logo.svg';

  return <Image src={src} alt="LockPin" h={height} w="auto" fit="contain" />;
}
