import { Image, useComputedColorScheme } from '@mantine/core';

interface LockPinLogoProps {
  height?: number;
}

export function LockPinLogo({ height = 40 }: LockPinLogoProps) {
  const colorScheme = useComputedColorScheme('light', {
    getInitialValueInEffect: true,
  });
  const src = colorScheme === 'dark' ? '/logo-dark.svg' : '/logo.svg';

  return <Image src={src} alt="LockPin" h={height} w="auto" fit="contain" />;
}
