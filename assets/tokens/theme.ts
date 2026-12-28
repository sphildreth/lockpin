// LockPin Mantine v7 Theme — Drop into ui/src/theme.ts (Apache-2.0)
import { createTheme, MantineColorsTuple } from '@mantine/core';

export const cobaltCylinder: MantineColorsTuple = [
  '#eaf1fb',
  '#d3e0f4',
  '#a5bfeb',
  '#749ce3',
  '#4b7fdd',
  '#326dd9',
  '#1e5aa8', // Primary (#1E5AA8)
  '#184a8c',
  '#113b71',
  '#0a2b57',
];

export const tumblerGold: MantineColorsTuple = [
  '#fdf6e7',
  '#f8e9ca',
  '#f1d296',
  '#eab95e',
  '#e4a635',
  '#e09f24', // Accent (#E09F24)
  '#c78817',
  '#a67010',
  '#85580a',
  '#664204',
];

export const deepSlate: MantineColorsTuple = [
  '#f5f6f3',
  '#e4e8ee',
  '#c7d0dc',
  '#8fa8c8',
  '#5f7691',
  '#3d4f63',
  '#273545',
  '#1c2733',
  '#141d26', // Core Dark Surface (#141D26)
  '#0d131a',
];

export const lockpinTheme = createTheme({
  primaryColor: 'cobalt',
  primaryShade: { light: 6, dark: 5 },
  colors: {
    cobalt: cobaltCylinder,
    tumbler: tumblerGold,
    dark: deepSlate,
  },
  black: '#141D26',
  white: '#FFFFFF',
  fontFamily: 'Inter, system-ui, -apple-system, sans-serif',
  fontFamilyMonospace: 'JetBrains Mono, ui-monospace, SFMono-Regular, monospace',
  headings: {
    fontFamily: 'Plus Jakarta Sans, Inter, system-ui, sans-serif',
    fontWeight: '700',
  },
  defaultRadius: 'md',
});
