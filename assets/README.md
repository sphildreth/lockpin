# LockPin Brand Package (`v1.0`)

This archive contains the complete visual identity, production vector SVGs, raster icons, design tokens, and Mantine theme files for **LockPin** (`lockpin`). All original brand assets and code files in this bundle are licensed under **Apache-2.0**.

## Directory Layout

- `svg/`
  - `logo.svg` — Primary vertical lockup on transparent background (`#141D26` wordmark, pure outlined paths)
  - `logo-dark.svg` — Vertical lockup for dark surfaces (`#F5F6F3` wordmark, pure outlined paths)
  - `logo-horizontal-dark.svg` — Dark-mode GitHub README / hero banner (`1200x420`)
  - `logo-horizontal-light.svg` — Light-mode horizontal header lockup (transparent)
  - `favicon.svg` — Standalone beveled octagon keyhole emblem (`512x512` viewBox, transparent outside emblem)
  - `app-icon-dark.svg` — Rounded dark-slate (`#141D26`) app launcher icon
- `png/`
  - `favicon.ico` — Multi-resolution (`16x16`, `32x32`, `48x48`) legacy favicon
  - `favicon-16x16.png`, `favicon-32x32.png`, `favicon-64x64.png`
  - `apple-touch-icon.png` (`180x180`)
  - `icon-192x192.png`, `icon-256x256.png`, `icon-512x512.png`
  - `logo-primary-transparent-1024.png` — High-resolution transparent PNG lockup
  - `readme-banner-dark-1200x420.png` — Rasterized dark hero header banner
- `tokens/`
  - `theme.ts` — Drop-in React + Mantine v7 `createTheme` configuration (`ui/src/theme.ts`)
  - `variables.css` — Light & dark mode CSS custom properties
  - `design-tokens.json` — W3C-format JSON design tokens
  - `site.webmanifest` — Web app manifest for `ui/public/`
- `docs/`
  - `BRAND_GUIDELINES.md` — Full Markdown brand usage guide, WCAG contrast table, and integration snippets
  - `LockPin-Brand-Guidelines.pdf` — Printable 2-page visual brand guidelines book
  - `brand-specimen.html` — Interactive offline HTML visual specimen sheet
- `reference-sheets/`
  - High-resolution concept and style reference boards from initial brand exploration
