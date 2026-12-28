# LockPin Brand Identity & Usage Guidelines

**Version 1.0** · Apache-2.0 Licensed Assets · Self-Hosted OpenID Connect Identity Provider & Application Portal

---

## 1. Brand Essence & Voice

**LockPin** (`lockpin`) represents mechanical certainty in software authentication: a precision lock cylinder whose tumbler pins align cleanly at the shear line. Unlike sprawling enterprise IAM platforms, LockPin looks, reads, and operates like dependable physical hardware.

- **Tagline:** *Open-Source Identity & SSO* (or *Identity without the complexity.*)
- **Login Button Copy:** `Sign in with LockPin`
- **Tone of Voice:** Direct, calm, and technically exact. State outcomes and security status plainly without marketing buzzwords, exclamation marks, or ambiguous jargon.

---

## 2. Logo Anatomy & Asset Matrix

The LockPin mark combines three purposeful geometric elements:
1. **The Beveled Octagon Housing:** Eight machined outer facets and eight inner bezel slopes divided cleanly along the vertical axis—**Cobalt Cylinder (`#1E5AA8`)** on the left and **Tumbler Gold (`#E09F24`)** on the right—framed in crisp **Deep Slate (`#141D26`)** vector linework.
2. **The Circular Cylinder Core:** Concentric machined cobalt rings anchoring the keyway.
3. **The Warded Keyhole & Tumbler Pin:** A dark-slate keyway housing a four-part golden driver pin, shear-line collar, notched key-pin shaft, and pointed tip.

| File | Dimensions / Aspect | Background | Primary Use |
| :--- | :--- | :--- | :--- |
| `svg/logo.svg` | `600 x 660` (Vector) | Transparent | Light-mode `/login` card, light documentation, print |
| `svg/logo-dark.svg` | `600 x 660` (Vector) | Transparent | Dark-mode `/login` card and dark hero surfaces (`#F5F6F3` wordmark) |
| `svg/logo-horizontal-dark.svg` | `1200 x 420` (Vector) | `#141D26` | GitHub `README.md` hero banner, release announcements, OpenGraph cards |
| `svg/logo-horizontal-light.svg` | `980 x 320` (Vector) | Transparent | App top navigation bar (light theme) and technical docs |
| `svg/favicon.svg` | `512 x 512` (Vector) | Transparent | Browser tab SVG favicon (`ui/public/favicon.svg`) and small UI badges |
| `svg/app-icon-dark.svg` | `512 x 512` (Vector) | `#141D26` Tile | PWA tile, macOS/Linux desktop launcher, homelab dashboard tile |

> **Zero External Font Dependency:** All SVG logo lockups convert the `"LockPin"` wordmark and `"Open-Source Identity & SSO"` subline into native Bezier `<path>` outlines so they render identically across browsers, GitHub READMEs, CLI tools, and OS previews even when web fonts are not installed.

---

## 3. Clear Space, Sizing & Guardrails

- **Clear Space:** Maintain a minimum padding around the emblem equal to **20% of the octagon's height** (roughly the width of the outer beveled rim) on all four sides.
- **Minimum Sizes:**
  - **Full Vertical/Horizontal Lockup (with wordmark):** Minimum height `32 px` (`24 pt` print).
  - **Standalone Emblem (`favicon.svg`):** Scales cleanly down to `16 x 16 px` browser favicons. Below `24 px`, always use `favicon.svg` or `favicon.ico` without the wordmark.

### Do
- Use the unaltered vector files from `svg/` on solid **Deep Slate (`#141D26`)**, **Porcelain Mist (`#F5F6F3`)**, or pure white (`#FFFFFF`) surfaces.
- Switch to `logo-dark.svg` or `logo-horizontal-dark.svg` whenever the background luminance is below 40%.
- Keep the `"Sign in with LockPin"` button icon left-aligned using `favicon.svg` at `20 x 20 px` with `8–10 px` gap before the label.

### Don't
- Never rotate the octagon (its top and bottom edges must stay horizontal so the vertical cobalt/gold shear line remains plumb).
- Never apply drop shadows, neon outer glows, 3D perspective extrusions, or gradients across the flat facets.
- Never recolor the cobalt/gold split or replace the central tumbler pin with a generic padlock shackle.

---

## 4. Color System & Contrast Rules

| Swatch Name | Hex | RGB | Role & UI Placement |
| :--- | :--- | :--- | :--- |
| **Deep Slate** | `#141D26` | `20, 29, 38` | Dark-mode app shell, vector linework, primary body/heading ink on light surfaces |
| **Cobalt Cylinder** | `#1E5AA8` | `30, 90, 168` | Left octagon facets, cylinder core, primary submit buttons, focus rings |
| **Tumbler Gold** | `#E09F24` | `224, 159, 36` | Right octagon facets, tumbler pin, Passkey / WebAuthn / MFA verified badges |
| **Porcelain Mist** | `#F5F6F3` | `245, 246, 243` | Light-mode page backdrop, dark-mode display wordmark and primary text |
| **Slate Steel** | `#8FA8C8` | `143, 168, 200` | Dark-mode secondary text, captions, and horizontal banner subline |

### Accessibility & Contrast Notes (WCAG 2.1 AA/AAA)
- `#141D26` text on `#F5F6F3` background: **15.8 : 1** (AAA)
- `#FFFFFF` text on `#1E5AA8` primary button: **6.7 : 1** (AA / AAA Large)
- `#141D26` text on `#E09F24` gold badge: **8.6 : 1** (AAA) — *Always pair `#E09F24` badge fills with `#141D26` dark ink rather than white text.*

---

## 5. Typography Hierarchy

All three typefaces are 100% open-source (SIL Open Font License 1.1) and self-hostable via Vite/Fontsource so LockPin makes zero runtime calls to Google Fonts CDNs:

1. **Headings & Brand Display — `Plus Jakarta Sans` (`700` Bold / `800` ExtraBold)**
   - Used for `/login` card titles, portal section headers, and application tile titles.
   - Recommended packages: `@fontsource/plus-jakarta-sans`
2. **UI Body & Form Controls — `Inter` (`400` Regular / `500` Medium / `600` SemiBold)**
   - Used for form labels, table rows, consent descriptions, and inline validation messages.
   - Recommended packages: `@fontsource/inter`
3. **Identifiers, Secrets & Audit Logs — `JetBrains Mono` (`500` Medium)**
   - Used for OIDC `client_id` values, `issuer` URLs, SHA-256 fingerprints, recovery codes, and CLI snippets.
   - Recommended packages: `@fontsource/jetbrains-mono`

---

## 6. Quick Integration into LockPin (`ui/`)

1. Copy `svg/favicon.svg`, `svg/logo.svg`, `svg/logo-dark.svg`, `png/favicon.ico`, `png/apple-touch-icon.png`, `png/icon-192x192.png`, `png/icon-512x512.png`, and `tokens/site.webmanifest` into `ui/public/`.
2. Copy `tokens/theme.ts` to `ui/src/theme.ts` and `tokens/variables.css` to `ui/src/styles/variables.css`.
3. Add the favicon and manifest links to `ui/index.html`:

```html
<link rel="icon" href="/favicon.ico" sizes="48x48" />
<link rel="icon" href="/favicon.svg" sizes="any" type="image/svg+xml" />
<link rel="apple-touch-icon" href="/apple-touch-icon.png" />
<link rel="manifest" href="/site.webmanifest" />
<meta name="theme-color" content="#141D26" />
```
