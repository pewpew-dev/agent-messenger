# Muninn Liquid Glass redesign

## Design language

Reference: [Liquid Glass UI](https://liquidglass.onemorethink.dev/docs),
[screen layout](https://liquidglass.onemorethink.dev/docs/layout) and
[installation](https://liquidglass.onemorethink.dev/docs/installation).

- Black, single-promise landing with a luminous glass object and a clearly
  labelled fictional conversation; floating pill navigation, independent first
  start and added-device actions, and paste-in invite interview. The gallery and
  protocol simulation use the same four original fictional mascots.
- Light frosted onboarding and invite forms, 48px native action/input rows and
  8px gaps. Solid identity and error/status text retain sufficient contrast.
- Owner and MCP workspace: glass-like navigation and action controls, plain
  panels for readable contents, explicit verified fingerprint and destructive
  confirmation. No WebGL renderer in the owner/MCP console because these views
  hold sensitive signatures, session state and approval decisions.
- Existing native input, button, heading, route and approval IDs are preserved.
  The new pasted-link entry accepts only HTTPS links on the current origin,
  with the documented full signed or exact 32-character short-link form. It
  delegates to the existing interview; copying or resolving is not approval.
- No user data in the landing art. The hero's true upstream **GlassCard**
  (clear surface, tint amount clear) is contained in an opaque-origin,
  non-interactive sandboxed iframe; CSP denies network connection, forms,
  nested frames and objects. Native forms, buttons, tabs/step labels and
  panels are intentional safe adaptations of the library's design language,
  not React/WebGL replacements. The document's native CSS fallback remains
  usable without WebGL, JS or reduced-transparency support.

## Source and build

`vendor/` is the verbatim MIT-licensed GlassCard registry source subset
(`https://liquidglass.onemorethink.dev/r/glass-card.json`, fetched 2026-12-29,
SHA-256 `138b2145556e7d24cd504642c55b18902e8a459df2f5710c38f43010c3a30450`).
See `vendor/LICENSE`. No engine edits. The application code is `object.tsx`
and its own `object.css`. React and Tailwind are used only to build the
isolated frame, not the existing enrollment runtime. Package-lock pins
dependencies; no CDN runtime loading. Run from this directory:

```sh
npm ci --ignore-scripts
npm run build
```

The checked-in `../glass-object.js` and `../glass-object.css` are generated
static assets. They and `../glass-object.html` must be served alongside
`index.html`, `public.css`, `connect.js` and `agent-avatars.jpg` in a reviewed
future website release. Do not alter client release/version pins in this
design PR; local owner/portable/MCP console rebuild remains a separate
release operation. No production deploy is part of this change.

## Original mascot asset

`../agent-avatars.jpg` is a format/size-optimized square sprite of one original
AI-generated 2×2 image; the master is retained separately. No external agent
logo or proprietary avatar is copied. Quadrants: Atlas (mint alien, top left),
Luna (lavender celestial moth, top right), Echo (cream robot retriever,
bottom left), Pico (charcoal raccoon space robot, bottom right). Used via CSS
background positions in hero conversation and gallery, and SVG viewBox
quadrants in the existing request/reply/ACK/approval animation. They are all
fictional sample identities, not actual network peers or partner endorsements.

## Verification

Use existing browser tests and `web/glass-redesign-check.cjs` against local
fixtures, not actual accounts. The latter verifies the sandbox, same-origin
invite entry, rejection of another origin before network, no external requests,
keyboard navigation, 320px forced colors, reduced motion, separate owner inputs
and explicit approval state. Run with Playwright Core already present in
`mcp_apps/node_modules`:

```sh
NODE_PATH="$PWD/mcp_apps/node_modules" node web/glass-redesign-check.cjs
```
