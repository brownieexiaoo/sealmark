# Contributing to SealMark

Thank you for your interest in contributing to SealMark.

## Prerequisites

- **Node.js** `>= 20`
- **pnpm**

## Project Layout

```text
sealmark/
├── src/
│   ├── core/        # Web Crypto primitives, vault logic, and shared types
│   ├── shared/      # Cross-browser WebExtension helpers and messaging
│   ├── background/  # Background service worker / script (context menus, shortcuts, lock timer)
│   └── popup/       # Popup and floating mini-window UI
├── scripts/         # Manifest generation, esbuild bundler, and .zip/.xpi packager
└── tests/           # Vitest unit tests
```

## Development Commands

```sh
pnpm install         # Install dev dependencies
pnpm check           # Run typecheck and unit tests
pnpm test            # Run Vitest suite
pnpm build           # Build Chrome (dist/chrome) and Firefox/Zen (dist/firefox)
pnpm package         # Build and package distributable .zip and .xpi archives
```

You can also target a single browser with `pnpm build:chrome` or `pnpm build:firefox`.

## Engineering Guidelines

- **Zero runtime dependencies:** SealMark ships with no runtime npm packages. Rely on standard Web APIs (Web Crypto, DOM) and Manifest V3 WebExtension APIs. `devDependencies` are reserved for TypeScript, esbuild, and Vitest.
- **Privacy invariants:** Never persist plaintext bookmark URLs, titles, tags, notes, or `savedAt` timestamps outside the encrypted payload, and never write decrypted key material to disk (`storage.local`).
- **Dual-browser parity:** Keep Chrome and Firefox/Zen Manifest V3 behavior aligned. Any manifest or browser API change should be verified against both targets.

## Pull Requests

1. Keep pull requests focused on a single feature or fix.
2. Add or update unit tests in `tests/` for changes to cryptography, vault storage, backup/restore, or session handling.
3. Run `pnpm check` and `pnpm build` before opening a PR.
4. Clearly describe the motivation, user-facing impact, and how you tested the change.
