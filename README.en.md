# SealMark

[中文](./README.md) | English

SealMark is a local-first, encrypted private bookmark vault extension for Chrome and Firefox / Zen. Once you set a master password, you can seal the current tab with the vault's public key without unlocking; viewing, editing, deleting, or exporting bookmarks requires unlocking with your master password.

## Features

- **Passwordless public-key capture:** Save the current tab into your encrypted local vault via keyboard shortcut or context menu while the vault stays locked.
- **Dual-mode UI:** Switch between the toolbar popup and a standalone floating mini-window.
- **Encrypted tags and inline editing:** Search bookmarks and edit titles, tags, and notes inline after unlocking; every field stays encrypted at rest.
- **Private-window open & save-and-close:** Open saved links directly in an incognito/private window, or encrypt the current tab and close it in one step.
- **Encrypted JSON backup & merge:** Export ciphertext-only JSON backups, restore directly from the setup screen, or import into an existing vault with same-key or cross-key merging.
- **Flexible auto-lock:** Lock automatically on a timer using RAM-only `storage.session`, lock immediately when the popup closes (`on-close`), or lock manually at any time.

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Alt+Shift+S` | Global shortcut: encrypt and save the current tab while locked |
| `/` | Focus the search input in the unlocked list |
| `↑` / `↓` | Move selection up or down in the bookmark list |
| `Cmd+L` / `Ctrl+L` | Lock the vault immediately |

## Encryption Model

- **Master key derivation:** Derives a 256-bit `AES-GCM` key-encryption key (KEK) from your master password using `PBKDF2-SHA256` (`600,000` iterations + a random 16-byte salt) to encrypt the `RSA-OAEP-2048` (`SHA-256`) private key.
- **Per-entry encryption:** Generates a fresh 256-bit `AES-256-GCM` data-encryption key (DEK) and random 12-byte IV for each bookmark to encrypt its URL, title, tags, notes, and timestamp, then wraps the DEK with the RSA public key.
- **Zero plaintext metadata:** No plaintext URL, title, tags, notes, or save timestamp is stored on disk; the unlocked private key lives only in memory-backed session storage or is discarded when the window closes.

See [SECURITY.md](./SECURITY.md) for the full threat model and security boundaries.

## Download Releases

Download prebuilt packages from [GitHub Releases](https://github.com/brownieexiaoo/sealmark/releases):

- **Chrome:** Download `sealmark-chrome-v*.zip`, unzip it, and load the extracted folder in `chrome://extensions`.
- **Firefox / Zen:** Download `sealmark-firefox-v*.xpi` and install it from file in `about:addons`.

## Installation

### Chrome

1. Unzip `sealmark-chrome-v*.zip` (or build locally to produce `dist/chrome`).
2. Open `chrome://extensions` and enable **Developer mode** in the top-right corner.
3. Click **Load unpacked** and select the extracted folder (or `dist/chrome`).

### Firefox / Zen (`.xpi` persistent install & data-preserving upgrades)

1. Download `sealmark-firefox-v*.xpi` from [GitHub Releases](https://github.com/brownieexiaoo/sealmark/releases) (or run `pnpm package` locally).
2. In a build that allows unsigned `.xpi` packages (such as Zen, Firefox Developer Edition, or Nightly with `xpinstall.signatures.required` set to `false` in `about:config`), open `about:addons`, click the gear icon, choose **Install Add-on From File...**, and select the `.xpi` file.
3. **Data-preserving upgrades:** SealMark pins its extension ID (`sealmark@local.extension`) in the manifest. To upgrade without losing encrypted data in `storage.local`, install the new `.xpi` directly over the existing version via **Install Add-on From File...** — **do not uninstall the old version first**. Exporting an encrypted JSON backup beforehand is recommended.

### Firefox / Zen (temporary load for development)

1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on...** and select `dist/firefox/manifest.json`.
3. Temporary add-ons are removed when the browser restarts and must be loaded again.

## Build, Test, and Package

Requires Node.js >= 20 and pnpm. From the `sealmark/` directory:

```sh
pnpm install   # Install dev dependencies (zero runtime dependencies)
pnpm check     # Typecheck + unit tests
pnpm test      # Run unit tests only
pnpm build     # Build both Chrome and Firefox/Zen targets
pnpm package   # Build and package .zip (Chrome) and .xpi (Firefox/Zen)
```

To build a single target, run `pnpm build:chrome` or `pnpm build:firefox`. Build outputs are written to `dist/chrome` and `dist/firefox`.

## Documentation & License

- Security architecture & vulnerability reporting: [SECURITY.md](./SECURITY.md)
- Contributing guide & project layout: [CONTRIBUTING.md](./CONTRIBUTING.md)
- Changelog: [CHANGELOG.md](./CHANGELOG.md)
- License: [MIT License](./LICENSE)
