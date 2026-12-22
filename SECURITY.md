# Security Policy

## Cryptographic Design

SealMark uses the browser's built-in Web Crypto API with zero third-party cryptographic dependencies.

- **Key derivation:** Your master password is stretched with `PBKDF2-SHA256` at `600,000` iterations using a random 16-byte salt to derive a 256-bit `AES-GCM` key-encryption key (KEK).
- **Vault keypair:** On initialization, SealMark generates an `RSA-OAEP-2048` (`SHA-256`) keypair. The PKCS#8 private key is encrypted with the KEK using `AES-256-GCM` and a random 12-byte IV. The SPKI public key is stored in the vault metadata so new bookmarks can be sealed while the vault is locked.
- **Per-entry encryption:** Every bookmark generates a fresh 256-bit `AES-256-GCM` data-encryption key (DEK) and a random 12-byte IV. The DEK encrypts the serialized bookmark payload, and the DEK itself is wrapped with the vault's `RSA-OAEP-2048` public key.
- **Zero plaintext bookmark metadata:** URLs, titles, tags, notes, and `savedAt` timestamps are serialized together inside the `AES-256-GCM` ciphertext. Stored entries contain only a random UUID (`id`), format version (`v`), `wrappedKey`, `iv`, and `ciphertext`.

## Session & Window Isolation

- **RAM-only unlocked state:** When unlocked with a timed auto-lock duration, the decrypted private key is held in `storage.session` (memory-only, never persisted to disk) and cleared automatically when the timer expires or the browser closes.
- **`on-close` lock mode:** You can configure SealMark to discard the unlocked key immediately when the extension popup or floating window closes, avoiding any background session persistence.
- **Private-window isolation:** SealMark keeps private/incognito browsing isolated from normal windows and supports opening decrypted bookmarks directly in a private window without leaking plaintext URLs to normal browsing history.

## Threat Model & Limitations

SealMark is designed to protect saved bookmarks at rest in browser storage and in exported backup files, while allowing one-way encrypted capture without unlocking.

The following are **not** protected:

- **Weak master passwords against offline guessing:** If an attacker obtains your exported JSON backup or local extension storage, they can attempt offline brute-force attacks against the `PBKDF2-SHA256` key derivation. Use a strong, unique master password.
- **Compromised OS or browser runtime while unlocked:** If malware, a malicious privileged extension, or an attacker with physical access inspects browser memory or the active UI while the vault is unlocked, decrypted bookmarks and the in-memory private key can be read.
- **Traffic and structural metadata:** Entry count, ciphertext lengths, and vault-level timestamps (`createdAt`, `updatedAt`, and backup `exportedAt`) are not hidden.

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) or contact the repository maintainers directly. Include:

- Affected version and browser (Chrome, Firefox, or Zen)
- Reproduction steps or proof of concept
- Expected impact and any suggested remediation

We will acknowledge reports within 72 hours and coordinate a fix before public disclosure.
