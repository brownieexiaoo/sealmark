# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-22

### Changed

- Updated Firefox Gecko add-on ID to `sealmark@brownieexiaoo.github.io` for Mozilla AMO signing.
- Added automated Mozilla AMO unlisted signing (`web-ext sign`) to the GitHub Release workflow so published `.xpi` packages install directly in standard Firefox and Zen Browser.

## [0.1.0] - 2026-12-22

### Added

- **Asymmetric passwordless drop-in:** Save the active tab while locked using `RSA-OAEP-2048` (`SHA-256`) public-key wrapping and per-entry `AES-256-GCM` encryption, via context menu or `Alt+Shift+S`.
- **Dual-browser MV3 build and packaging:** Unified Manifest V3 build for Chrome (`dist/chrome`) and Firefox/Zen (`dist/firefox`), plus `.zip` and `.xpi` release packaging.
- **Popup and floating mini-window modes:** Switch between standard toolbar dropdown popup and a floating mini-window.
- **Encrypted tags and full inline editing:** Organize bookmarks with encrypted tags and edit title, tags, and notes inline after unlocking.
- **Incognito open and seal-and-close tab:** Open saved bookmarks directly in a private/incognito window, or seal and close the current tab in one step.
- **Encrypted JSON backup and restore:** Export encrypted vault backups without exposing plaintext, merge backups using the same key or across different keys, and restore directly during initial setup.
- **Configurable auto-lock:** Lock manually (`Cmd/Ctrl+L`), automatically after a configured timeout using memory-only `storage.session`, or immediately via `on-close` mode.
