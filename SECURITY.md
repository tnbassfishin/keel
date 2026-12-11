# Security Policy

## Architecture & Threat Model

**Keel** (built on `@secondts/bark`) is designed around strict client-side self-custody:

- **Keys stay in the browser:** BIP-39 mnemonics are generated inside `@secondts/bark` WebAssembly and stored in IndexedDB encrypted with **PBKDF2-SHA256 (210,000 iterations) + AES-256-GCM**—never in plaintext `localStorage`.
- **Inactivity Auto-Lock:** Unlocked sessions automatically close and wipe in-memory secrets after 15 minutes of inactivity.
- **XSS & CSP Hardening:** Strict Content Security Policy (`object-src 'none'`, `form-action 'none'`, `no-referrer`) and strict HTML escaping on all dynamic DOM outputs.
- **Zero-Trust Watchtower:** [watchtower/server.js](watchtower/server.js) never receives private keys or mnemonics (rejects secret keys with HTTP `400`), restricts Esplora URLs via an explicit HTTPS allowlist (preventing SSRF), authenticates per-vault operations via timing-safe SHA-256 bearer hashes derived only from public wallet metadata, enforces 2 MB request caps and per-IP rate limits, and writes state atomically with `0600` permissions.

## Mainnet Guidance

Always test on **Bitcoin Signet** first. Before holding significant Mainnet BTC:
1. Back up your 12-word BIP-39 phrase offline and complete the **3-Word Seed Checkup**.
2. Export an AES-256-GCM `.barkvault` Recovery Capsule with a strong passphrase (10+ characters on Mainnet).
3. Fund a dedicated Taproot **L1 Exit Fee Reserve** and optionally deploy your own 24/7 Watchtower.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on this repository rather than opening a public issue.
