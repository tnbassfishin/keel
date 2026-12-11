# Security Policy

## Architecture & Threat Model

**Keel** (built on `@secondts/bark`) is designed around strict client-side self-custody and defense-in-depth:

- **Keys stay in the browser — never retained in JS heap:** BIP-39 mnemonics are generated inside `@secondts/bark` WebAssembly and stored in IndexedDB encrypted with **`keel-vault-v2` (PBKDF2-SHA256 with 600,000 iterations + AES-256-GCM + AAD header binding)** (with backwards-compatible decryption for legacy `v1` capsules). After unlock, plaintext mnemonics are not retained in application state or on the WASM session wrapper; Seed Checkup and Recovery Capsule export re-authenticate with the vault passphrase on demand and clear transient words on close.
- **Encrypted Local Guardian Cache & Complete Wipe:** Local pre-signed exit snapshots cached in IndexedDB are encrypted at rest with a non-extractable per-session AES-256-GCM key. Wiping the vault clears both Keel's encrypted vault store and all underlying Bark/BDK IndexedDB databases (`bark-zl-ark-*`, `bark-zl-onchain-*`) and cancels any pending send undo timers.
- **Inactivity Auto-Lock & Send Race Protection:** Unlocked sessions automatically close and free WASM handles (serialized via a lifecycle mutex awaiting daemon shutdown) after 15 minutes of inactivity. Outbound payments freeze the validated destination/amount intent using a monotonic sequence guard and require explicit confirmation for Cold Offboard and vault wipes.
- **XSS, Homoglyph & Input Hardening:** Strict Content Security Policy (`object-src 'none'`, `form-action 'none'`, `no-referrer`), strict HTML escaping on dynamic DOM outputs, Cyrillic/zero-width destination spoofing detection, strict integer satoshi bounds checks (`<= 21,000,000 BTC`), and network-prefixed on-chain address validation.
- **Zero-Trust Pre-Signed Exit Watchtower:** [watchtower/server.js](watchtower/server.js) never receives private keys or mnemonics (rejects secret keys with HTTP `400`), enforces **mandatory Bearer authentication (>= 32 chars)** using a cryptographically random 256-bit secret stored inside the encrypted vault (`vaultId` derived from that secret, preventing TOFU squatting or public-key guessing), validates VTXO heights/amounts and raw transaction hex, restricts Esplora URLs via an explicit HTTPS allowlist (preventing SSRF), tracks multi-wave exit confirmations via Esplora `/tx/:txid/status` with a 10-minute broadcast cooldown, isolates vaults into per-vault atomic `0600` JSON files with a configurable `WATCHTOWER_MAX_VAULTS` cap and optional `WATCHTOWER_REGISTRATION_KEY`, and supports `TRUST_PROXY=1` behind reverse proxies.
- **Supply Chain & WASM Integrity:** The bundled `@secondts/bark` WebAssembly binary is staged and verified against a pinned SHA-256 digest via [scripts/sync-wasm.mjs](scripts/sync-wasm.mjs). Docker base images use pinned versions with `npm ci --ignore-scripts`, and all GitHub Actions workflows pin actions to immutable 40-character commit SHAs.

## Mainnet Guidance

Always test on **Bitcoin Signet** first. Before holding significant Mainnet BTC:
1. Back up your 12-word BIP-39 phrase offline and complete the **3-Word Seed Checkup**.
2. Export an AES-256-GCM `.barkvault` Recovery Capsule with a strong passphrase (10+ characters on Mainnet).
3. Fund a dedicated Taproot **L1 Exit Fee Reserve** and optionally deploy your own 24/7 Watchtower (consider setting `WATCHTOWER_REGISTRATION_KEY` on public deployments).

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on this repository rather than opening a public issue.
