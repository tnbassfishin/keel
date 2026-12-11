# Security Policy

## Architecture & Threat Model

**Keel** (built on `@secondts/bark`) has undergone **3 full security audit passes (24 remediations)** and is designed around strict client-side self-custody and defense-in-depth:

- **Keys stay in the browser — never retained in JS heap:** BIP-39 mnemonics are generated inside `@secondts/bark` WebAssembly and stored in IndexedDB encrypted with **`keel-vault-v2` (PBKDF2-SHA256 with 600,000 iterations + AES-256-GCM + AAD header binding)** (with backwards-compatible decryption for legacy `v1` capsules). After unlock, plaintext mnemonics are not retained in application state or on the WASM session wrapper; Vault Unlock, Seed Checkup, and Recovery Capsule export share progressive passphrase backoff (`0.5s → 5s`) and clear transient words on close.
- **Persistent Encrypted Local Guardian & Complete Wipe:** Local pre-signed exit snapshots cached in IndexedDB are encrypted at rest with a deterministic, non-extractable HKDF-SHA256 AES-256-GCM key derived from the vault's encrypted `watchtowerSecret` (surviving browser restarts while staying encrypted on disk). Wiping or switching wallets clears all underlying Bark/BDK IndexedDB databases (`bark-zl-ark-*`, `bark-zl-onchain-*`) and cancels any pending send undo timers.
- **Inactivity Auto-Lock, BDK Address Preservation & Send Guards:** Unlocked sessions auto-lock after 15 minutes and serialize WASM teardown via a lifecycle mutex awaiting daemon shutdown. Active BDK on-chain addresses are cached per network to prevent BIP-86 gap-limit exhaustion across polls. Outbound payments freeze the validated intent via a monotonic sequence guard, lock authoritative BOLT11/BIP-321 invoice amounts, verify BIP-173/BIP-350 Bech32/Bech32m address checksums, enforce 5 MB capsule / 15 MB QR image upload caps, and require explicit confirmation for Cold Offboard and wipes.
- **XSS, Homoglyph & CSP Hardening:** Strict Content Security Policy (`object-src 'none'`, `form-action 'none'`, `worker-src 'self'`, `no-referrer`; explicit host-restricted `connect-src` in self-hosted `nginx.conf`), strict HTML escaping, Cyrillic/zero-width destination spoofing detection, and strict integer satoshi bounds (`<= 21,000,000 BTC`).
- **Zero-Trust Pre-Signed Exit Watchtower:** [watchtower/server.js](watchtower/server.js) never receives private keys or mnemonics (HTTP `400`), enforces **mandatory Bearer authentication (>= 32 chars)** using a random 256-bit vault-stored secret (`vaultId` derived from that secret), requires HTTPS for remote Watchtower URLs in [src/watchtower-client.js](src/watchtower-client.js) while omitting `Authorization` on `/health`, validates VTXOs/txHex/`triggerLeadBlocks`/`encryptedCapsule`, restricts Esplora URLs via an explicit HTTPS allowlist, serializes concurrent `checkVault`/`POST /sync` operations per vault with a non-overlapping sweep guard, tracks multi-wave exit confirmations with a 10-minute cooldown, isolates vaults into atomic `0600` files with `WATCHTOWER_MAX_VAULTS` & optional `WATCHTOWER_REGISTRATION_KEY`, and only honors `X-Forwarded-For` from private/loopback proxy peers when `TRUST_PROXY=1` (default `0` in standalone Docker).
- **Supply Chain, Runtime WASM Integrity & Automated Updates:** `@secondts/bark` WebAssembly is verified against its pinned SHA-256 digest at **both build time** ([scripts/sync-wasm.mjs](scripts/sync-wasm.mjs)) **and runtime** ([src/bark-wasm-engine.js](src/bark-wasm-engine.js)) before instantiation, and [public/sw.js](public/sw.js) keys its offline cache to the pinned WASM hash prefix. Docker builds use pinned base images with `npm ci --ignore-scripts`, all GitHub Actions are pinned to immutable 40-char Node-24-native commit SHAs, and `.github/dependabot.yml` checks npm, Actions, and Docker weekly.

## Mainnet Guidance

Always test on **Bitcoin Signet** first. Before holding significant Mainnet BTC:
1. Back up your 12-word BIP-39 phrase offline and complete the **3-Word Seed Checkup**.
2. Export an AES-256-GCM `.keelvault` Recovery Capsule with a strong passphrase (10+ characters on Mainnet).
3. Fund a dedicated Taproot **L1 Exit Fee Reserve** and optionally deploy your own 24/7 Watchtower (consider setting `WATCHTOWER_REGISTRATION_KEY` on public deployments).

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on this repository rather than opening a public issue.
