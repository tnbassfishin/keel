<p align="center">
  <img src="./public/keel-logo.svg" width="96" height="96" alt="Keel Logo" />
</p>

<h1 align="center">Keel</h1>

<p align="center">
  <strong>Zero-Loss Bitcoin Wallet — Built on <a href="https://second.tech">Bark</a></strong><br/>
  Calm, self-custodial Ark, Lightning &amp; Layer 1 Bitcoin with automatic expiry protection, pre-signed emergency exits, and an offline-capable PWA.
</p>

<p align="center">
  <a href="https://tnbassfishin.github.io/keel/"><strong>Open Live Signet / Mainnet PWA &nearr;</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="https://github.com/tnbassfishin/keel/releases/tag/v1.3.0">v1.3.0 Release</a>
  &nbsp;&middot;&nbsp;
  <a href="https://github.com/tnbassfishin/keel/actions/workflows/ci.yml">CI Status</a>
  &nbsp;&middot;&nbsp;
  <a href="./SECURITY.md">Security Policy</a>
  &nbsp;&middot;&nbsp;
  <a href="./LICENSE">MIT License</a>
</p>

<p align="center">
  <img src="./docs/screenshots/keel-v1.3-desktop.png" alt="Keel v1.3.0 Desktop — Warm Paper Naval Chronometer Dashboard" width="100%" />
</p>

<p align="center">
  <img src="./docs/screenshots/keel-v1.3-mobile-dark.png" alt="Keel v1.3.0 Mobile — Dark Obsidian with Send · Scan · Receive and Unsinkable Checklist" width="44%" />
  &nbsp;&nbsp;&nbsp;
  <img src="./docs/screenshots/keel-v1.3-fiat-send.png" alt="Keel v1.3.0 Mobile — Live USD/Fiat to Sats Send Modal" width="44%" />
</p>

---

## Why Keel?

A ship's **keel** makes it self-righting and impossible to capsize. **Keel (`v1.3.0`)** applies the same engineering to self-custodial Bitcoin on the **Ark** protocol (`@secondts/bark` WebAssembly), designed as a **Naval Chronometer & Archival Ledger** with **5 completed security audit passes** and **zero Cloudflare dependencies**:

- **Real Bitcoin Signet & Mainnet in the Browser:** Runs Second's Rust/WASM Bark SDK (`@secondts/bark` v0.29.0) directly in your browser with IndexedDB persistence—verified against a pinned SHA-256 checksum at both build time and runtime, connecting live to `ark.signet.2nd.dev` (Signet), `ark.second.tech` (Mainnet), or your own **custom HTTPS / localhost Ark & Esplora endpoints**.
- **Everyday Speed — `Send · Scan · Receive` & Live Fiat Entry:** Launch the QR scanner in 1 tap from Home, toggle live between **sats and 7 fiat currencies (`USD / EUR / GBP / CAD / CHF / AUD / JPY`)** right inside Send & Receive, and sweep exact spendable funds with fee-aware **Send All** (while fixed BOLT11 invoices stay strictly locked to exact satoshis).
- **60-Second "Make Your Vault Unsinkable" Checklist:** Walks new users through verifying 3 seed words, saving an AES-256-GCM Recovery Capsule, and arming Face ID / Passkey unlock (or Watchtower alerts), collapsing into an **Unsinkable · 100% Protected** badge once complete.
- **Hardened Key Vault, Biometric Passkey PRF Unlock & Printable Swiss Backup Sheet (`src/vault-storage.js`, `src/passkey-unlock.js`):** Real BIP-39 mnemonic generated inside WebAssembly and encrypted at rest with **`keel-vault-v2` (PBKDF2-SHA256 600,000 iterations + AES-256-GCM + AAD header binding)**. Hardware-backed **Face ID / Touch ID / Windows Hello** unlock verifies WebAuthn `UP`+`UV` flags and `rpId`, zeroizes raw PRF output after key derivation, and pairs with a `@media print` **Swiss Paper Recovery Sheet** that auto-wipes from DOM after printing.
- **Dual Ark + BDK L1 Exit Reserve (`Wallet.openWithOnchain`):** Opens both your instant Ark wallet and a real Taproot BDK on-chain wallet dedicated to funding unilateral P2A CPFP exits, with `computeSafeBoardAmountSats()` automatically preserving your required Layer 1 exit reserve floor.
- **Encrypted Local Guardian + Optional 1-Click 24/7 Zero-Trust Watchtower:** Caches pre-signed emergency exit kits encrypted in IndexedDB with zero server required—and optionally connects over HTTPS to your own private Watchtower (`watchtower/server.js`) with cryptographic `vaultId` ↔ bearer binding, multi-wave `inMempool` + package confirmation tracking, and **IP-pinned SSRF-hardened push/webhook alerts** (`ntfy.sh`, Discord, Slack, or custom HTTPS webhooks).
- **Mistake-Proof Send Guardrails:** Blocks invisible & look-alike Unicode homoglyph attacks, warns on typosquatted contacts, validates scanned **and pasted** BIP-21/321 URIs (blocking `req-*`, duplicate `?amount=`, and query-vs-BOLT11 conflicts), verifies BIP-173/BIP-350 Bech32/Bech32m (v0/v1 only) and double-SHA256 Base58Check checksums, requires **Hold-to-Send** on large transfers, and provides a **5-Second Undo Recall** window before broadcast.

---

## 1-Click 24/7 Watchtower Deployment

On GitHub Pages, Keel automatically runs in **Local Guardian** mode with zero server needed. To add 24/7 offline VTXO monitoring, automated multi-wave unilateral exits, and phone push alerts (`ntfy.sh`, Discord, Slack, or custom HTTPS webhooks)—with **zero private keys** on the server and **zero Cloudflare**—deploy your own private Watchtower in 60 seconds:

| Host | Effort | How to Deploy |
|---|---|---|
| **Render** | 1-Click Blueprint | [![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/tnbassfishin/keel) — uses [`render.yaml`](./render.yaml) (`WATCHTOWER_CORS_ORIGINS=https://tnbassfishin.github.io`, `/health` check). |
| **Railway** | 1-Click GitHub | [Deploy on Railway &nearr;](https://railway.com/new/github?repo=https://github.com/tnbassfishin/keel) — auto-detects [`railway.json`](./railway.json) &amp; [`Dockerfile.watchtower`](./Dockerfile.watchtower). Add a volume mounted at `/data` for persistent vault storage. |
| **Fly.io** | 2 Commands | `fly launch --copy-config` then `fly deploy` — uses [`fly.toml`](./fly.toml) with persistent `/data` volume and `auto_stop_machines = "off"` so the 60s exit watcher never sleeps. |
| **Umbrel / Start9 / Home Server** | 1 Command | `docker compose -f deploy/watchtower-compose.yml up -d --build` (uses [`deploy/watchtower-compose.yml`](./deploy/watchtower-compose.yml), read-only rootfs, non-root `node` user, `cap_drop: ALL`). Expose over HTTPS via Caddy, Nginx, or `tailscale serve --bg http://127.0.0.1:8787`. |

Once live, paste your Watchtower's `https://...` URL into **Safety Shield &rarr; 02 Pre-Signed Exit &amp; Watchtower &rarr; Connect**, then add an `ntfy.sh` or webhook URL in **Settings &rarr; Security &amp; Alerts &rarr; Send Test Alert**.

> **Optional private lock:** Set `WATCHTOWER_REGISTRATION_KEY=<random-secret>` on your Watchtower so only your own vaults can register. If you self-host the Keel frontend on a custom domain, add your origin to `WATCHTOWER_CORS_ORIGINS` (comma-separated).

## Self-Hosting Full Stack with Docker (1 Command)

Run both the hardened Keel PWA (`:8080`, Nginx with explicit `connect-src` CSP) and the non-root Zero-Trust Watchtower together:

```bash
docker compose up --build -d
```

## Local Development & Automated Testing

```bash
npm ci --ignore-scripts
npm test             # 46 security, crypto, Watchtower, Passkey PRF, Fiat & BIP-321 unit tests
npm run build        # Verifies WASM SHA-256 checksum & builds production bundle (Vite 8)
npm run test:e2e     # 7 headless Chromium E2E tests (PWA SW, direct Scan, Fiat/Sats entry, mobile viewport, alerts, contacts)
npm run watchtower   # Starts Watchtower on http://127.0.0.1:8787
npm run dev          # Starts Keel PWA on http://127.0.0.1:5173
```
