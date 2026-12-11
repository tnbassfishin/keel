<p align="center">
  <img src="./public/keel-logo.svg" width="96" height="96" alt="Keel Logo" />
</p>

<h1 align="center">Keel</h1>

<p align="center">
  <strong>Zero-Loss Bitcoin Wallet — Built on <a href="https://second.tech">Bark</a></strong><br/>
  Calm, self-custodial Ark, Lightning &amp; Layer 1 Bitcoin with automatic expiry protection and pre-signed emergency exits.
</p>

<p align="center">
  <a href="https://tnbassfishin.github.io/bark-zero-loss-wallet/"><strong>Open Live Signet / Mainnet PWA &nearr;</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="./SECURITY.md">Security Policy</a>
  &nbsp;&middot;&nbsp;
  <a href="./LICENSE">MIT License</a>
</p>

---

## Why Keel?

A ship's **keel** makes it self-righting and impossible to capsize. **Keel** applies the same engineering to self-custodial Bitcoin on the **Ark** protocol (`@secondts/bark` WebAssembly):

- **Real Bitcoin Signet & Mainnet in the Browser:** Runs Second's Rust/WASM Bark SDK (`@secondts/bark`) directly in your browser with IndexedDB persistence—connecting live to `ark.signet.2nd.dev` (Signet) or `ark.second.tech` (Mainnet).
- **Encrypted Key Vault (`src/vault-storage.js`):** Real BIP-39 mnemonic generated inside WebAssembly and encrypted at rest with **PBKDF2-SHA256 (210,000 iterations) + AES-256-GCM**—never plaintext `localStorage`, with automatic **15-minute idle auto-lock**.
- **Dual Ark + BDK L1 Exit Reserve (`Wallet.openWithOnchain`):** Opens both your instant Ark wallet and a real Taproot BDK on-chain wallet dedicated to funding unilateral P2A CPFP exits.
- **Unified Scannable BIP-321 QR Receive:** Generates live unified QR codes combining a fresh Ark address, optional BOLT11 Lightning invoice, and your Taproot L1 address.
- **Local Browser Guardian + Optional 24/7 Zero-Trust Watchtower:** Automatically caches pre-signed emergency exit kits locally in IndexedDB with zero server required—and lets you connect a personal 24/7 Watchtower (`watchtower/server.js`) that holds **zero private keys**, enforces an Esplora SSRF allowlist and per-vault bearer auth, and auto-broadcasts pre-signed exits via `POST /txs/package` if you go offline past expiry.
- **Mistake-Proof Send Guardrails:** Blocks invisible and look-alike Unicode homoglyph attacks, requires **Hold-to-Send** on large transfers, and gives a **5-Second Undo Recall** window before broadcasting.

---

## Self-Hosting with Docker (1 Command)

Run both the hardened Keel PWA (`:8080`) and the non-root Zero-Trust Watchtower together with zero third-party hosting:

```bash
docker compose up --build -d
```

## Optional 24/7 Watchtower Deployment

On GitHub Pages, Keel automatically runs in **Local Guardian** mode with zero server needed. To add 24/7 offline Watchtower monitoring:

- **Render (Free Tier):** Connect this repo as a Blueprint (`render.yaml` included), then paste your `https://*.onrender.com` URL into **Safety Shield → Pre-Signed Exit & Watchtower → Connect**.
- **Fly.io:** Run `fly launch --copy-config` (`fly.toml` included with persistent `/data` volume).
- **Home Server / VPS:** Run `docker compose up --build -d`.

## Local Development & Security Tests

```bash
npm install
npm test             # Runs AES-GCM, homoglyph, XSS, SSRF & Watchtower auth tests
npm run watchtower   # Starts Watchtower on http://127.0.0.1:8787
npm run dev          # Starts Keel PWA on http://127.0.0.1:5173
```
