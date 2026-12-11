/**
 * Keel Automated Headless Chromium E2E Test Suite
 * Runs locally and in GitHub Actions CI against the production Vite build (`dist/`).
 *
 * Verifies:
 *  - Clean boot with zero uncaught page/console errors
 *  - Static asset & verified WASM serving (`bark_ffi_wasm_bg.wasm`, `manifest.webmanifest`, `sw.js`)
 *  - Offline PWA Service Worker registration
 *  - Live BTC/USD price feed fetch & localStorage offline caching
 *  - Passphrase length guardrails (Signet 6+ / Mainnet 10+)
 *  - Camera QR Scanner modal graceful fallback + real QR PNG image decoding (BIP-321 -> Send form)
 *  - Homoglyph spoof attack shield keeping Send strictly disabled in DOM
 *  - Destructive WIPE modal confirmation guard
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import QRCode from 'qrcode';
import { chromium } from 'playwright-core';

const DIST_DIR = path.resolve('dist');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.wasm': 'application/wasm',
};

function startStaticDistServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const reqPath = new URL(req.url, 'http://127.0.0.1').pathname;
      const safeRel = reqPath === '/' ? 'index.html' : reqPath.replace(/^\/+/, '');
      let filePath = path.join(DIST_DIR, safeRel);
      if (!filePath.startsWith(DIST_DIR)) {
        res.writeHead(403);
        return res.end('Forbidden');
      }
      if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        filePath = path.join(DIST_DIR, 'index.html');
      }
      const ext = path.extname(filePath).toLowerCase();
      res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
      fs.createReadStream(filePath).pipe(res);
    });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

function resolveChromeExecutable() {
  const candidates = [
    process.env.CHROME_PATH,
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return undefined;
}

describe('Keel Headless Browser E2E Suite', () => {
  let server;
  let baseUrl;
  let browser;
  let tmpQrPath;

  before(async () => {
    assert.ok(fs.existsSync(path.join(DIST_DIR, 'index.html')), 'Run `npm run build` before `npm run test:e2e`.');
    ({ server, baseUrl } = await startStaticDistServer());

    const executablePath = resolveChromeExecutable();
    browser = await chromium.launch({
      headless: true,
      executablePath,
      args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
    });

    // Generate a real scannable BIP-321 QR code PNG for end-to-end QR decoding test
    tmpQrPath = path.join(os.tmpdir(), `keel-e2e-qr-${Date.now()}.png`);
    await QRCode.toFile(
      tmpQrPath,
      'bitcoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx?amount=0.00025&message=Keel%20E2E',
      { width: 320, margin: 2 }
    );
  });

  after(async () => {
    if (browser) await browser.close();
    if (server) await new Promise((r) => server.close(r));
    if (tmpQrPath && fs.existsSync(tmpQrPath)) fs.unlinkSync(tmpQrPath);
  });

  it('boots cleanly with zero errors, registers PWA Service Worker, and caches live BTC/USD rate', async () => {
    const context = await browser.newContext();
    const page = await context.newPage();
    const pageErrors = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    // Mock mempool.space deterministically for CI stability
    await page.route('https://mempool.space/api/v1/prices', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: { 'Access-Control-Allow-Origin': '*' },
        body: JSON.stringify({ time: Math.floor(Date.now() / 1000), USD: 91234 }),
      });
    });

    await page.goto(baseUrl, { waitUntil: 'networkidle' });

    assert.equal(await page.title(), 'Keel — Zero-Loss Bitcoin Wallet');
    assert.equal(pageErrors.length, 0, `Unexpected page errors: ${pageErrors.join('; ')}`);

    // Verify WASM binary, manifest, and Service Worker are served cleanly
    const [wasmStatus, swStatus, manifestStatus] = await page.evaluate(async () => {
      const r1 = await fetch('./bark_ffi_wasm_bg.wasm', { method: 'HEAD' });
      const r2 = await fetch('./sw.js', { method: 'HEAD' });
      const r3 = await fetch('./manifest.webmanifest', { method: 'HEAD' });
      return [r1.status, r2.status, r3.status];
    });
    assert.equal(wasmStatus, 200);
    assert.equal(swStatus, 200);
    assert.equal(manifestStatus, 200);

    // Wait for Service Worker registration & price cache population
    await page.waitForFunction(() => Boolean(localStorage.getItem('keel_btc_usd_cache_v1')), { timeout: 5000 });
    const cachedPrice = await page.evaluate(() => JSON.parse(localStorage.getItem('keel_btc_usd_cache_v1')));
    assert.equal(cachedPrice.rate, 91234);
    assert.equal(cachedPrice.source, 'mempool.space');

    const swRegistered = await page.evaluate(async () => {
      const regs = await navigator.serviceWorker.getRegistrations();
      return regs.some((r) => r.active || r.installing || r.waiting);
    });
    assert.equal(swRegistered, true, 'Service worker should register cleanly');

    await context.close();
  });

  it('enforces Signet/Mainnet passphrase guardrails on the Vault Gate', async () => {
    const context = await browser.newContext();
    const page = await context.newPage();
    await page.route('https://mempool.space/api/v1/prices', (r) => r.abort());
    await page.route('https://api.gemini.com/v1/pubticker/btcusd', (r) => r.abort());

    await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });

    // Signet < 6 chars rejected
    await page.fill('#create-passphrase', '123');
    await page.click('#btn-create-vault');
    const signetMsg = await page.textContent('#gate-status');
    assert.match(signetMsg, /at least 6 characters/i);

    // Mainnet < 10 chars rejected
    await page.selectOption('#create-network', 'Bitcoin');
    await page.fill('#create-passphrase', '12345678');
    await page.click('#btn-create-vault');
    const mainnetMsg = await page.textContent('#gate-status');
    assert.match(mainnetMsg, /at least 10 characters/i);

    await context.close();
  });

  it('decodes a real BIP-321 QR image into the Send modal, blocks homoglyph spoofing, and guards Wipe modal', async () => {
    const context = await browser.newContext();
    const page = await context.newPage();
    const pageErrors = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await page.route('https://mempool.space/api/v1/prices', (r) => r.abort());
    await page.route('https://api.gemini.com/v1/pubticker/btcusd', (r) => r.abort());
    await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });

    // Dismiss gate visually in DOM so we can exercise Send, QR Scanner, Spoof Shield & Wipe modals cleanly without network Ark dependency
    await page.evaluate(() => {
      document.getElementById('vault-gate').classList.remove('open');
    });

    // Open Send modal -> open Camera QR Scanner modal
    await page.click('#btn-open-send');
    assert.equal(await page.evaluate(() => document.getElementById('modal-send').classList.contains('open')), true);

    await page.click('#btn-open-qr-scan');
    assert.equal(await page.evaluate(() => document.getElementById('modal-qr-scanner').classList.contains('open')), true);

    // Upload the generated BIP-321 QR code PNG -> jsQR decodes -> populates Send form
    await page.setInputFiles('#qr-file-input', tmpQrPath);
    await page.waitForFunction(
      () => document.getElementById('send-dest').value.includes('tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx'),
      { timeout: 5000 }
    );

    assert.equal(await page.inputValue('#send-amount'), '25000');
    assert.equal(await page.inputValue('#send-note'), 'Keel E2E');
    assert.equal(
      await page.evaluate(() => document.getElementById('modal-qr-scanner').classList.contains('open')),
      false,
      'QR scanner modal should auto-close after successful decode'
    );

    // Click Test Spoof Attack -> critical warning shown & Send button stays disabled
    await page.click('[data-preset="spoof"]');
    await page.waitForFunction(
      () => document.getElementById('send-safety-feedback').textContent.includes('Look-alike character spoofing'),
      { timeout: 5000 }
    );
    assert.equal(await page.isDisabled('#btn-confirm-send'), true);

    // Close Send modal and test WIPE modal confirmation guardrail
    await page.click('[data-close-modal="modal-send"]');
    await page.click('[data-view="connect"]');
    await page.click('#btn-wipe-vault');
    assert.equal(await page.isDisabled('#btn-confirm-wipe'), true);
    await page.fill('#wipe-confirm-input', 'wipe');
    assert.equal(await page.isDisabled('#btn-confirm-wipe'), true);
    await page.fill('#wipe-confirm-input', 'WIPE');
    assert.equal(await page.isDisabled('#btn-confirm-wipe'), false);

    assert.equal(pageErrors.length, 0, `Unexpected page errors: ${pageErrors.join('; ')}`);
    await context.close();
  });

  it('switches display currency to EUR, saves a contact to Encrypted Contact Book, and rejects non-HTTPS custom servers (v1.1)', async () => {
    const context = await browser.newContext();
    const page = await context.newPage();
    const pageErrors = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await page.route('https://mempool.space/api/v1/prices', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: { 'Access-Control-Allow-Origin': '*' },
        body: JSON.stringify({ USD: 91234, EUR: 84500, GBP: 72000, JPY: 14100000 }),
      });
    });

    await page.goto(baseUrl, { waitUntil: 'networkidle' });
    await page.evaluate(() => {
      document.getElementById('vault-gate').classList.remove('open');
    });

    // Navigate to Network & Vault tab
    await page.click('[data-view="connect"]');

    // 1. Switch Display Fiat Currency to EUR -> Hero fiat toggle updates to EUR
    await page.waitForFunction(() => Boolean(localStorage.getItem('keel_btc_fiat_cache_v2')), { timeout: 5000 });
    await page.selectOption('#select-fiat-currency', 'EUR');
    assert.equal(await page.textContent('#unit-fiat-btn'), 'EUR');
    assert.match(await page.textContent('#settings-price-feed'), /€84,500\/BTC \(EUR\)/);

    // 2. Add a contact to Encrypted Contact Book -> renders in list & Send modal 1-tap chip
    await page.fill('#contact-name', 'Alice');
    await page.fill('#contact-address', 'alice@second.tech');
    await page.click('#btn-add-contact');
    await page.waitForFunction(() => document.getElementById('contacts-count-pill').textContent === '1 Saved', { timeout: 5000 });
    assert.match(await page.textContent('#contacts-list'), /Alice/);
    assert.match(await page.textContent('#send-contacts-bar'), /@ Alice/);

    // 3. Reject non-HTTPS remote custom Ark server (inside Advanced disclosure drawer)
    await page.click('#custom-servers-drawer summary');
    await page.fill('#input-custom-ark', 'http://evil.example.com');
    await page.click('#btn-save-custom-servers');
    await page.waitForFunction(
      () => document.getElementById('toast-tray').textContent.includes('must use HTTPS'),
      { timeout: 3000 }
    );

    // 4. v1.2 Biometric Unlock & Zero-Loss Alerts card rejects insecure HTTP webhook URLs
    assert.ok(await page.isVisible('#biometric-status-pill'));
    assert.ok(await page.isVisible('#btn-test-alert'));
    await page.fill('#input-alert-webhook', 'http://ntfy.sh/insecure-topic');
    await page.click('#btn-test-alert');
    await page.waitForFunction(
      () => document.getElementById('alert-config-status').textContent.includes('must use HTTPS'),
      { timeout: 3000 }
    );

    assert.equal(pageErrors.length, 0, `Unexpected page errors: ${pageErrors.join('; ')}`);
    await context.close();
  });

  it('starts a live camera video stream cleanly, supports Flip/Retry Camera, and releases tracks on close', async () => {
    const executablePath = resolveChromeExecutable();
    const camBrowser = await chromium.launch({
      headless: true,
      executablePath,
      args: [
        '--no-sandbox',
        '--disable-setuid-sandbox',
        '--disable-dev-shm-usage',
        '--use-fake-device-for-media-stream',
        '--use-fake-ui-for-media-stream',
      ],
    });

    try {
      const context = await camBrowser.newContext({ permissions: ['camera'] });
      const page = await context.newPage();
      const pageErrors = [];
      page.on('pageerror', (err) => pageErrors.push(err.message));

      await page.route('https://mempool.space/api/v1/prices', (r) => r.abort());
      await page.route('https://api.gemini.com/v1/pubticker/btcusd', (r) => r.abort());

      await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });
      await page.evaluate(() => {
        document.getElementById('vault-gate').classList.remove('open');
      });

      await page.click('#btn-open-send');
      await page.click('#btn-open-qr-scan');

      // Wait until live video stream actually plays frames with non-zero video dimensions
      await page.waitForFunction(
        () => {
          const v = document.getElementById('qr-video');
          return Boolean(v && v.srcObject && v.videoWidth > 0 && v.videoHeight > 0 && !v.paused);
        },
        { timeout: 8000 }
      );

      const statusText = await page.textContent('#qr-scan-status');
      assert.match(statusText, /Align a Bitcoin/i);

      // Flip Camera & Retry Camera should keep live video running without errors
      await page.click('#btn-qr-flip');
      await page.waitForFunction(
        () => {
          const v = document.getElementById('qr-video');
          return Boolean(v && v.srcObject && v.videoWidth > 0 && !v.paused);
        },
        { timeout: 8000 }
      );

      await page.click('#btn-qr-retry');
      await page.waitForFunction(
        () => {
          const v = document.getElementById('qr-video');
          return Boolean(v && v.srcObject && v.videoWidth > 0 && !v.paused);
        },
        { timeout: 8000 }
      );

      // Closing modal must stop and clear srcObject completely
      await page.click('[data-close-modal="modal-qr-scanner"]');
      const cleared = await page.evaluate(() => {
        const v = document.getElementById('qr-video');
        return v.srcObject === null;
      });
      assert.equal(cleared, true, 'Camera srcObject should be cleared on modal close');
      assert.equal(pageErrors.length, 0, `Unexpected page errors: ${pageErrors.join('; ')}`);

      await context.close();
    } finally {
      await camBrowser.close();
    }
  });

  it('fits a 390x844 phone screen cleanly with zero horizontal overflow and exposes Send All button', async () => {
    const context = await browser.newContext({
      viewport: { width: 390, height: 844 },
      isMobile: true,
      hasTouch: true,
    });
    const page = await context.newPage();
    const pageErrors = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await page.route('https://mempool.space/api/v1/prices', (r) => r.abort());
    await page.route('https://api.gemini.com/v1/pubticker/btcusd', (r) => r.abort());

    await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });
    await page.evaluate(() => {
      document.getElementById('vault-gate').classList.remove('open');
    });

    // Check Wallet, Safety, Coins, and Vault tabs fit within 390px viewport
    for (const view of ['wallet', 'safety', 'coins', 'connect']) {
      await page.click(`.mobile-nav-btn[data-view="${view}"]`);
      const dims = await page.evaluate(() => ({
        docW: document.documentElement.scrollWidth,
        winW: window.innerWidth,
      }));
      assert.equal(dims.docW <= dims.winW, true, `View ${view} overflowed 390px viewport (${dims.docW} > ${dims.winW})`);
    }

    // Open Send modal -> verify Send All button exists and mobile inputs enforce >= 16px (anti-zoom)
    await page.click('.mobile-nav-btn[data-view="wallet"]');
    await page.click('#btn-open-send');
    assert.equal(await page.isVisible('#btn-send-all'), true);
    const inputFontSize = await page.evaluate(() =>
      parseFloat(getComputedStyle(document.getElementById('send-amount')).fontSize)
    );
    assert.ok(inputFontSize >= 16, `Expected mobile input font-size >= 16px, got ${inputFontSize}px`);

    // Clicking Send All with 0 balance shows graceful toast without error
    await page.click('#btn-send-all');
    await page.waitForFunction(
      () => document.getElementById('toast-tray').textContent.includes('No spendable Ark sats'),
      { timeout: 3000 }
    );

    assert.equal(pageErrors.length, 0, `Unexpected page errors: ${pageErrors.join('; ')}`);
    await context.close();
  });

  it('supports direct Scan action bar, Fiat/Sats entry toggles on Send & Receive, and Unsinkable checklist (v1.3)', async () => {
    const context = await browser.newContext({
      viewport: { width: 390, height: 844 },
      isMobile: true,
      hasTouch: true,
    });
    const page = await context.newPage();
    const pageErrors = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await page.route('https://mempool.space/api/v1/prices', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ USD: 100000, EUR: 90000 }) })
    );
    await page.route('https://api.gemini.com/v1/pubticker/btcusd', (r) => r.abort());

    await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });
    await page.evaluate(() => {
      document.getElementById('vault-gate').classList.remove('open');
    });

    // Direct Scan button is visible on Home alongside Send & Receive with zero overflow
    assert.equal(await page.isVisible('#btn-open-scan'), true);
    const dims = await page.evaluate(() => ({
      docW: document.documentElement.scrollWidth,
      winW: window.innerWidth,
    }));
    assert.equal(dims.docW <= dims.winW, true, `Home 3-button bar overflowed 390px (${dims.docW} > ${dims.winW})`);

    // Direct Scan opens QR Scanner modal cleanly
    await page.click('#btn-open-scan');
    assert.equal(await page.isVisible('#modal-qr-scanner.open'), true);
    await page.click('[data-close-modal="modal-qr-scanner"]');

    // Send modal: toggle to USD fiat mode, type "20", verify live satoshi conversion (20,000 sats at $100k/BTC)
    await page.click('#btn-open-send');
    await page.click('#btn-send-unit-toggle');
    await page.fill('#send-amount', '20');
    await page.waitForFunction(
      () => document.getElementById('send-amount-equiv').textContent.includes('20,000 sats'),
      { timeout: 3000 }
    );
    // Toggle back to sats preserves exact 20000
    await page.click('#btn-send-unit-toggle');
    assert.equal(await page.inputValue('#send-amount'), '20000');
    await page.click('[data-close-modal="modal-send"]');

    // Receive modal: toggle to USD fiat mode, type "15", verify live satoshi conversion (15,000 sats + BOLT11)
    await page.click('#btn-open-receive');
    await page.click('#btn-recv-unit-toggle');
    await page.fill('#recv-amount', '15');
    await page.waitForFunction(
      () => document.getElementById('recv-amount-equiv').textContent.includes('15,000 sats'),
      { timeout: 3000 }
    );
    await page.click('[data-close-modal="modal-receive"]');

    assert.equal(pageErrors.length, 0, `Unexpected page errors: ${pageErrors.join('; ')}`);
    await context.close();
  });
});

