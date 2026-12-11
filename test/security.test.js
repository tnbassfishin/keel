import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  encryptRecoveryCapsule,
  decryptRecoveryCapsule,
  scanDestinationSafety,
  escapeHtml,
  generateWatchtowerSecret,
  deriveVaultIdFromSecret,
  generateSessionAesKey,
  deriveLocalExitAesKey,
  EXPECTED_WASM_SHA256,
  encryptWithSessionKey,
  decryptWithSessionKey,
  parseStrictSatoshis,
  isValidOnchainAddressForNetwork,
  verifyBech32Address,
  matchSavedContacts,
  validateRemoteServiceUrl,
  formatAmount,
} from '../src/zero-loss-engine.js';
import {
  createWatchtowerServer,
  normalizeEsploraUrl,
  containsForbiddenSecrets,
  isValidRawTxHex,
} from '../watchtower/server.js';
import { WatchtowerClient, validateWatchtowerBaseUrl } from '../src/watchtower-client.js';
import { parseScannedPaymentPayload, decodeQrFromImageFile } from '../src/qr-scanner.js';
import { fetchLiveBtcUsdRate, isValidBtcUsdRate, getRateForCurrency } from '../src/price-feed.js';

const VALID_TX_HEX_WAVE0 = '02000000' + 'ab'.repeat(80);
const VALID_TX_HEX_WAVE1 = '02000000' + 'cd'.repeat(80);
const VALID_TXID_WAVE0 = '1'.repeat(64);
const VALID_TXID_WAVE1 = '2'.repeat(64);

describe('Zero-Loss Crypto, Validation & Sanitization', () => {
  it('encrypts and decrypts keel-vault-v2 (600k PBKDF2 + AAD) and rejects tampered headers (F-04)', async () => {
    const secretPayload = { mnemonic: 'abandon abandon abandon about', network: 'Signet' };
    const capsule = await encryptRecoveryCapsule(secretPayload, 'super-strong-pass', 10);

    assert.equal(capsule.format, 'keel-vault-v2');
    assert.equal(capsule.cipher, 'AES-256-GCM');
    assert.equal(capsule.iterations, 600_000);
    assert.equal(capsule.kdf, 'PBKDF2-SHA256-600000');
    assert.ok(!JSON.stringify(capsule).includes('abandon'));

    const decrypted = await decryptRecoveryCapsule(capsule, 'super-strong-pass');
    assert.deepEqual(decrypted, secretPayload);

    // Wrong passphrase must reject
    await assert.rejects(() => decryptRecoveryCapsule(capsule, 'wrong-passphrase'));

    // Tampering with AAD-bound metadata must fail authentication
    const tamperedKdf = { ...capsule, kdf: 'PBKDF2-SHA256-1000' };
    await assert.rejects(() => decryptRecoveryCapsule(tamperedKdf, 'super-strong-pass'));

    // Truncated salt or IV must be rejected before WebCrypto decrypt
    const shortSalt = { ...capsule, salt: Buffer.from('short').toString('base64') };
    await assert.rejects(
      () => decryptRecoveryCapsule(shortSalt, 'super-strong-pass'),
      /Malformed capsule cryptographic parameters/
    );
    const shortIv = { ...capsule, iv: Buffer.from('tiny').toString('base64') };
    await assert.rejects(
      () => decryptRecoveryCapsule(shortIv, 'super-strong-pass'),
      /Malformed capsule cryptographic parameters/
    );
  });

  it('maintains backwards-compatible decryption for legacy bark-zero-loss-capsule-v1 (F-04)', async () => {
    const enc = new TextEncoder();
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const keyMaterial = await crypto.subtle.importKey('raw', enc.encode('legacy-pass-123'), 'PBKDF2', false, ['deriveKey']);
    const aesKey = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 210_000, hash: 'SHA-256' },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt']
    );
    const payload = { mnemonic: 'legacy test words', network: 'Signet' };
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, enc.encode(JSON.stringify(payload))));
    const legacyCapsule = {
      format: 'bark-zero-loss-capsule-v1',
      cipher: 'AES-256-GCM',
      kdf: 'PBKDF2-SHA256-210000',
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      ciphertext: Buffer.from(ct).toString('base64'),
    };
    const decoded = await decryptRecoveryCapsule(legacyCapsule, 'legacy-pass-123');
    assert.deepEqual(decoded, payload);
  });

  it('enforces minimum passphrase length', async () => {
    await assert.rejects(
      () => encryptRecoveryCapsule({ a: 1 }, 'short', 10),
      /at least 10 characters/
    );
  });

  it('generates 256-bit random Watchtower secrets and unguessable vault IDs (F-01)', async () => {
    const s1 = generateWatchtowerSecret();
    const s2 = generateWatchtowerSecret();
    assert.equal(s1.length, 64);
    assert.match(s1, /^[0-9a-f]{64}$/);
    assert.notEqual(s1, s2);

    const v1 = await deriveVaultIdFromSecret(s1);
    const v1Again = await deriveVaultIdFromSecret(s1);
    const v2 = await deriveVaultIdFromSecret(s2);
    assert.match(v1, /^kv_[0-9a-f]{32}$/);
    assert.equal(v1, v1Again);
    assert.notEqual(v1, v2);

    await assert.rejects(() => deriveVaultIdFromSecret('too-short'), /Invalid watchtower secret/);
  });

  it('encrypts local exit snapshots with a non-extractable session AES-256-GCM key (F-02)', async () => {
    const keyA = await generateSessionAesKey();
    const keyB = await generateSessionAesKey();
    assert.equal(keyA.extractable, false);

    const snapshot = { presignedExits: { waves: [{ wave: 0 }] }, tipHeight: 280000 };
    const encrypted = await encryptWithSessionKey(keyA, snapshot);
    assert.ok(!JSON.stringify(encrypted).includes('280000'));

    const decrypted = await decryptWithSessionKey(keyA, encrypted);
    assert.deepEqual(decrypted, snapshot);

    await assert.rejects(() => decryptWithSessionKey(keyB, encrypted));
  });

  it('strictly validates satoshi integers and on-chain network addresses (F-05)', () => {
    assert.equal(parseStrictSatoshis('10000'), 10000);
    assert.equal(parseStrictSatoshis('2100000000000000'), 2100000000000000);
    assert.equal(parseStrictSatoshis('0', { allowZero: true }), 0);
    assert.equal(parseStrictSatoshis('0'), null);
    assert.equal(parseStrictSatoshis('1e6'), null);
    assert.equal(parseStrictSatoshis('10.5'), null);
    assert.equal(parseStrictSatoshis('-500'), null);
    assert.equal(parseStrictSatoshis('2100000000000001'), null);
    assert.equal(parseStrictSatoshis('100sats'), null);

    // Signet vs Mainnet Taproot/SegWit prefix enforcement
    const signetAddr = 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx';
    const mainnetAddr = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
    assert.equal(isValidOnchainAddressForNetwork(signetAddr, 'Signet'), true);
    assert.equal(isValidOnchainAddressForNetwork(mainnetAddr, 'Signet'), false);
    assert.equal(isValidOnchainAddressForNetwork(mainnetAddr, 'Bitcoin'), true);
    assert.equal(isValidOnchainAddressForNetwork(signetAddr, 'Bitcoin'), false);
  });

  it('marks USD formatting as approximate estimate (F-10)', () => {
    assert.ok(formatAmount(100_000_000, 'usd').startsWith('~$'));
  });

  it('blocks Cyrillic homoglyphs and invisible Unicode spoofing characters', () => {
    const cyrillicSpoof = scanDestinationSafety('s\u0430toshi@trustedwallet.com');
    assert.equal(cyrillicSpoof.safe, false);
    assert.ok(cyrillicSpoof.warnings.some((w) => w.severity === 'critical'));

    const zeroWidth = scanDestinationSafety('coffee\u200B@second.tech');
    assert.equal(zeroWidth.safe, false);

    const clean = scanDestinationSafety('coffee@second.tech');
    assert.equal(clean.safe, true);
    assert.equal(clean.warnings.length, 0);
  });

  it('neutralizes XSS payloads with escapeHtml', () => {
    const xss = '<img src=x onerror="alert(1)">\'`';
    const escaped = escapeHtml(xss);
    assert.ok(!escaped.includes('<'));
    assert.ok(!escaped.includes('>'));
    assert.ok(!escaped.includes('"'));
    assert.equal(escaped, '&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&#39;&#96;');
  });

  it('never retains plaintext mnemonics on session objects (F-02 static invariant)', () => {
    const engineSrc = fs.readFileSync(path.resolve('src/bark-wasm-engine.js'), 'utf8');
    const appSrc = fs.readFileSync(path.resolve('src/app.js'), 'utf8');
    assert.ok(!engineSrc.includes('this.mnemonic ='), 'BarkWasmSession must not retain this.mnemonic');
    assert.ok(!appSrc.includes('appState.mnemonic'), 'appState must not retain plaintext mnemonic');
  });
});

describe('Hardened Zero-Trust Watchtower Server', () => {
  let server;
  let baseUrl;
  let tmpDir;
  const mockState = {
    tipHeight: 200_050,
    confirmedTxids: new Set(),
    packageBroadcasts: [],
  };

  async function mockEsploraFetch(url, opts = {}) {
    const u = String(url);
    if (u.endsWith('/blocks/tip/height')) {
      return new Response(String(mockState.tipHeight), { status: 200 });
    }
    const statusMatch = u.match(/\/tx\/([0-9a-fA-F]{64})\/status$/);
    if (statusMatch) {
      const confirmed = mockState.confirmedTxids.has(statusMatch[1]);
      return new Response(JSON.stringify({ confirmed }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (u.endsWith('/txs/package') && opts.method === 'POST') {
      const parsed = JSON.parse(opts.body);
      mockState.packageBroadcasts.push(parsed);
      return new Response(JSON.stringify({ package_msg: 'success' }), { status: 200 });
    }
    return new Response('not mocked', { status: 404 });
  }

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'keel-wt-test-'));
    server = createWatchtowerServer({
      dataDir: tmpDir,
      enableBackgroundLoop: false,
      esploraFetchImpl: mockEsploraFetch,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    baseUrl = `http://127.0.0.1:${port}`;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('enforces Esplora HTTPS allowlist to prevent SSRF', () => {
    assert.equal(normalizeEsploraUrl('https://esplora.signet.2nd.dev/'), 'https://esplora.signet.2nd.dev');
    assert.throws(() => normalizeEsploraUrl('http://169.254.169.254/latest/meta-data'), /HTTPS/);
    assert.throws(() => normalizeEsploraUrl('https://evil.example.com'), /allowlist/);
  });

  it('detects forbidden secret keys and validates raw tx hex (F-05)', () => {
    assert.equal(containsForbiddenSecrets({ mnemonic: 'word1 word2' }), true);
    assert.equal(containsForbiddenSecrets({ nested: { xprv: 'xprv9...' } }), true);
    assert.equal(containsForbiddenSecrets({ encryptedCapsule: { ciphertext: 'abc' } }), false);

    assert.equal(isValidRawTxHex(VALID_TX_HEX_WAVE0), true);
    assert.equal(isValidRawTxHex('not-hex-at-all'), false);
    assert.equal(isValidRawTxHex('deadbeef'), false); // too short
    assert.equal(isValidRawTxHex(VALID_TX_HEX_WAVE0 + 'a'), false); // odd length
  });

  it('serves /health with security headers', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    const data = await res.json();
    assert.equal(data.status, 'online');
  });

  it('requires mandatory Bearer token (>= 32 chars) on all vault routes (F-01)', async () => {
    const noAuthSync = await fetch(`${baseUrl}/api/v1/vaults/kv_missingauth01/sync`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ vtxos: [] }),
    });
    assert.equal(noAuthSync.status, 401);

    const shortAuthSync = await fetch(`${baseUrl}/api/v1/vaults/kv_shortauth001/sync`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer too-short' },
      body: JSON.stringify({ vtxos: [] }),
    });
    assert.equal(shortAuthSync.status, 401);

    const noAuthGet = await fetch(`${baseUrl}/api/v1/vaults/kv_missingauth01`);
    assert.equal(noAuthGet.status, 401);

    const noAuthCap = await fetch(`${baseUrl}/api/v1/vaults/kv_missingauth01/capsule`);
    assert.equal(noAuthCap.status, 401);

    const noAuthCheck = await fetch(`${baseUrl}/api/v1/vaults/kv_missingauth01/check`, { method: 'POST' });
    assert.equal(noAuthCheck.status, 401);
  });

  it('rejects plaintext mnemonics, SSRF URLs, bad VTXO heights, and bad txHex with HTTP 400 (F-05)', async () => {
    const token = generateWatchtowerSecret();
    const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` };

    const secretRes = await fetch(`${baseUrl}/api/v1/vaults/kv_validate0001/sync`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ mnemonic: 'abandon ability' }),
    });
    assert.equal(secretRes.status, 400);

    const ssrfRes = await fetch(`${baseUrl}/api/v1/vaults/kv_validate0001/sync`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ esploraAddress: 'http://127.0.0.1:6379' }),
    });
    assert.equal(ssrfRes.status, 400);

    const badExpiryRes = await fetch(`${baseUrl}/api/v1/vaults/kv_validate0001/sync`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ vtxos: [{ id: 'v1', amountSats: 5000, expiryHeight: -10 }] }),
    });
    assert.equal(badExpiryRes.status, 400);

    const badTxHexRes = await fetch(`${baseUrl}/api/v1/vaults/kv_validate0001/sync`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        presignedExits: { waves: [{ wave: 0, packages: [{ vtxoId: 'v1', exit: { txHex: 'zzzz_not_hex' } }] }] },
      }),
    });
    assert.equal(badTxHexRes.status, 400);
  });

  it('enforces per-vault bearer auth and isolates vaults into 0600 files (F-01, F-08)', async () => {
    const validToken = generateWatchtowerSecret();
    const wrongToken = generateWatchtowerSecret();
    const vaultId = await deriveVaultIdFromSecret(validToken);

    const createRes = await fetch(`${baseUrl}/api/v1/vaults/${vaultId}/sync`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${validToken}`,
      },
      body: JSON.stringify({
        network: 'Signet',
        esploraAddress: 'https://esplora.signet.2nd.dev',
        vtxos: [{ id: 'vtxo_1', amountSats: 50000, expiryHeight: 400000 }],
        encryptedCapsule: { format: 'keel-vault-v2', ciphertext: 'opaque' },
      }),
    });
    assert.equal(createRes.status, 200);

    // Verify per-vault file created with 0600 mode
    const vaultFile = path.join(tmpDir, 'vaults', `${vaultId}.json`);
    assert.ok(fs.existsSync(vaultFile));
    const mode = fs.statSync(vaultFile).mode & 0o777;
    assert.equal(mode, 0o600);

    // Unauthorized overwrite must be rejected with 403
    const hijackRes = await fetch(`${baseUrl}/api/v1/vaults/${vaultId}/sync`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${wrongToken}`,
      },
      body: JSON.stringify({ vtxos: [] }),
    });
    assert.equal(hijackRes.status, 403);

    // Wrong bearer capsule read must be rejected with 403
    const wrongRead = await fetch(`${baseUrl}/api/v1/vaults/${vaultId}/capsule`, {
      headers: { Authorization: `Bearer ${wrongToken}` },
    });
    assert.equal(wrongRead.status, 403);

    // Authorized capsule read succeeds
    const authRead = await fetch(`${baseUrl}/api/v1/vaults/${vaultId}/capsule`, {
      headers: { Authorization: `Bearer ${validToken}` },
    });
    assert.equal(authRead.status, 200);
    const cap = await authRead.json();
    assert.equal(cap.ciphertext, 'opaque');
  });

  it('advances multi-wave exits across confirmations with cooldown deduplication (F-06)', async () => {
    mockState.confirmedTxids.clear();
    mockState.packageBroadcasts.length = 0;

    const token = generateWatchtowerSecret();
    const vaultId = await deriveVaultIdFromSecret(token);
    const authHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` };

    const syncRes = await fetch(`${baseUrl}/api/v1/vaults/${vaultId}/sync`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        network: 'Signet',
        esploraAddress: 'https://esplora.signet.2nd.dev',
        triggerLeadBlocks: 144,
        vtxos: [{ id: 'vtxo_urgent', amountSats: 25000, expiryHeight: 200_100 }],
        presignedExits: {
          waves: [
            {
              wave: 0,
              packages: [{ vtxoId: 'vtxo_urgent', exit: { txid: VALID_TXID_WAVE0, txHex: VALID_TX_HEX_WAVE0 } }],
            },
            {
              wave: 1,
              packages: [{ vtxoId: 'vtxo_urgent', exit: { txid: VALID_TXID_WAVE1, txHex: VALID_TX_HEX_WAVE1 } }],
            },
          ],
        },
      }),
    });
    assert.equal(syncRes.status, 200);

    // 1. First live check broadcasts Wave 0
    const check1 = await (
      await fetch(`${baseUrl}/api/v1/vaults/${vaultId}/check`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ dryRun: false }),
      })
    ).json();
    assert.equal(check1.broadcastReport.mode, 'live-broadcast');
    assert.equal(check1.broadcastReport.currentWaveIndex, 0);
    assert.equal(mockState.packageBroadcasts.length, 1);
    assert.deepEqual(mockState.packageBroadcasts[0], [VALID_TX_HEX_WAVE0]);

    // 2. Immediate second check while Wave 0 unconfirmed must skip due to cooldown
    const check2 = await (
      await fetch(`${baseUrl}/api/v1/vaults/${vaultId}/check`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ dryRun: false }),
      })
    ).json();
    assert.equal(check2.broadcastReport.outcomes[0].skipped, 'cooldown');
    assert.equal(mockState.packageBroadcasts.length, 1);

    // 3. Once Wave 0 confirms on-chain, Watchtower advances to Wave 1 and broadcasts it
    mockState.confirmedTxids.add(VALID_TXID_WAVE0);
    const check3 = await (
      await fetch(`${baseUrl}/api/v1/vaults/${vaultId}/check`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ dryRun: false }),
      })
    ).json();
    assert.equal(check3.currentWaveIndex, 1);
    assert.equal(check3.broadcastReport.currentWaveIndex, 1);
    assert.equal(mockState.packageBroadcasts.length, 2);
    assert.deepEqual(mockState.packageBroadcasts[1], [VALID_TX_HEX_WAVE1]);

    // 4. Once Wave 1 confirms, Watchtower reports all-waves-confirmed
    mockState.confirmedTxids.add(VALID_TXID_WAVE1);
    const check4 = await (
      await fetch(`${baseUrl}/api/v1/vaults/${vaultId}/check`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ dryRun: false }),
      })
    ).json();
    assert.equal(check4.currentWaveIndex, 2);
    assert.equal(check4.broadcastReport.mode, 'all-waves-confirmed');
  });

  it('enforces maxVaults cap (507) and optional registrationKey (403) (F-08)', async () => {
    const capDir = fs.mkdtempSync(path.join(os.tmpdir(), 'keel-wt-cap-'));
    const capServer = createWatchtowerServer({
      dataDir: capDir,
      maxVaults: 1,
      registrationKey: 'secret-operator-invite-key-9999',
      trustProxy: true,
      enableBackgroundLoop: false,
    });
    await new Promise((resolve) => capServer.listen(0, '127.0.0.1', resolve));
    const capUrl = `http://127.0.0.1:${capServer.address().port}`;

    try {
      const t1 = generateWatchtowerSecret();
      const t2 = generateWatchtowerSecret();

      // Missing registration key -> 403
      const noReg = await fetch(`${capUrl}/api/v1/vaults/kv_capvault0001/sync`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${t1}` },
        body: JSON.stringify({ vtxos: [] }),
      });
      assert.equal(noReg.status, 403);

      // Valid registration key -> 200
      const okReg = await fetch(`${capUrl}/api/v1/vaults/kv_capvault0001/sync`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${t1}`,
          'X-Registration-Key': 'secret-operator-invite-key-9999',
          'X-Forwarded-For': '203.0.113.10',
        },
        body: JSON.stringify({ vtxos: [] }),
      });
      assert.equal(okReg.status, 200);

      // Second vault exceeds maxVaults: 1 -> 507
      const overCap = await fetch(`${capUrl}/api/v1/vaults/kv_capvault0002/sync`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${t2}`,
          'X-Registration-Key': 'secret-operator-invite-key-9999',
          'X-Forwarded-For': '203.0.113.11',
        },
        body: JSON.stringify({ vtxos: [] }),
      });
      assert.equal(overCap.status, 507);
    } finally {
      await new Promise((resolve) => capServer.close(resolve));
      fs.rmSync(capDir, { recursive: true, force: true });
    }
  });
});

describe('QR Scanner Parser, Live BTC/USD Feed & Offline PWA', () => {
  it('parses BIP-321 URIs, strips lightning: prefixes, flags spoofs, and rejects oversized QR payloads', () => {
    const bip321 = parseScannedPaymentPayload(
      'bitcoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx?amount=0.00025&ark=tark1test&message=Coffee'
    );
    assert.equal(bip321.amountSats, 25000);
    assert.equal(bip321.note, 'Coffee');
    assert.equal(bip321.safety.safe, true);

    const ln = parseScannedPaymentPayload('LIGHTNING:lntbs10u1testinvoice');
    assert.equal(ln.destination, 'lntbs10u1testinvoice');
    assert.equal(ln.amountSats, null);

    const spoof = parseScannedPaymentPayload('s\u0430toshi@trustedwallet.com');
    assert.equal(spoof.safety.safe, false);

    assert.throws(() => parseScannedPaymentPayload('   '), /empty/);
    assert.throws(() => parseScannedPaymentPayload('a'.repeat(5000)), /maximum safe length/);
  });

  it('fetches live BTC/USD rate, falls back to secondary, and falls back to offline cache/static rate', async () => {
    const memStore = new Map();
    const mockStorage = {
      getItem: (k) => memStore.get(k) ?? null,
      setItem: (k, v) => memStore.set(k, v),
    };

    // 1. Primary mempool.space succeeds and caches
    const live = await fetchLiveBtcUsdRate({
      storage: mockStorage,
      fetchImpl: async (url) => {
        if (String(url).includes('mempool.space')) {
          return new Response(JSON.stringify({ USD: 88500 }), { status: 200 });
        }
        return new Response('err', { status: 500 });
      },
    });
    assert.equal(live.status, 'live');
    assert.equal(live.rate, 88500);
    assert.equal(live.source, 'mempool.space');

    // 2. Primary fails -> secondary Gemini succeeds
    const secondary = await fetchLiveBtcUsdRate({
      storage: mockStorage,
      fetchImpl: async (url) => {
        if (String(url).includes('gemini.com')) {
          return new Response(JSON.stringify({ last: '89123.45' }), { status: 200 });
        }
        throw new Error('network down');
      },
    });
    assert.equal(secondary.status, 'live');
    assert.equal(secondary.rate, 89123.45);
    assert.equal(secondary.source, 'gemini');

    // 3. Offline -> returns last cached rate
    const cached = await fetchLiveBtcUsdRate({
      storage: mockStorage,
      fetchImpl: async () => {
        throw new Error('offline');
      },
    });
    assert.equal(cached.status, 'cached');
    assert.equal(cached.rate, 89123.45);

    // 4. Offline + empty cache -> static fallback
    const emptyStorage = { getItem: () => null, setItem: () => {} };
    const fallback = await fetchLiveBtcUsdRate({
      storage: emptyStorage,
      fetchImpl: async () => new Response(JSON.stringify({ USD: -5 }), { status: 200 }),
    });
    assert.equal(fallback.status, 'fallback');
    assert.equal(isValidBtcUsdRate(fallback.rate), true);
    assert.equal(isValidBtcUsdRate(-10), false);
    assert.equal(isValidBtcUsdRate('NaN'), false);
  });

  it('ships a subpath-safe offline PWA Service Worker that never caches cross-origin or Watchtower API traffic', () => {
    const swSrc = fs.readFileSync(path.resolve('public/sw.js'), 'utf8');
    assert.ok(swSrc.includes('bark_ffi_wasm_bg.wasm'), 'SW must precache Bark WASM');
    assert.ok(swSrc.includes('url.origin !== self.location.origin'), 'SW must skip cross-origin traffic');
    assert.ok(swSrc.includes('/watchtower-api/'), 'SW must never cache Watchtower API');
    assert.ok(swSrc.includes('self.registration.scope'), 'SW must resolve URLs relative to scope for subpath deploys');
  });
});

describe('Second-Pass Security Audit Regressions (R2-01..R2-08)', () => {
  it('enforces HTTPS on remote Watchtower URLs and never leaks Bearer secret on /health (R2-02)', async () => {
    assert.equal(validateWatchtowerBaseUrl('https://wt.example.com/'), 'https://wt.example.com');
    assert.equal(validateWatchtowerBaseUrl('http://127.0.0.1:8787/'), 'http://127.0.0.1:8787');
    assert.equal(validateWatchtowerBaseUrl('http://localhost:8787'), 'http://localhost:8787');
    assert.equal(validateWatchtowerBaseUrl('/watchtower-api/'), '/watchtower-api');
    assert.equal(validateWatchtowerBaseUrl(''), '');

    assert.throws(() => validateWatchtowerBaseUrl('http://evil.example.com'), /HTTPS/);
    assert.throws(() => validateWatchtowerBaseUrl('//evil.example.com'), /Invalid Watchtower URL/);
    assert.throws(() => validateWatchtowerBaseUrl('https://user:pass@wt.example.com'), /credentials/);
    assert.throws(() => validateWatchtowerBaseUrl('javascript:alert(1)'), /HTTPS/);

    // Verify WatchtowerClient.health() omits Authorization header while getVault() sends it
    const httpMod = await import('node:http');
    const seenAuth = {};
    const mockSrv = httpMod.createServer((req, res) => {
      seenAuth[req.url] = req.headers.authorization || null;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise((r) => mockSrv.listen(0, '127.0.0.1', r));
    try {
      const client = new WatchtowerClient(`http://127.0.0.1:${mockSrv.address().port}`);
      const secret = generateWatchtowerSecret();
      client.setAuthToken(secret);
      await client.health();
      await client.getVault('kv_testvault01');
      assert.equal(seenAuth['/health'], null, '/health must never transmit Bearer secret');
      assert.equal(seenAuth['/api/v1/vaults/kv_testvault01'], `Bearer ${secret}`);
    } finally {
      await new Promise((r) => mockSrv.close(r));
    }
  });

  it('derives deterministic non-extractable HKDF local exit key across restarts (R2-06)', async () => {
    const secretA = generateWatchtowerSecret();
    const secretB = generateWatchtowerSecret();

    const keySession1 = await deriveLocalExitAesKey(secretA);
    const keySession2 = await deriveLocalExitAesKey(secretA);
    const keyOther = await deriveLocalExitAesKey(secretB);

    assert.equal(keySession1.extractable, false);
    const snapshot = { vtxos: [{ id: 'v1' }], tipHeight: 300_000 };
    const encrypted = await encryptWithSessionKey(keySession1, snapshot);

    // Decryptable in a new browser session with the same vault secret
    const restored = await decryptWithSessionKey(keySession2, encrypted);
    assert.deepEqual(restored, snapshot);

    // Different vault secret fails decryption
    await assert.rejects(() => decryptWithSessionKey(keyOther, encrypted));
  });

  it('verifies runtime WASM SHA-256 pinning, SW cache-version binding, BDK address caching, and safe proxy defaults (R2-01, R2-04, R2-05, R2-07)', () => {
    const engineSrc = fs.readFileSync(path.resolve('src/bark-wasm-engine.js'), 'utf8');
    const swSrc = fs.readFileSync(path.resolve('public/sw.js'), 'utf8');
    const dockerfileWt = fs.readFileSync(path.resolve('Dockerfile.watchtower'), 'utf8');
    const wtSrc = fs.readFileSync(path.resolve('watchtower/server.js'), 'utf8');
    const vaultSrc = fs.readFileSync(path.resolve('src/vault-storage.js'), 'utf8');

    // R2-01: getSnapshot reuses cached BDK address instead of calling newAddress() every 20s
    assert.ok(engineSrc.includes('this.getOrCreateOnchainAddress()'));
    assert.ok(!engineSrc.includes('this.onchain ? this.onchain.newAddress()'));

    // R2-04: Standalone Watchtower Dockerfile defaults TRUST_PROXY=0 & server checks private peer IP
    assert.ok(dockerfileWt.includes('ENV TRUST_PROXY=0'));
    assert.ok(wtSrc.includes('isPrivateOrLoopbackIp(peerIp)'));
    assert.ok(wtSrc.includes('MAX_RATE_BUCKETS'));

    // R2-05: Runtime WASM SHA-256 verification + SW cache version matches pinned hash prefix
    assert.ok(engineSrc.includes("crypto.subtle.digest('SHA-256', bytes)"));
    assert.ok(swSrc.includes(EXPECTED_WASM_SHA256.slice(0, 12)));

    // R2-07: unlockEncryptedVault isolates decrypt catch from non-fatal v2 upgrade write
    assert.ok(vaultSrc.includes('Vault silent v2 upgrade deferred'));
  });
});

describe('Third-Pass Security Audit Regressions (R3-01..R3-06)', () => {
  it('verifies BIP-173 Bech32 and BIP-350 Bech32m checksums and catches 1-char typos (R3-06)', () => {
    // Official BIP-173 SegWit v0 & BIP-350 Taproot v1 test vectors
    const mainnetSegwit = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
    const mainnetTaproot = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr';
    const signetSegwit = 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx';
    const signetTaproot = 'tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c';

    assert.equal(isValidOnchainAddressForNetwork(mainnetSegwit, 'Bitcoin'), true);
    assert.equal(isValidOnchainAddressForNetwork(mainnetTaproot, 'Bitcoin'), true);
    assert.equal(isValidOnchainAddressForNetwork(signetSegwit, 'Signet'), true);
    assert.equal(isValidOnchainAddressForNetwork(signetTaproot, 'Signet'), true);

    // 1-character typo in Taproot / SegWit checksum must be rejected
    const typoTaproot = mainnetTaproot.slice(0, -1) + 'q';
    const typoSignet = signetTaproot.slice(0, -1) + 'p';
    assert.equal(isValidOnchainAddressForNetwork(typoTaproot, 'Bitcoin'), false);
    assert.equal(isValidOnchainAddressForNetwork(typoSignet, 'Signet'), false);

    // Mixed case rejected per BIP-173
    assert.equal(verifyBech32Address('Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', 'bc'), false);
  });

  it('rejects malformed triggerLeadBlocks and encryptedCapsule and serializes concurrent check/sync (R3-02, R3-03)', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'keel-wt-r3-'));
    const slowEsplora = async (url) => {
      if (String(url).endsWith('/blocks/tip/height')) {
        await new Promise((r) => setTimeout(r, 120));
        return new Response('250000', { status: 200 });
      }
      return new Response('ok', { status: 200 });
    };
    const srv = createWatchtowerServer({
      dataDir: dir,
      enableBackgroundLoop: false,
      esploraFetchImpl: slowEsplora,
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const url = `http://127.0.0.1:${srv.address().port}`;
    try {
      const token = generateWatchtowerSecret();
      const vaultId = await deriveVaultIdFromSecret(token);
      const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` };

      // R3-03: Reject NaN / out-of-range triggerLeadBlocks & invalid encryptedCapsule
      const badLead = await fetch(`${url}/api/v1/vaults/${vaultId}/sync`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ triggerLeadBlocks: 'not-a-number' }),
      });
      assert.equal(badLead.status, 400);

      const lowLead = await fetch(`${url}/api/v1/vaults/${vaultId}/sync`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ triggerLeadBlocks: 2 }),
      });
      assert.equal(lowLead.status, 400);

      const badCap = await fetch(`${url}/api/v1/vaults/${vaultId}/sync`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ encryptedCapsule: { format: 'unknown-v9', ciphertext: 'abc' } }),
      });
      assert.equal(badCap.status, 400);

      // Seed initial vault with 1 VTXO
      const initSync = await fetch(`${url}/api/v1/vaults/${vaultId}/sync`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          triggerLeadBlocks: 144,
          vtxos: [{ id: 'vtxo_old', amountSats: 10000, expiryHeight: 300000 }],
        }),
      });
      assert.equal(initSync.status, 200);

      // R3-02: Fire slow checkVault + concurrent POST /sync with 2 VTXOs — checkVault must NOT clobber the new sync!
      const checkPromise = fetch(`${url}/api/v1/vaults/${vaultId}/check`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ dryRun: true }),
      });
      await new Promise((r) => setTimeout(r, 20));
      const syncPromise = fetch(`${url}/api/v1/vaults/${vaultId}/sync`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          vtxos: [
            { id: 'vtxo_old', amountSats: 10000, expiryHeight: 300000 },
            { id: 'vtxo_new', amountSats: 50000, expiryHeight: 305000 },
          ],
        }),
      });

      const [checkRes, syncRes] = await Promise.all([checkPromise, syncPromise]);
      assert.equal(checkRes.status, 200);
      assert.equal(syncRes.status, 200);

      // Final persisted state MUST retain both VTXOs (not clobbered back to 1)
      const finalState = await (await fetch(`${url}/api/v1/vaults/${vaultId}`, { headers })).json();
      assert.equal(finalState.armedVtxos, 2);
    } finally {
      await new Promise((r) => srv.close(r));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('enforces client file size caps, stale-DB cleanup on wallet switch, and unified unlock backoff (R3-01, R3-04, R3-05)', async () => {
    // R3-05: Oversized QR image rejected before decode
    await assert.rejects(() => decodeQrFromImageFile({ size: 20 * 1024 * 1024 }), /15 MB limit/);

    const appSrc = fs.readFileSync(path.resolve('src/app.js'), 'utf8');
    // R3-01: clearBarkWasmDatabases called on create & restore
    const clearMatches = appSrc.match(/await clearBarkWasmDatabases\(\)/g) || [];
    assert.ok(clearMatches.length >= 2, 'clearBarkWasmDatabases must run on both create and restore');
    // R3-04: unlockWithBackoff shared across gate, seed checkup, and capsule export
    const backoffMatches = appSrc.match(/await unlockWithBackoff\(/g) || [];
    assert.ok(backoffMatches.length >= 3, 'unlockWithBackoff must guard unlock, seed checkup, and capsule export');
    // R3-05: 5 MB cap on capsule restore file
    assert.ok(appSrc.includes('MAX_CAPSULE_FILE_BYTES'));
  });
});

describe('Keel v1.1 — Multi-Currency, Encrypted Contacts, Custom Servers & Paper Backup', () => {
  it('supports 7 fiat currencies from mempool.space and formats symbols & decimals accurately', async () => {
    const memStore = new Map();
    const mockStorage = { getItem: (k) => memStore.get(k) ?? null, setItem: (k, v) => memStore.set(k, v) };
    const priceState = await fetchLiveBtcUsdRate({
      storage: mockStorage,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({ USD: 90000, EUR: 83000, GBP: 71000, CAD: 124000, CHF: 79000, AUD: 138000, JPY: 13950000 }),
          { status: 200 }
        ),
    });

    assert.equal(getRateForCurrency(priceState, 'EUR').rate, 83000);
    assert.equal(getRateForCurrency(priceState, 'JPY').rate, 13950000);
    assert.equal(formatAmount(100_000_000, 'usd', 83000, 'EUR'), '~€83,000.00');
    assert.equal(formatAmount(100_000_000, 'usd', 79000, 'CHF'), '~CHF 79,000.00');
    assert.equal(formatAmount(100_000_000, 'usd', 13950000, 'JPY'), '~¥13,950,000');
  });

  it('matches trusted contacts and flags 1-2 char typosquatted Lightning Addresses', () => {
    const contacts = [
      { id: 'c1', name: 'Alice', address: 'alice@second.tech' },
      { id: 'c2', name: 'Cold Vault', address: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx' },
    ];

    const exact = matchSavedContacts('ALICE@second.tech', contacts);
    assert.equal(exact.match?.name, 'Alice');
    assert.equal(exact.lookalike, null);

    const typo = matchSavedContacts('al1ce@second.tech', contacts);
    assert.equal(typo.match, null);
    assert.equal(typo.lookalike?.name, 'Alice');

    const unrelated = matchSavedContacts('bob@otherdomain.org', contacts);
    assert.equal(unrelated.match, null);
    assert.equal(unrelated.lookalike, null);
  });

  it('enforces HTTPS or loopback HTTP on custom Ark & Esplora endpoints and cleans up print backup sheet', () => {
    assert.equal(validateRemoteServiceUrl('https://ark.mynode.org/', 'Ark'), 'https://ark.mynode.org');
    assert.equal(validateRemoteServiceUrl('http://127.0.0.1:3535/', 'Ark'), 'http://127.0.0.1:3535');
    assert.equal(validateRemoteServiceUrl('', 'Ark'), '');

    assert.throws(() => validateRemoteServiceUrl('http://ark.remote.org', 'Ark'), /HTTPS/);
    assert.throws(() => validateRemoteServiceUrl('https://user:pass@ark.mynode.org', 'Ark'), /credentials/);
    assert.throws(() => validateRemoteServiceUrl('javascript:alert(1)', 'Ark'), /HTTPS/);

    const appSrc = fs.readFileSync(path.resolve('src/app.js'), 'utf8');
    assert.ok(appSrc.includes("window.addEventListener('afterprint', clearPrintBackupSheet)"));
    assert.ok(appSrc.includes('clearPrintBackupSheet();'));
  });
});




