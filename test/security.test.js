import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  encryptRecoveryCapsule,
  decryptRecoveryCapsule,
  scanDestinationSafety,
  escapeHtml,
  deriveWatchtowerAuthToken,
} from '../src/zero-loss-engine.js';
import {
  createWatchtowerServer,
  normalizeEsploraUrl,
  containsForbiddenSecrets,
} from '../watchtower/server.js';

describe('Zero-Loss Crypto & Sanitization', () => {
  it('encrypts and decrypts a recovery capsule with AES-256-GCM and rejects wrong passphrases', async () => {
    const secretPayload = { mnemonic: 'abandon abandon abandon about', network: 'Signet' };
    const capsule = await encryptRecoveryCapsule(secretPayload, 'super-strong-pass', 10);

    assert.equal(capsule.format, 'bark-zero-loss-capsule-v1');
    assert.equal(capsule.cipher, 'AES-256-GCM');
    assert.ok(!JSON.stringify(capsule).includes('abandon'));

    const decrypted = await decryptRecoveryCapsule(capsule, 'super-strong-pass');
    assert.deepEqual(decrypted, secretPayload);

    await assert.rejects(() => decryptRecoveryCapsule(capsule, 'wrong-passphrase'));
  });

  it('enforces minimum passphrase length', async () => {
    await assert.rejects(
      () => encryptRecoveryCapsule({ a: 1 }, 'short', 10),
      /at least 10 characters/
    );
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

  it('derives deterministic Watchtower auth tokens from public identity', async () => {
    const t1 = await deriveWatchtowerAuthToken('ABCD1234', 'xpub6test');
    const t2 = await deriveWatchtowerAuthToken('ABCD1234', 'xpub6test');
    const t3 = await deriveWatchtowerAuthToken('ABCD1234', 'xpub6other');
    assert.equal(t1.length, 64);
    assert.equal(t1, t2);
    assert.notEqual(t1, t3);
  });
});

describe('Hardened Zero-Trust Watchtower Server', () => {
  let server;
  let baseUrl;
  let tmpDir;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bark-wt-test-'));
    server = createWatchtowerServer({ dataDir: tmpDir, enableBackgroundLoop: false });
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

  it('detects forbidden secret keys in payloads', () => {
    assert.equal(containsForbiddenSecrets({ mnemonic: 'word1 word2' }), true);
    assert.equal(containsForbiddenSecrets({ nested: { xprv: 'xprv9...' } }), true);
    assert.equal(containsForbiddenSecrets({ encryptedCapsule: { ciphertext: 'abc' } }), false);
  });

  it('serves /health with security headers', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    const data = await res.json();
    assert.equal(data.status, 'online');
  });

  it('rejects plaintext mnemonics and SSRF esploraAddress with HTTP 400', async () => {
    const secretRes = await fetch(`${baseUrl}/api/v1/vaults/vaultA123/sync`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mnemonic: 'abandon ability' }),
    });
    assert.equal(secretRes.status, 400);

    const ssrfRes = await fetch(`${baseUrl}/api/v1/vaults/vaultA123/sync`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ esploraAddress: 'http://127.0.0.1:6379' }),
    });
    assert.equal(ssrfRes.status, 400);
  });

  it('enforces per-vault bearer authentication on sync, read, and capsule fetch', async () => {
    const validToken = 'a'.repeat(64);
    const wrongToken = 'b'.repeat(64);

    // First sync binds vault to hashed bearer token
    const createRes = await fetch(`${baseUrl}/api/v1/vaults/vaultAuth1/sync`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${validToken}`,
      },
      body: JSON.stringify({
        network: 'Signet',
        esploraAddress: 'https://esplora.signet.2nd.dev',
        vtxos: [{ id: 'vtxo_1', amountSats: 50000, expiryHeight: 400000 }],
        encryptedCapsule: { format: 'bark-zero-loss-capsule-v1', ciphertext: 'opaque' },
      }),
    });
    assert.equal(createRes.status, 200);

    // Unauthorized overwrite must be rejected with 403
    const hijackRes = await fetch(`${baseUrl}/api/v1/vaults/vaultAuth1/sync`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${wrongToken}`,
      },
      body: JSON.stringify({ vtxos: [] }),
    });
    assert.equal(hijackRes.status, 403);

    // Unauthorized capsule read must be rejected with 403
    const unauthRead = await fetch(`${baseUrl}/api/v1/vaults/vaultAuth1/capsule`);
    assert.equal(unauthRead.status, 403);

    // Authorized capsule read succeeds
    const authRead = await fetch(`${baseUrl}/api/v1/vaults/vaultAuth1/capsule`, {
      headers: { Authorization: `Bearer ${validToken}` },
    });
    assert.equal(authRead.status, 200);
    const cap = await authRead.json();
    assert.equal(cap.ciphertext, 'opaque');
  });
});
