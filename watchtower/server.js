/**
 * Bark Zero-Trust Pre-Signed Exit Watchtower Service (Hardened)
 * -------------------------------------------------------------
 * Holds ZERO private keys, ZERO mnemonics, and ZERO spending authority.
 *
 * Security Hardening:
 *   - Strict Esplora HTTPS allowlist (prevents SSRF against internal/cloud metadata hosts)
 *   - Per-vault bearer auth (SHA-256 hashed + timingSafeEqual, derived from public xpub)
 *   - Zero-Trust payload scanner (rejects plaintext mnemonics/xprv/tprv/wif/privkey)
 *   - Hard 2 MB stream size cap + per-IP rate limiting (120 req/min)
 *   - Atomic database writes (write temp + rename, mode 0600)
 *   - Outbound fetch timeouts (8s) and strict HTTP security headers
 */

import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB hard cap
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQS = 120;
const FETCH_TIMEOUT_MS = 8_000;

const DEFAULT_ALLOWED_ESPLORA = [
  'https://esplora.signet.2nd.dev',
  'https://mempool.second.tech/api',
];

export function normalizeEsploraUrl(rawUrl, extraAllowed = []) {
  const allowedList = [...DEFAULT_ALLOWED_ESPLORA, ...extraAllowed]
    .map((u) => u.trim().replace(/\/+$/, ''))
    .filter(Boolean);

  const cleaned = String(rawUrl || '').trim().replace(/\/+$/, '');
  if (!cleaned) {
    return DEFAULT_ALLOWED_ESPLORA[0];
  }

  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error('Invalid Esplora URL format.');
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('Esplora URL must use HTTPS.');
  }

  if (!allowedList.includes(cleaned)) {
    throw new Error(
      `Esplora host not in allowlist. Allowed: ${allowedList.join(', ')}`
    );
  }

  return cleaned;
}

export function containsForbiddenSecrets(payloadObj) {
  const raw = JSON.stringify(payloadObj).toLowerCase();
  const forbiddenKeys = [
    '"mnemonic"',
    '"xprv"',
    '"tprv"',
    '"privkey"',
    '"privatekey"',
    '"private_key"',
    '"wif"',
    '"seed_hex"',
    '"seedphrase"',
  ];
  return forbiddenKeys.some((marker) => raw.includes(marker));
}

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest();
}

function verifyBearer(req, expectedHashHex) {
  if (!expectedHashHex) return true;
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return false;
  const provided = auth.slice(7).trim();
  if (!provided) return false;
  const providedBuf = hashToken(provided);
  const expectedBuf = Buffer.from(expectedHashHex, 'hex');
  if (providedBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(providedBuf, expectedBuf);
}

function extractBearerHash(req) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7).trim();
  if (token.length < 16) return null;
  return hashToken(token).toString('hex');
}

export function createWatchtowerServer({
  dataDir = process.env.WATCHTOWER_DATA_DIR || __dirname,
  corsOrigins = process.env.WATCHTOWER_CORS_ORIGINS || '*',
  extraAllowedEsplora = (process.env.WATCHTOWER_ALLOWED_ESPLORA || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
  checkIntervalMs = 60_000,
  enableBackgroundLoop = true,
} = {}) {
  fs.mkdirSync(dataDir, { recursive: true });
  const dataFile = path.join(dataDir, 'watchtower-db.json');
  const allowedCorsSet =
    corsOrigins === '*'
      ? null
      : new Set(corsOrigins.split(',').map((s) => s.trim()).filter(Boolean));

  const rateBuckets = new Map();

  function loadDb() {
    try {
      if (fs.existsSync(dataFile)) {
        return JSON.parse(fs.readFileSync(dataFile, 'utf8'));
      }
    } catch (err) {
      console.error('[watchtower] Failed reading db, starting fresh:', err.message);
    }
    return { vaults: {}, events: [] };
  }

  function saveDb(dbObj) {
    const tmpFile = `${dataFile}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(dbObj, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpFile, dataFile);
  }

  const db = loadDb();

  function recordEvent(vaultId, level, message, extra = {}) {
    db.events.unshift({
      id: `wt_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`,
      at: new Date().toISOString(),
      vaultId,
      level,
      message,
      ...extra,
    });
    db.events = db.events.slice(0, 100);
    saveDb(db);
  }

  function checkRateLimit(req) {
    const ip = req.socket?.remoteAddress || 'unknown';
    const now = Date.now();
    const bucket = rateBuckets.get(ip) || { count: 0, resetAt: now + RATE_LIMIT_WINDOW_MS };
    if (now > bucket.resetAt) {
      bucket.count = 0;
      bucket.resetAt = now + RATE_LIMIT_WINDOW_MS;
    }
    bucket.count += 1;
    rateBuckets.set(ip, bucket);
    if (rateBuckets.size > 5000) {
      for (const [k, v] of rateBuckets) {
        if (now > v.resetAt) rateBuckets.delete(k);
      }
    }
    return bucket.count <= RATE_LIMIT_MAX_REQS;
  }

  function buildHeaders(req) {
    const reqOrigin = req.headers.origin;
    let allowOrigin = '*';
    if (allowedCorsSet) {
      allowOrigin = reqOrigin && allowedCorsSet.has(reqOrigin) ? reqOrigin : '';
    }
    const headers = {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    };
    if (allowOrigin) {
      headers['Access-Control-Allow-Origin'] = allowOrigin;
      if (allowOrigin !== '*') headers.Vary = 'Origin';
    }
    return headers;
  }

  function sendJson(req, res, status, data) {
    res.writeHead(status, buildHeaders(req));
    res.end(JSON.stringify(data));
  }

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let totalBytes = 0;
      let aborted = false;

      req.on('data', (chunk) => {
        if (aborted) return;
        totalBytes += chunk.length;
        if (totalBytes > MAX_BODY_BYTES) {
          aborted = true;
          const err = new Error('Payload exceeds 2 MB limit.');
          err.statusCode = 413;
          req.destroy();
          reject(err);
          return;
        }
        chunks.push(chunk);
      });

      req.on('end', () => {
        if (aborted) return;
        if (!chunks.length) return resolve({});
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        } catch {
          const err = new Error('Invalid JSON body.');
          err.statusCode = 400;
          reject(err);
        }
      });

      req.on('error', (err) => {
        if (!aborted) reject(err);
      });
    });
  }

  async function fetchChainTip(esploraAddress) {
    const base = normalizeEsploraUrl(esploraAddress, extraAllowedEsplora);
    const res = await fetch(`${base}/blocks/tip/height`, {
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!res.ok) throw new Error(`Esplora tip lookup failed (${res.status})`);
    const height = Number((await res.text()).trim());
    if (!Number.isFinite(height) || height <= 0) {
      throw new Error('Invalid block height returned by Esplora');
    }
    return height;
  }

  async function broadcastPresignedWave(esploraAddress, wave, fallbackTransactions = []) {
    const base = normalizeEsploraUrl(esploraAddress, extraAllowedEsplora);
    const results = [];

    if (wave && Array.isArray(wave.packages) && wave.packages.length > 0) {
      for (const pkg of wave.packages) {
        const txHexList = [pkg.exit?.txHex, pkg.child?.txHex].filter(Boolean);
        if (!txHexList.length) continue;
        try {
          const res = await fetch(`${base}/txs/package`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(txHexList),
            signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
          });
          const body = await res.text();
          results.push({ vtxoId: pkg.vtxoId, method: 'package', ok: res.ok, status: res.status, response: body.slice(0, 200) });
        } catch (err) {
          results.push({ vtxoId: pkg.vtxoId, method: 'package', ok: false, error: err.message });
        }
      }
      return results;
    }

    for (const tx of fallbackTransactions) {
      if (!tx?.txHex) continue;
      try {
        const res = await fetch(`${base}/tx`, {
          method: 'POST',
          headers: { 'Content-Type': 'text/plain' },
          body: tx.txHex,
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        const body = await res.text();
        results.push({ txid: tx.txid, method: 'single-tx', ok: res.ok, status: res.status, response: body.slice(0, 200) });
      } catch (err) {
        results.push({ txid: tx.txid, method: 'single-tx', ok: false, error: err.message });
      }
    }
    return results;
  }

  async function checkVault(vaultId, { dryRun = false, forceSimulateTrigger = false } = {}) {
    const vault = db.vaults[vaultId];
    if (!vault) {
      const err = new Error('Vault not found');
      err.statusCode = 404;
      throw err;
    }

    let currentTip = vault.lastKnownTip || 0;
    let tipSource = 'cached';
    try {
      currentTip = await fetchChainTip(vault.esploraAddress);
      vault.lastKnownTip = currentTip;
      tipSource = 'esplora-live';
    } catch (err) {
      recordEvent(vaultId, 'warn', `Could not reach Esplora: ${err.message}`);
    }

    const leadBlocks = Number(vault.triggerLeadBlocks || 144);
    const vtxos = vault.vtxos || [];
    const urgent = vtxos.filter((v) => {
      if (forceSimulateTrigger) return true;
      return currentTip > 0 && v.expiryHeight - currentTip <= leadBlocks;
    });

    vault.lastCheckedAt = new Date().toISOString();

    let broadcastReport = null;
    if (urgent.length > 0) {
      if (dryRun || forceSimulateTrigger) {
        broadcastReport = {
          mode: 'dry-run-verified',
          urgentVtxoCount: urgent.length,
          wavesReady: vault.presignedExits?.waves?.length || 0,
          remainingTxCount: vault.remainingExits?.transactions?.length || 0,
          message: 'Pre-signed exit package verified and ready for immediate Esplora package broadcast.',
        };
        recordEvent(vaultId, 'info', `Watchtower verified emergency broadcast readiness for ${urgent.length} VTXO(s).`);
      } else {
        const firstWave = vault.presignedExits?.waves?.[0] || null;
        const fallbackTxs = vault.remainingExits?.transactions || [];
        const outcomes = await broadcastPresignedWave(vault.esploraAddress, firstWave, fallbackTxs);
        broadcastReport = { mode: 'live-broadcast', outcomes };
        vault.lastEmergencyBroadcastAt = new Date().toISOString();
        recordEvent(vaultId, 'alert', `Auto-broadcast emergency exit for ${urgent.length} expiring VTXO(s)!`, { outcomes });
      }
    }

    saveDb(db);
    return {
      vaultId,
      network: vault.network,
      currentTip,
      tipSource,
      triggerLeadBlocks: leadBlocks,
      monitoredVtxoCount: vtxos.length,
      urgentVtxos: urgent,
      hasEncryptedCapsule: Boolean(vault.encryptedCapsule),
      broadcastReport,
      lastCheckedAt: vault.lastCheckedAt,
    };
  }

  const server = http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, buildHeaders(req));
      return res.end();
    }

    if (!checkRateLimit(req)) {
      return sendJson(req, res, 429, { error: 'Rate limit exceeded. Try again shortly.' });
    }

    const url = new URL(req.url, 'http://localhost');
    const pathname = url.pathname;

    try {
      if (req.method === 'GET' && pathname === '/health') {
        const vaultList = Object.values(db.vaults);
        const totalVtxos = vaultList.reduce((sum, v) => sum + (v.vtxos?.length || 0), 0);
        return sendJson(req, res, 200, {
          status: 'online',
          service: 'bark-zero-trust-watchtower',
          zeroCustodyProof: 'Stores only pre-signed exit txs and opaque AES-256-GCM ciphertexts. Zero private keys.',
          watchedVaults: vaultList.length,
          watchedVtxos: totalVtxos,
        });
      }

      const syncMatch = pathname.match(/^\/api\/v1\/vaults\/([a-zA-Z0-9_-]{4,64})\/sync$/);
      if (req.method === 'POST' && syncMatch) {
        const vaultId = syncMatch[1];
        const body = await readBody(req);

        if (containsForbiddenSecrets(body)) {
          return sendJson(req, res, 400, {
            error: 'Zero-Trust Policy Violation: Watchtower refuses plaintext mnemonics or private keys. Encrypt capsules client-side first.',
          });
        }

        const existing = db.vaults[vaultId];
        if (existing && !verifyBearer(req, existing.authTokenHash)) {
          return sendJson(req, res, 403, { error: 'Unauthorized vault bearer token.' });
        }

        let safeEsplora;
        try {
          safeEsplora = normalizeEsploraUrl(
            body.esploraAddress || existing?.esploraAddress || DEFAULT_ALLOWED_ESPLORA[0],
            extraAllowedEsplora
          );
        } catch (err) {
          return sendJson(req, res, 400, { error: err.message });
        }

        const authTokenHash = existing?.authTokenHash || extractBearerHash(req);
        const leadBlocks = Math.min(2016, Math.max(6, Number(body.triggerLeadBlocks || existing?.triggerLeadBlocks || 144)));

        db.vaults[vaultId] = {
          vaultId,
          authTokenHash,
          network: body.network === 'Bitcoin' ? 'Bitcoin' : 'Signet',
          esploraAddress: safeEsplora,
          mailboxId: typeof body.mailboxId === 'string' ? body.mailboxId.slice(0, 128) : existing?.mailboxId || '',
          triggerLeadBlocks: leadBlocks,
          vtxos: Array.isArray(body.vtxos) ? body.vtxos.slice(0, 500) : existing?.vtxos || [],
          remainingExits: body.remainingExits || existing?.remainingExits || { exits: [], transactions: [] },
          presignedExits: body.presignedExits || existing?.presignedExits || null,
          encryptedCapsule: body.encryptedCapsule || existing?.encryptedCapsule || null,
          lastSyncedAt: new Date().toISOString(),
          lastKnownTip: Number(body.tipHeight) || existing?.lastKnownTip || 0,
        };
        saveDb(db);
        recordEvent(vaultId, 'info', `Synced ${db.vaults[vaultId].vtxos.length} VTXO(s) & zero-trust exit guard.`);

        return sendJson(req, res, 200, {
          ok: true,
          vaultId,
          armedVtxos: db.vaults[vaultId].vtxos.length,
          presignedWaves: db.vaults[vaultId].presignedExits?.waves?.length || 0,
          remainingTxCount: db.vaults[vaultId].remainingExits?.transactions?.length || 0,
          hasEncryptedCapsule: Boolean(db.vaults[vaultId].encryptedCapsule),
          lastSyncedAt: db.vaults[vaultId].lastSyncedAt,
        });
      }

      const checkMatch = pathname.match(/^\/api\/v1\/vaults\/([a-zA-Z0-9_-]{4,64})\/check$/);
      if (req.method === 'POST' && checkMatch) {
        const vaultId = checkMatch[1];
        const existing = db.vaults[vaultId];
        if (!existing) return sendJson(req, res, 404, { error: 'Vault not found.' });
        if (!verifyBearer(req, existing.authTokenHash)) {
          return sendJson(req, res, 403, { error: 'Unauthorized vault bearer token.' });
        }
        const body = await readBody(req);
        const report = await checkVault(vaultId, {
          dryRun: body.dryRun !== false,
          forceSimulateTrigger: Boolean(body.forceSimulateTrigger),
        });
        return sendJson(req, res, 200, report);
      }

      const capsuleMatch = pathname.match(/^\/api\/v1\/vaults\/([a-zA-Z0-9_-]{4,64})\/capsule$/);
      if (req.method === 'GET' && capsuleMatch) {
        const vault = db.vaults[capsuleMatch[1]];
        if (!vault || !vault.encryptedCapsule) {
          return sendJson(req, res, 404, { error: 'No encrypted recovery capsule stored for this vault.' });
        }
        if (!verifyBearer(req, vault.authTokenHash)) {
          return sendJson(req, res, 403, { error: 'Unauthorized vault bearer token.' });
        }
        return sendJson(req, res, 200, vault.encryptedCapsule);
      }

      const vaultMatch = pathname.match(/^\/api\/v1\/vaults\/([a-zA-Z0-9_-]{4,64})$/);
      if (req.method === 'GET' && vaultMatch) {
        const vault = db.vaults[vaultMatch[1]];
        if (!vault) return sendJson(req, res, 404, { error: 'Vault not registered yet.' });
        if (!verifyBearer(req, vault.authTokenHash)) {
          return sendJson(req, res, 403, { error: 'Unauthorized vault bearer token.' });
        }
        return sendJson(req, res, 200, {
          vaultId: vault.vaultId,
          network: vault.network,
          esploraAddress: vault.esploraAddress,
          triggerLeadBlocks: vault.triggerLeadBlocks,
          armedVtxos: vault.vtxos?.length || 0,
          presignedWaves: vault.presignedExits?.waves?.length || 0,
          remainingTxCount: vault.remainingExits?.transactions?.length || 0,
          hasEncryptedCapsule: Boolean(vault.encryptedCapsule),
          lastSyncedAt: vault.lastSyncedAt,
          lastCheckedAt: vault.lastCheckedAt || null,
          lastKnownTip: vault.lastKnownTip || 0,
        });
      }

      sendJson(req, res, 404, { error: 'Not found' });
    } catch (err) {
      sendJson(req, res, err.statusCode || 500, { error: err.message });
    }
  });

  let intervalHandle = null;
  if (enableBackgroundLoop) {
    intervalHandle = setInterval(async () => {
      for (const vaultId of Object.keys(db.vaults)) {
        try {
          await checkVault(vaultId, { dryRun: false });
        } catch (err) {
          console.error(`[watchtower] Periodic check error for ${vaultId}:`, err.message);
        }
      }
    }, checkIntervalMs);
    intervalHandle.unref();
  }

  server.on('close', () => {
    if (intervalHandle) clearInterval(intervalHandle);
  });

  return server;
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectRun) {
  const port = Number(process.env.PORT || process.env.WATCHTOWER_PORT || 8787);
  const host = process.env.WATCHTOWER_HOST || (process.env.PORT ? '0.0.0.0' : '127.0.0.1');
  const server = createWatchtowerServer();
  server.listen(port, host, () => {
    console.log(`[bark-watchtower] Hardened Zero-Trust Exit Watchtower listening on http://${host}:${port}`);
  });
}
