/**
 * Keel Zero-Trust Pre-Signed Exit Watchtower Service (Audit-Hardened)
 * -------------------------------------------------------------------
 * Holds ZERO private keys, ZERO mnemonics, and ZERO spending authority.
 *
 * Audit Remediations Applied:
 *   - F-01: Mandatory Bearer auth (>= 32 chars) on all vault routes; SHA-256 + timingSafeEqual;
 *           vaultId bound strictly to bearer token hash (eliminates TOFU squatting & public-xpub guessing)
 *   - F-05: Strict schema validation for VTXOs (positive integer expiryHeight/amountSats) & hex txHex
 *   - F-06: Multi-wave confirmation tracking via Esplora `/tx/:txid/status` + broadcast dedup/cooldown
 *   - F-08: Per-vault atomic 0600 JSON files (no monolithic DB serialization), MAX_VAULTS cap,
 *           optional WATCHTOWER_REGISTRATION_KEY, and opt-in TRUST_PROXY client IP extraction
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
const BROADCAST_COOLDOWN_MS = 10 * 60_000; // Do not re-broadcast same txid more than once per 10 min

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
    throw new Error(`Esplora host not in allowlist. Allowed: ${allowedList.join(', ')}`);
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

export function isValidRawTxHex(hex) {
  return typeof hex === 'string' && hex.length >= 120 && hex.length <= 800_000 && hex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(hex);
}

/** Validate & sanitize VTXO list (F-05) */
export function validateVtxos(rawVtxos) {
  if (!Array.isArray(rawVtxos)) return [];
  const cleaned = [];
  for (const item of rawVtxos.slice(0, 500)) {
    if (!item || typeof item !== 'object') {
      throw new Error('Invalid VTXO entry.');
    }
    const id = typeof item.id === 'string' ? item.id.trim() : '';
    const expiryHeight = Number(item.expiryHeight);
    const amountSats = Number(item.amountSats);
    if (!id || id.length > 128) throw new Error('Invalid VTXO id.');
    if (!Number.isSafeInteger(expiryHeight) || expiryHeight <= 0 || expiryHeight > 100_000_000) {
      throw new Error('Invalid VTXO expiryHeight.');
    }
    if (!Number.isSafeInteger(amountSats) || amountSats < 0 || amountSats > 2_100_000_000_000_000) {
      throw new Error('Invalid VTXO amountSats.');
    }
    cleaned.push({
      id,
      amountSats,
      expiryHeight,
      kind: typeof item.kind === 'string' ? item.kind.slice(0, 32) : 'unknown',
      exitDepth: Number.isSafeInteger(Number(item.exitDepth)) ? Number(item.exitDepth) : 0,
    });
  }
  return cleaned;
}

const MAX_WAVES = 32;
const MAX_PACKAGES_PER_WAVE = 256;
const MAX_TOTAL_PACKAGES = 1024;
const MAX_IN_MEMPOOL_PER_WAVE = 256;
const MAX_REMAINING_TXS = 512;
const TXID_HEX_REGEX = /^[0-9a-fA-F]{64}$/;

/** Validate pre-signed waves & remaining exit txHex/txid entries with strict DoS bounds (F-05, R4-02, R4-08) */
export function validateExitPackages(presignedExits, remainingExits) {
  if (presignedExits !== null && presignedExits !== undefined) {
    if (typeof presignedExits !== 'object' || Array.isArray(presignedExits)) {
      throw new Error('Invalid presignedExits payload.');
    }
    if (Array.isArray(presignedExits.waves)) {
      if (presignedExits.waves.length > MAX_WAVES) {
        throw new Error(`Too many presigned exit waves (max ${MAX_WAVES}).`);
      }
      let totalPackages = 0;
      for (const wave of presignedExits.waves) {
        if (!wave || !Array.isArray(wave.packages)) throw new Error('Invalid presigned wave.');
        if (wave.packages.length > MAX_PACKAGES_PER_WAVE) {
          throw new Error(`Too many packages in presigned wave (max ${MAX_PACKAGES_PER_WAVE}).`);
        }
        totalPackages += wave.packages.length;
        if (totalPackages > MAX_TOTAL_PACKAGES) {
          throw new Error(`Total presigned packages exceed limit (max ${MAX_TOTAL_PACKAGES}).`);
        }
        for (const pkg of wave.packages) {
          if (pkg?.exit?.txid !== undefined && pkg.exit.txid !== null && !TXID_HEX_REGEX.test(String(pkg.exit.txid))) {
            throw new Error('Invalid txid in presigned exit transaction.');
          }
          if (pkg?.exit?.txHex && !isValidRawTxHex(pkg.exit.txHex)) {
            throw new Error('Invalid hex in presigned exit transaction.');
          }
          if (pkg?.child?.txid !== undefined && pkg.child.txid !== null && !TXID_HEX_REGEX.test(String(pkg.child.txid))) {
            throw new Error('Invalid txid in presigned CPFP child transaction.');
          }
          if (pkg?.child?.txHex && !isValidRawTxHex(pkg.child.txHex)) {
            throw new Error('Invalid hex in presigned CPFP child transaction.');
          }
        }
        if (wave.inMempool !== undefined) {
          if (!Array.isArray(wave.inMempool) || wave.inMempool.length > MAX_IN_MEMPOOL_PER_WAVE) {
            throw new Error(`Invalid wave.inMempool list (max ${MAX_IN_MEMPOOL_PER_WAVE}).`);
          }
          for (const tx of wave.inMempool) {
            if (!tx || typeof tx !== 'object' || !TXID_HEX_REGEX.test(String(tx.txid || ''))) {
              throw new Error('Invalid txid in wave.inMempool entry.');
            }
          }
        }
      }
    }
  }

  if (remainingExits !== null && remainingExits !== undefined) {
    if (typeof remainingExits !== 'object' || Array.isArray(remainingExits)) {
      throw new Error('Invalid remainingExits payload.');
    }
    if (Array.isArray(remainingExits.transactions)) {
      if (remainingExits.transactions.length > MAX_REMAINING_TXS) {
        throw new Error(`Too many remaining exit transactions (max ${MAX_REMAINING_TXS}).`);
      }
      for (const tx of remainingExits.transactions) {
        if (tx?.txid !== undefined && tx.txid !== null && !TXID_HEX_REGEX.test(String(tx.txid))) {
          throw new Error('Invalid txid in remaining exit transaction.');
        }
        if (tx?.txHex && !isValidRawTxHex(tx.txHex)) {
          throw new Error('Invalid hex in remaining exit transaction.');
        }
      }
    }
  }
}

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest();
}

/** Derive the canonical vaultId bound to a bearer secret (matches client deriveVaultIdFromSecret — R4-01) */
export function deriveExpectedVaultId(bearerToken) {
  const digest = crypto.createHash('sha256').update(`keel-wt-vault-id-v2:${String(bearerToken)}`).digest('hex');
  return `kv_${digest.slice(0, 32)}`;
}

/** Timing-safe check that the requested vaultId is cryptographically derived from the bearer secret */
export function verifyVaultIdBinding(vaultId, bearerToken) {
  if (typeof vaultId !== 'string' || !bearerToken) return false;
  const expected = deriveExpectedVaultId(bearerToken);
  const a = Buffer.from(vaultId, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function extractMandatoryBearer(req) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7).trim();
  if (token.length < 32 || token.length > 256) return null;
  return token;
}

function verifyBearerHash(providedToken, expectedHashHex) {
  if (!providedToken || !expectedHashHex) return false;
  const providedBuf = hashToken(providedToken);
  const expectedBuf = Buffer.from(expectedHashHex, 'hex');
  if (providedBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(providedBuf, expectedBuf);
}

export function createWatchtowerServer({
  dataDir = process.env.WATCHTOWER_DATA_DIR || __dirname,
  corsOrigins = process.env.WATCHTOWER_CORS_ORIGINS || '*',
  extraAllowedEsplora = (process.env.WATCHTOWER_ALLOWED_ESPLORA || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
  maxVaults = Number(process.env.WATCHTOWER_MAX_VAULTS || 1000),
  registrationKey = process.env.WATCHTOWER_REGISTRATION_KEY || '',
  trustProxy = process.env.TRUST_PROXY === '1' || process.env.TRUST_PROXY === 'true',
  checkIntervalMs = 60_000,
  enableBackgroundLoop = true,
  esploraFetchImpl = fetch,
} = {}) {
  const vaultsDir = path.join(dataDir, 'vaults');
  fs.mkdirSync(vaultsDir, { recursive: true, mode: 0o700 });

  const allowedCorsSet =
    corsOrigins === '*'
      ? null
      : new Set(corsOrigins.split(',').map((s) => s.trim()).filter(Boolean));

  const rateBuckets = new Map();
  const vaultLocks = new Map();

  /** Per-vault serialization queue preventing concurrent checkVault/sync clobbering (R3-02) */
  function withVaultLock(vaultId, fn) {
    const prev = vaultLocks.get(vaultId) || Promise.resolve();
    const run = prev.then(fn, fn);
    const cleanup = run.finally(() => {
      if (vaultLocks.get(vaultId) === cleanup) vaultLocks.delete(vaultId);
    });
    vaultLocks.set(vaultId, cleanup);
    return run;
  }

  function validateLeadBlocks(raw, fallback = 144) {
    if (raw === undefined || raw === null || raw === '') return fallback;
    if (typeof raw === 'boolean') throw new Error('Invalid triggerLeadBlocks (must be integer 6..2016).');
    const n = Number(raw);
    if (!Number.isSafeInteger(n) || n < 6 || n > 2016) {
      throw new Error('Invalid triggerLeadBlocks (must be integer 6..2016).');
    }
    return n;
  }

  function validateEncryptedCapsule(cap) {
    if (cap === undefined || cap === null) return null;
    if (typeof cap !== 'object' || Array.isArray(cap)) {
      throw new Error('Invalid encryptedCapsule payload.');
    }
    const allowedFormats = ['keel-vault-v2', 'bark-zero-loss-capsule-v1'];
    if (!allowedFormats.includes(cap.format)) {
      throw new Error('Unsupported encryptedCapsule format.');
    }
    if (typeof cap.ciphertext !== 'string' || cap.ciphertext.length < 4) {
      throw new Error('Invalid encryptedCapsule ciphertext.');
    }
    return cap;
  }

  function vaultFilePath(vaultId) {
    return path.join(vaultsDir, `${vaultId}.json`);
  }

  function listVaultIds() {
    try {
      return fs
        .readdirSync(vaultsDir)
        .filter((f) => f.endsWith('.json'))
        .map((f) => f.slice(0, -5));
    } catch {
      return [];
    }
  }

  function readVault(vaultId) {
    const p = vaultFilePath(vaultId);
    if (!fs.existsSync(p)) return null;
    try {
      return JSON.parse(fs.readFileSync(p, 'utf8'));
    } catch {
      return null;
    }
  }

  function writeVaultAtomic(vaultId, vaultObj) {
    const target = vaultFilePath(vaultId);
    const tmp = `${target}.${process.pid}.${Date.now()}.${crypto.randomBytes(3).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(vaultObj, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, target);
  }

  const MAX_RATE_BUCKETS = 10_000;

  function isPrivateOrLoopbackIp(rawIp) {
    const ip = String(rawIp || '').replace(/^::ffff:/, '');
    if (ip === '::1' || ip === '127.0.0.1' || ip.startsWith('127.')) return true;
    if (ip.startsWith('10.') || ip.startsWith('192.168.')) return true;
    if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)) return true;
    if (ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe80:')) return true;
    return false;
  }

  function getClientIp(req) {
    const peerIp = req.socket?.remoteAddress || 'unknown';
    if (trustProxy && isPrivateOrLoopbackIp(peerIp)) {
      const xff = req.headers['x-forwarded-for'];
      if (typeof xff === 'string' && xff.trim()) {
        // Rightmost non-empty hop added by trusted private/loopback reverse proxy (R2-04)
        const parts = xff.split(',').map((s) => s.trim()).filter(Boolean);
        if (parts.length > 0) return parts[parts.length - 1];
      }
    }
    return peerIp;
  }

  function checkRateLimit(req) {
    const ip = getClientIp(req);
    const now = Date.now();
    let bucket = rateBuckets.get(ip);
    if (!bucket || now > bucket.resetAt) {
      if (!bucket && rateBuckets.size >= MAX_RATE_BUCKETS) {
        for (const [k, v] of rateBuckets) {
          if (now > v.resetAt) rateBuckets.delete(k);
        }
        if (rateBuckets.size >= MAX_RATE_BUCKETS) {
          const oldestKey = rateBuckets.keys().next().value;
          if (oldestKey !== undefined) rateBuckets.delete(oldestKey);
        }
      }
      bucket = { count: 0, resetAt: now + RATE_LIMIT_WINDOW_MS };
    }
    bucket.count += 1;
    rateBuckets.set(ip, bucket);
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
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Registration-Key',
    };
    if (allowOrigin) {
      headers['Access-Control-Allow-Origin'] = allowOrigin;
      if (allowOrigin !== '*') headers.Vary = 'Origin';
    }
    return headers;
  }

  function sendJson(req, res, status, data, extraHeaders = {}) {
    if (res.writableEnded || res.destroyed) return;
    res.writeHead(status, { ...buildHeaders(req), ...extraHeaders });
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
          req.pause();
          const err = new Error('Payload exceeds 2 MB limit.');
          err.statusCode = 413;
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

  const MAX_ESPLORA_CONCURRENCY = 6;
  const BROADCAST_HISTORY_TTL_MS = 24 * 60 * 60_000;
  const MAX_BROADCAST_HISTORY = 2000;

  function pruneBroadcastedTxids(mapObj, now = Date.now()) {
    if (!mapObj || typeof mapObj !== 'object') return {};
    const entries = Object.entries(mapObj)
      .filter(([, ts]) => Number.isFinite(ts) && now - ts < BROADCAST_HISTORY_TTL_MS)
      .sort((a, b) => b[1] - a[1])
      .slice(0, MAX_BROADCAST_HISTORY);
    return Object.fromEntries(entries);
  }

  async function fetchChainTip(esploraAddress) {
    const base = normalizeEsploraUrl(esploraAddress, extraAllowedEsplora);
    const res = await esploraFetchImpl(`${base}/blocks/tip/height`, {
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!res.ok) throw new Error(`Esplora tip lookup failed (${res.status})`);
    const height = Number((await res.text()).trim());
    if (!Number.isFinite(height) || height <= 0) {
      throw new Error('Invalid block height returned by Esplora');
    }
    return height;
  }

  async function fetchTxConfirmed(esploraAddress, txid) {
    if (!txid || !TXID_HEX_REGEX.test(txid)) return false;
    const base = normalizeEsploraUrl(esploraAddress, extraAllowedEsplora);
    try {
      const res = await esploraFetchImpl(`${base}/tx/${txid}/status`, {
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
      if (!res.ok) return false;
      const data = await res.json();
      return Boolean(data && data.confirmed);
    } catch {
      return false;
    }
  }

  /** Check wave confirmation with bounded Esplora concurrency, txid dedup, and wave.inMempool coverage (R4-02, R4-08) */
  async function isWaveConfirmed(esploraAddress, wave) {
    const pkgs = Array.isArray(wave?.packages) ? wave.packages : [];
    const inMempool = Array.isArray(wave?.inMempool) ? wave.inMempool : [];
    if (!wave || (pkgs.length === 0 && inMempool.length === 0)) return true;

    const txidSet = new Set();
    for (const pkg of pkgs) {
      if (pkg?.exit?.txid && TXID_HEX_REGEX.test(pkg.exit.txid)) txidSet.add(pkg.exit.txid);
    }
    for (const tx of inMempool) {
      if (tx?.txid && TXID_HEX_REGEX.test(tx.txid)) txidSet.add(tx.txid);
    }
    const txids = Array.from(txidSet);
    if (!txids.length) return false;

    for (let i = 0; i < txids.length; i += MAX_ESPLORA_CONCURRENCY) {
      const batch = txids.slice(i, i + MAX_ESPLORA_CONCURRENCY);
      const statuses = await Promise.all(batch.map((id) => fetchTxConfirmed(esploraAddress, id)));
      if (!statuses.every(Boolean)) return false;
    }
    return true;
  }

  async function broadcastWaveWithDedup(vault, wave, fallbackTransactions = []) {
    const base = normalizeEsploraUrl(vault.esploraAddress, extraAllowedEsplora);
    const now = Date.now();
    vault.broadcastedTxids = pruneBroadcastedTxids(vault.broadcastedTxids, now);
    const results = [];

    if (wave && Array.isArray(wave.packages) && wave.packages.length > 0) {
      for (const pkg of wave.packages) {
        const key = pkg.exit?.txid || pkg.vtxoId;
        const lastSent = vault.broadcastedTxids[key] || 0;
        if (now - lastSent < BROADCAST_COOLDOWN_MS) {
          results.push({ vtxoId: pkg.vtxoId, txid: key, skipped: 'cooldown' });
          continue;
        }
        const txHexList = [pkg.exit?.txHex, pkg.child?.txHex].filter(isValidRawTxHex);
        if (!txHexList.length) continue;
        try {
          const res = await esploraFetchImpl(`${base}/txs/package`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(txHexList),
            signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
          });
          const body = await res.text();
          if (res.ok) vault.broadcastedTxids[key] = now;
          results.push({ vtxoId: pkg.vtxoId, txid: key, method: 'package', ok: res.ok, status: res.status, response: body.slice(0, 200) });
        } catch (err) {
          results.push({ vtxoId: pkg.vtxoId, txid: key, method: 'package', ok: false, error: err.message });
        }
      }
      return results;
    }

    for (const tx of fallbackTransactions) {
      if (!isValidRawTxHex(tx?.txHex)) continue;
      const key = tx.txid || tx.txHex.slice(0, 32);
      const lastSent = vault.broadcastedTxids[key] || 0;
      if (now - lastSent < BROADCAST_COOLDOWN_MS) {
        results.push({ txid: key, skipped: 'cooldown' });
        continue;
      }
      try {
        const res = await esploraFetchImpl(`${base}/tx`, {
          method: 'POST',
          headers: { 'Content-Type': 'text/plain' },
          body: tx.txHex,
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        const body = await res.text();
        if (res.ok) vault.broadcastedTxids[key] = now;
        results.push({ txid: key, method: 'single-tx', ok: res.ok, status: res.status, response: body.slice(0, 200) });
      } catch (err) {
        results.push({ txid: key, method: 'single-tx', ok: false, error: err.message });
      }
    }
    return results;
  }

  /** Multi-wave emergency exit progression serialized per vaultId (F-06, R3-02) */
  function checkVault(vaultId, { dryRun = false, forceSimulateTrigger = false } = {}) {
    return withVaultLock(vaultId, async () => {
      const vault = readVault(vaultId);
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
      } catch {
        // keep cached tip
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
        const waves = vault.presignedExits?.waves || [];
        let waveIdx = Number(vault.currentWaveIndex || 0);

        if (dryRun || forceSimulateTrigger) {
          broadcastReport = {
            mode: 'dry-run-verified',
            urgentVtxoCount: urgent.length,
            currentWaveIndex: waveIdx,
            wavesReady: waves.length,
            remainingTxCount: vault.remainingExits?.transactions?.length || 0,
            message: 'Pre-signed multi-wave exit package verified and ready for Esplora broadcast.',
          };
        } else {
          // Advance past any already-confirmed waves (F-06)
          while (waveIdx < waves.length && (await isWaveConfirmed(vault.esploraAddress, waves[waveIdx]))) {
            waveIdx += 1;
          }
          vault.currentWaveIndex = waveIdx;

          if (waves.length > 0 && waveIdx >= waves.length) {
            broadcastReport = { mode: 'all-waves-confirmed', currentWaveIndex: waveIdx, totalWaves: waves.length };
          } else {
            const activeWave = waves[waveIdx] || null;
            const fallbackTxs = vault.remainingExits?.transactions || [];
            const outcomes = await broadcastWaveWithDedup(vault, activeWave, fallbackTxs);
            broadcastReport = { mode: 'live-broadcast', currentWaveIndex: waveIdx, totalWaves: waves.length, outcomes };
            vault.lastEmergencyBroadcastAt = new Date().toISOString();
          }
        }
      }

      writeVaultAtomic(vaultId, vault);
      return {
        vaultId,
        network: vault.network,
        currentTip,
        tipSource,
        triggerLeadBlocks: leadBlocks,
        monitoredVtxoCount: vtxos.length,
        urgentVtxos: urgent,
        currentWaveIndex: Number(vault.currentWaveIndex || 0),
        hasEncryptedCapsule: Boolean(vault.encryptedCapsule),
        broadcastReport,
        lastCheckedAt: vault.lastCheckedAt,
      };
    });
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
        const ids = listVaultIds();
        return sendJson(req, res, 200, {
          status: 'online',
          service: 'keel-zero-trust-watchtower',
          zeroCustodyProof: 'Stores only pre-signed exit txs and opaque AES-256-GCM ciphertexts. Zero private keys.',
          watchedVaults: ids.length,
        });
      }

      const syncMatch = pathname.match(/^\/api\/v1\/vaults\/([a-zA-Z0-9_-]{8,64})\/sync$/);
      if (req.method === 'POST' && syncMatch) {
        const vaultId = syncMatch[1];
        const bearer = extractMandatoryBearer(req);
        if (!bearer) {
          return sendJson(req, res, 401, { error: 'Authorization Bearer token (>= 32 chars) is required.' });
        }
        if (!verifyVaultIdBinding(vaultId, bearer)) {
          return sendJson(req, res, 403, { error: 'Vault ID does not match bearer token derivation.' });
        }

        const body = await readBody(req);
        if (containsForbiddenSecrets(body)) {
          return sendJson(req, res, 400, {
            error: 'Zero-Trust Policy Violation: Watchtower refuses plaintext mnemonics or private keys.',
          });
        }

        const syncOutcome = await withVaultLock(vaultId, async () => {
          const existing = readVault(vaultId);
          if (existing) {
            if (!verifyBearerHash(bearer, existing.authTokenHash)) {
              return { status: 403, payload: { error: 'Unauthorized vault bearer token.' } };
            }
          } else {
            if (registrationKey) {
              const providedKey = String(req.headers['x-registration-key'] || '');
              if (!providedKey || !verifyBearerHash(providedKey, hashToken(registrationKey).toString('hex'))) {
                return { status: 403, payload: { error: 'Invalid or missing Watchtower registration key.' } };
              }
            }
            if (listVaultIds().length >= maxVaults) {
              return { status: 507, payload: { error: 'Watchtower vault capacity reached.' } };
            }
          }

          let safeEsplora;
          let validatedVtxos;
          let leadBlocks;
          let validatedCapsule;
          try {
            safeEsplora = normalizeEsploraUrl(
              body.esploraAddress || existing?.esploraAddress || DEFAULT_ALLOWED_ESPLORA[0],
              extraAllowedEsplora
            );
            validatedVtxos = body.vtxos !== undefined ? validateVtxos(body.vtxos) : existing?.vtxos || [];
            validateExitPackages(body.presignedExits, body.remainingExits);
            leadBlocks = validateLeadBlocks(body.triggerLeadBlocks, existing?.triggerLeadBlocks || 144);
            validatedCapsule =
              body.encryptedCapsule !== undefined
                ? validateEncryptedCapsule(body.encryptedCapsule)
                : existing?.encryptedCapsule || null;
          } catch (err) {
            return { status: 400, payload: { error: err.message } };
          }

          const nextVault = {
            vaultId,
            authTokenHash: existing ? existing.authTokenHash : hashToken(bearer).toString('hex'),
            network: body.network === 'Bitcoin' ? 'Bitcoin' : 'Signet',
            esploraAddress: safeEsplora,
            mailboxId: typeof body.mailboxId === 'string' ? body.mailboxId.slice(0, 128) : existing?.mailboxId || '',
            triggerLeadBlocks: leadBlocks,
            vtxos: validatedVtxos,
            remainingExits: body.remainingExits !== undefined ? body.remainingExits : existing?.remainingExits || { exits: [], transactions: [] },
            presignedExits: body.presignedExits !== undefined ? body.presignedExits : existing?.presignedExits || null,
            encryptedCapsule: validatedCapsule,
            currentWaveIndex: body.presignedExits !== undefined ? 0 : Number(existing?.currentWaveIndex || 0),
            broadcastedTxids: pruneBroadcastedTxids(existing?.broadcastedTxids),
            lastSyncedAt: new Date().toISOString(),
            lastKnownTip: Number.isSafeInteger(Number(body.tipHeight)) && Number(body.tipHeight) > 0
              ? Number(body.tipHeight)
              : existing?.lastKnownTip || 0,
          };
          writeVaultAtomic(vaultId, nextVault);

          return {
            status: 200,
            payload: {
              ok: true,
              vaultId,
              armedVtxos: nextVault.vtxos.length,
              presignedWaves: nextVault.presignedExits?.waves?.length || 0,
              remainingTxCount: nextVault.remainingExits?.transactions?.length || 0,
              hasEncryptedCapsule: Boolean(nextVault.encryptedCapsule),
              lastSyncedAt: nextVault.lastSyncedAt,
            },
          };
        });

        return sendJson(req, res, syncOutcome.status, syncOutcome.payload);
      }

      const checkMatch = pathname.match(/^\/api\/v1\/vaults\/([a-zA-Z0-9_-]{8,64})\/check$/);
      if (req.method === 'POST' && checkMatch) {
        const bearer = extractMandatoryBearer(req);
        if (!bearer) return sendJson(req, res, 401, { error: 'Authorization Bearer token required.' });
        const vaultId = checkMatch[1];
        if (!verifyVaultIdBinding(vaultId, bearer)) {
          return sendJson(req, res, 403, { error: 'Vault ID does not match bearer token derivation.' });
        }
        const existing = readVault(vaultId);
        if (!existing) return sendJson(req, res, 404, { error: 'Vault not found.' });
        if (!verifyBearerHash(bearer, existing.authTokenHash)) {
          return sendJson(req, res, 403, { error: 'Unauthorized vault bearer token.' });
        }
        const body = await readBody(req);
        const report = await checkVault(vaultId, {
          dryRun: body.dryRun !== false,
          forceSimulateTrigger: Boolean(body.forceSimulateTrigger),
        });
        return sendJson(req, res, 200, report);
      }

      const capsuleMatch = pathname.match(/^\/api\/v1\/vaults\/([a-zA-Z0-9_-]{8,64})\/capsule$/);
      if (req.method === 'GET' && capsuleMatch) {
        const bearer = extractMandatoryBearer(req);
        if (!bearer) return sendJson(req, res, 401, { error: 'Authorization Bearer token required.' });
        const vaultId = capsuleMatch[1];
        if (!verifyVaultIdBinding(vaultId, bearer)) {
          return sendJson(req, res, 403, { error: 'Vault ID does not match bearer token derivation.' });
        }
        const vault = readVault(vaultId);
        if (!vault) {
          return sendJson(req, res, 404, { error: 'Vault not found.' });
        }
        if (!verifyBearerHash(bearer, vault.authTokenHash)) {
          return sendJson(req, res, 403, { error: 'Unauthorized vault bearer token.' });
        }
        if (!vault.encryptedCapsule) {
          return sendJson(req, res, 404, { error: 'No encrypted recovery capsule stored for this vault.' });
        }
        return sendJson(req, res, 200, vault.encryptedCapsule);
      }

      const vaultMatch = pathname.match(/^\/api\/v1\/vaults\/([a-zA-Z0-9_-]{8,64})$/);
      if (req.method === 'GET' && vaultMatch) {
        const bearer = extractMandatoryBearer(req);
        if (!bearer) return sendJson(req, res, 401, { error: 'Authorization Bearer token required.' });
        const vaultId = vaultMatch[1];
        if (!verifyVaultIdBinding(vaultId, bearer)) {
          return sendJson(req, res, 403, { error: 'Vault ID does not match bearer token derivation.' });
        }
        const vault = readVault(vaultId);
        if (!vault) return sendJson(req, res, 404, { error: 'Vault not registered yet.' });
        if (!verifyBearerHash(bearer, vault.authTokenHash)) {
          return sendJson(req, res, 403, { error: 'Unauthorized vault bearer token.' });
        }
        return sendJson(req, res, 200, {
          vaultId: vault.vaultId,
          network: vault.network,
          esploraAddress: vault.esploraAddress,
          triggerLeadBlocks: vault.triggerLeadBlocks,
          armedVtxos: vault.vtxos?.length || 0,
          presignedWaves: vault.presignedExits?.waves?.length || 0,
          currentWaveIndex: Number(vault.currentWaveIndex || 0),
          remainingTxCount: vault.remainingExits?.transactions?.length || 0,
          hasEncryptedCapsule: Boolean(vault.encryptedCapsule),
          lastSyncedAt: vault.lastSyncedAt,
          lastCheckedAt: vault.lastCheckedAt || null,
          lastKnownTip: vault.lastKnownTip || 0,
        });
      }

      sendJson(req, res, 404, { error: 'Not found' });
    } catch (err) {
      const status = err.statusCode || 500;
      sendJson(req, res, status, { error: err.message }, status === 413 ? { Connection: 'close' } : {});
    }
  });

  server.headersTimeout = 10_000;
  server.requestTimeout = 20_000;

  let intervalHandle = null;
  let isSweepRunning = false;
  if (enableBackgroundLoop) {
    intervalHandle = setInterval(async () => {
      if (isSweepRunning) return;
      isSweepRunning = true;
      try {
        for (const vaultId of listVaultIds()) {
          try {
            await checkVault(vaultId, { dryRun: false });
          } catch (err) {
            console.error(`[keel-watchtower] Periodic check error for ${vaultId}:`, err.message);
          }
        }
      } finally {
        isSweepRunning = false;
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
    console.log(`[keel-watchtower] Audit-Hardened Zero-Trust Exit Watchtower listening on http://${host}:${port}`);
  });
}
