/**
 * Keel Zero-Loss Cryptographic & Safety Primitives
 * - Real WebCrypto PBKDF2-SHA256 (600,000 iterations, OWASP 2023+) + AES-256-GCM with AAD header binding
 * - Secret random 256-bit Watchtower token & non-predictable vault ID derivation (F-01)
 * - Strict satoshi integer validation & Bitcoin bounds checks (F-05)
 * - Unicode invisible character & look-alike homoglyph spoofing scanner
 * - Strict HTML escaping utility for XSS prevention
 */

export const BARK_CONSTANTS = {
  REFRESH_VTXO_LIFETIME_BLOCKS: 4032, // ~28 days on Second mainnet Ark server
  BOARD_VTXO_LIFETIME_BLOCKS: 432,    // ~3 days on mainnet
  FREE_REFRESH_WINDOW_BLOCKS: 288,    // 0-fee refresh within 2 days of expiry
  BLOCKS_PER_DAY: 144,
  DUST_ISOLATION_SATS: 330,           // Bark dust isolation threshold for exit checkpoints
  EXIT_FEE_MARGIN: 1.2,               // Bark deterministic exit fee safety margin
  MAX_SUPPLY_SATS: 2_100_000_000_000_000, // 21,000,000 BTC in satoshis
  BTC_USD_RATE: 94250,                // Approximate reference rate (clearly marked est.)
};

const KDF_V2_ITERATIONS = 600_000;
const KDF_V1_LEGACY_ITERATIONS = 210_000;

const HTML_ESCAPE_MAP = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
  '`': '&#96;',
};

/** Strictly escape untrusted strings before any HTML interpolation */
export function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"'`]/g, (ch) => HTML_ESCAPE_MAP[ch]);
}

/**
 * Strictly parse a satoshi integer string (F-05).
 * Rejects scientific notation ("1e6"), decimals ("10.5"), trailing junk, negatives, and > 21M BTC.
 * Returns null if invalid; returns 0 only if allowZero is true and input is empty or "0".
 */
export function parseStrictSatoshis(raw, { allowZero = false } = {}) {
  const s = String(raw ?? '').trim();
  if (s === '') return allowZero ? 0 : null;
  if (!/^\d+$/.test(s)) return null;
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n > BARK_CONSTANTS.MAX_SUPPLY_SATS) return null;
  if (n === 0 && !allowZero) return null;
  return n;
}

/** Derive SHA-256 hex digest using WebCrypto */
export async function sha256Hex(input) {
  const data = new TextEncoder().encode(input);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/** Generate a 256-bit cryptographically random secret bearer token for Watchtower auth (F-01) */
export function generateWatchtowerSecret() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Derive an unguessable Watchtower vault ID from the secret Watchtower bearer token (F-01).
 * Prevents TOFU squatting by anyone who knows the wallet's public fingerprint or xpub.
 */
export async function deriveVaultIdFromSecret(watchtowerSecret) {
  if (!watchtowerSecret || watchtowerSecret.length < 32) {
    throw new Error('Invalid watchtower secret.');
  }
  const digest = await sha256Hex(`keel-wt-vault-id-v2:${watchtowerSecret}`);
  return `kv_${digest.slice(0, 32)}`;
}

function bytesToBase64(bytes) {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function base64ToBytes(str) {
  if (typeof str !== 'string' || !str) {
    throw new Error('Invalid base64 encoding.');
  }
  const binary = atob(str);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function buildCapsuleAad(format, cipher, kdf, iterations) {
  return new TextEncoder().encode(`${format}|${cipher}|${kdf}|${iterations}`);
}

/**
 * Encrypt a Recovery Capsule using PBKDF2-SHA256 (600,000 iterations) + AES-256-GCM
 * with Additional Authenticated Data (AAD) binding the version and KDF parameters (F-04).
 */
export async function encryptRecoveryCapsule(payloadObject, passphrase, minLength = 6) {
  if (typeof passphrase !== 'string' || passphrase.length < minLength) {
    throw new Error(`Use a passphrase of at least ${minLength} characters.`);
  }
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const format = 'keel-vault-v2';
  const cipher = 'AES-256-GCM';
  const kdf = `PBKDF2-SHA256-${KDF_V2_ITERATIONS}`;
  const aad = buildCapsuleAad(format, cipher, kdf, KDF_V2_ITERATIONS);

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  const aesKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: KDF_V2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );

  const plaintext = enc.encode(JSON.stringify(payloadObject));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, plaintext)
  );

  return {
    format,
    cipher,
    kdf,
    iterations: KDF_V2_ITERATIONS,
    createdAt: new Date().toISOString(),
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(ciphertext),
  };
}

/**
 * Decrypt a v2 (`keel-vault-v2`, 600k + AAD) or legacy v1 (`bark-zero-loss-capsule-v1`, 210k) capsule.
 * Strictly validates salt (16 bytes) and IV (12 bytes) before decrypting (F-04).
 */
export async function decryptRecoveryCapsule(capsule, passphrase) {
  if (!capsule || !capsule.salt || !capsule.iv || !capsule.ciphertext) {
    throw new Error('Invalid or unsupported vault capsule format.');
  }
  const isV2 = capsule.format === 'keel-vault-v2';
  const isLegacyV1 = capsule.format === 'bark-zero-loss-capsule-v1';
  if (!isV2 && !isLegacyV1) {
    throw new Error('Unsupported capsule format version.');
  }

  const salt = base64ToBytes(capsule.salt);
  const iv = base64ToBytes(capsule.iv);
  const ciphertext = base64ToBytes(capsule.ciphertext);
  if (salt.byteLength !== 16 || iv.byteLength !== 12 || ciphertext.byteLength < 17) {
    throw new Error('Malformed capsule cryptographic parameters.');
  }

  const iterations = isV2 ? Number(capsule.iterations || KDF_V2_ITERATIONS) : KDF_V1_LEGACY_ITERATIONS;
  if (isV2 && (!Number.isSafeInteger(iterations) || iterations < KDF_V2_ITERATIONS || iterations > 5_000_000)) {
    throw new Error('Invalid KDF iteration count.');
  }

  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  const aesKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );

  const decryptParams = isV2
    ? {
        name: 'AES-GCM',
        iv,
        additionalData: buildCapsuleAad(capsule.format, capsule.cipher || 'AES-256-GCM', capsule.kdf || '', iterations),
      }
    : { name: 'AES-GCM', iv };

  const decrypted = await crypto.subtle.decrypt(decryptParams, aesKey, ciphertext);
  return JSON.parse(new TextDecoder().decode(decrypted));
}

export const EXPECTED_WASM_SHA256 = 'b0d70f9e2f81432f001a408faf91bd1d78b8fbaaf9fde54c5a900efbeb4a1f08';

/** Generate a non-extractable random session AES-256-GCM key */
export async function generateSessionAesKey() {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/**
 * Derive a deterministic, non-extractable AES-256-GCM key via HKDF-SHA256 from watchtowerSecret (R2-06).
 * Keeps local exit snapshots encrypted at rest in IndexedDB while remaining decryptable across browser restarts.
 */
export async function deriveLocalExitAesKey(watchtowerSecret) {
  if (!watchtowerSecret || watchtowerSecret.length < 32) {
    throw new Error('Invalid secret for local exit key derivation.');
  }
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(watchtowerSecret),
    'HKDF',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: enc.encode('keel-vault-hkdf-v1'),
      info: enc.encode('keel-local-exit-v1'),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encryptWithSessionKey(aesKey, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(obj));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plaintext));
  return { iv: bytesToBase64(iv), ciphertext: bytesToBase64(ct) };
}

export async function decryptWithSessionKey(aesKey, encBlob) {
  const iv = base64ToBytes(encBlob.iv);
  const ct = base64ToBytes(encBlob.ciphertext);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ct);
  return JSON.parse(new TextDecoder().decode(plain));
}

/**
 * Homoglyph, invisible character, and spoofing scanner (aligns with Bark security hardening)
 */
export function scanDestinationSafety(rawInput) {
  const value = (rawInput || '').trim();
  const warnings = [];

  if (!value) {
    return { safe: true, warnings: [], normalized: '' };
  }

  const invisibleRegex = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;
  if (invisibleRegex.test(value)) {
    warnings.push({
      severity: 'critical',
      title: 'Hidden invisible characters detected',
      detail: 'This destination contains zero-width or directional spoof characters. Keel blocked it to protect your funds.',
    });
  }

  const nonAsciiRegex = /[^\x20-\x7E]/;
  if (nonAsciiRegex.test(value)) {
    warnings.push({
      severity: 'critical',
      title: 'Look-alike character spoofing detected',
      detail: 'Non-ASCII look-alike characters were found. What appears on screen may route to a different recipient.',
    });
  }

  return {
    safe: warnings.filter((w) => w.severity === 'critical').length === 0,
    warnings,
    normalized: value,
  };
}

/** Validate an on-chain Bitcoin address matches the active network prefix (F-05) */
export function isValidOnchainAddressForNetwork(address, network) {
  const addr = String(address || '').trim();
  if (!addr || !scanDestinationSafety(addr).safe) return false;
  if (network === 'Bitcoin') {
    return /^(bc1[pq][a-z0-9]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(addr);
  }
  return /^(tb1[pq][a-z0-9]{25,87}|[mn2][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(addr);
}

/** Format satoshis cleanly according to user display preference */
export function formatAmount(sats, unit = 'sats', btcUsdRate = BARK_CONSTANTS.BTC_USD_RATE) {
  const n = Math.round(Number(sats) || 0);
  if (unit === 'btc') {
    return `${(n / 1e8).toFixed(8)} BTC`;
  }
  if (unit === 'usd') {
    const rate = Number.isFinite(Number(btcUsdRate)) && Number(btcUsdRate) > 0
      ? Number(btcUsdRate)
      : BARK_CONSTANTS.BTC_USD_RATE;
    const usd = (n / 1e8) * rate;
    return `~$${usd.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }
  return `${n.toLocaleString('en-US')} sats`;
}
