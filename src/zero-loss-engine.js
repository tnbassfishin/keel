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

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_GENERATORS = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function bech32Polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= BECH32_GENERATORS[i];
    }
  }
  return chk >>> 0;
}

function bech32HrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

/** Verify BIP-173 (Bech32, v0) and BIP-350 (Bech32m, v1-v16) address checksum (R3-06) */
export function verifyBech32Address(address, expectedHrp) {
  const raw = String(address || '').trim();
  if (raw.length < 14 || raw.length > 90) return false;
  // BIP-173 forbids mixed case
  const lower = raw.toLowerCase();
  const upper = raw.toUpperCase();
  if (raw !== lower && raw !== upper) return false;

  const sep = lower.lastIndexOf('1');
  if (sep < 1 || sep + 7 > lower.length) return false;
  const hrp = lower.slice(0, sep);
  if (hrp !== expectedHrp) return false;

  const data = [];
  for (let i = sep + 1; i < lower.length; i++) {
    const idx = BECH32_CHARSET.indexOf(lower[i]);
    if (idx === -1) return false;
    data.push(idx);
  }

  const witVer = data[0];
  // Reject unassigned witness versions v2..v16 (anyone-can-spend under current Bitcoin consensus — R4-03)
  if (witVer !== 0 && witVer !== 1) return false;
  const expectedConst = witVer === 0 ? 1 : 0x2bc830a3;
  if (bech32Polymod(bech32HrpExpand(hrp).concat(data)) !== expectedConst) return false;

  // Convert 5-bit payload (excluding witness version and 6-char checksum) to 8-bit program length check
  const payload = data.slice(1, -6);
  let acc = 0;
  let bits = 0;
  const prog = [];
  for (const val of payload) {
    acc = (acc << 5) | val;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      prog.push((acc >>> bits) & 0xff);
    }
  }
  if (bits >= 5 || ((acc << (8 - bits)) & 0xff) !== 0) return false;
  if (prog.length < 2 || prog.length > 40) return false;
  if (witVer === 0 && prog.length !== 20 && prog.length !== 32) return false;
  if (witVer === 1 && prog.length !== 32) return false;
  return true;
}

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Synchronous FIPS 180-4 SHA-256 over a Uint8Array (for Base58Check checksum verification) */
function sha256BytesSync(msg) {
  const bitLen = msg.length * 8;
  const paddedLen = Math.ceil((msg.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false); odv.setUint32(4, h1, false); odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false); odv.setUint32(20, h5, false); odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
  return out;
}

/** Verify legacy Base58Check (P2PKH / P2SH) payload length, version byte, and 4-byte double-SHA256 checksum (R4-03) */
export function verifyBase58CheckAddress(address, allowedVersions) {
  const raw = String(address || '').trim();
  if (raw.length < 26 || raw.length > 35) return false;

  const bytes = [0];
  for (let i = 0; i < raw.length; i++) {
    const val = BASE58_ALPHABET.indexOf(raw[i]);
    if (val === -1) return false;
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  for (let i = 0; i < raw.length && raw[i] === '1'; i++) {
    bytes.push(0);
  }
  const decoded = Uint8Array.from(bytes.reverse());
  if (decoded.length !== 25) return false;
  if (!allowedVersions.includes(decoded[0])) return false;

  const payload = decoded.subarray(0, 21);
  const checksum = decoded.subarray(21, 25);
  const expected = sha256BytesSync(sha256BytesSync(payload));
  return (
    checksum[0] === expected[0] &&
    checksum[1] === expected[1] &&
    checksum[2] === expected[2] &&
    checksum[3] === expected[3]
  );
}

/** Validate an on-chain Bitcoin address matches active network & valid Bech32(m) v0/v1 or Base58Check checksum (F-05, R3-06, R4-03) */
export function isValidOnchainAddressForNetwork(address, network) {
  const addr = String(address || '').trim();
  if (!addr || !scanDestinationSafety(addr).safe) return false;
  if (network === 'Bitcoin') {
    if (addr.toLowerCase().startsWith('bc1')) return verifyBech32Address(addr, 'bc');
    return verifyBase58CheckAddress(addr, [0x00, 0x05]);
  }
  if (addr.toLowerCase().startsWith('tb1')) return verifyBech32Address(addr, 'tb');
  return verifyBase58CheckAddress(addr, [0x6f, 0xc4]);
}

export const SUPPORTED_FIAT_CURRENCIES = {
  USD: { symbol: '$', decimals: 2, label: 'USD — US Dollar' },
  EUR: { symbol: '€', decimals: 2, label: 'EUR — Euro' },
  GBP: { symbol: '£', decimals: 2, label: 'GBP — British Pound' },
  CAD: { symbol: 'CA$', decimals: 2, label: 'CAD — Canadian Dollar' },
  CHF: { symbol: 'CHF ', decimals: 2, label: 'CHF — Swiss Franc' },
  AUD: { symbol: 'A$', decimals: 2, label: 'AUD — Australian Dollar' },
  JPY: { symbol: '¥', decimals: 0, label: 'JPY — Japanese Yen' },
};

function levenshteinDistance(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let diag = prev[0];
    prev[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const temp = prev[j];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      prev[j] = Math.min(prev[j] + 1, prev[j - 1] + 1, diag + cost);
      diag = temp;
    }
  }
  return prev[b.length];
}

/**
 * Compare a send destination against the user's encrypted Contact Book (v1.1):
 * - Returns { match } on exact match
 * - Returns { lookalike } if a Lightning Address or short handle is within edit distance 1..2 of a saved contact
 */
export function matchSavedContacts(rawDest, contacts = []) {
  const dest = String(rawDest || '').trim();
  const lower = dest.toLowerCase();
  if (!dest || !Array.isArray(contacts) || contacts.length === 0) {
    return { match: null, lookalike: null };
  }

  for (const c of contacts) {
    const addr = String(c?.address || '').trim();
    if (!addr) continue;
    if (addr.toLowerCase() === lower) {
      return { match: c, lookalike: null };
    }
  }

  // Flag close look-alike Lightning Addresses (edit distance 1..2) to catch subtle typosquatting
  if (lower.includes('@')) {
    for (const c of contacts) {
      const addr = String(c?.address || '').trim().toLowerCase();
      if (!addr.includes('@')) continue;
      if (Math.abs(addr.length - lower.length) > 2) continue;
      const dist = levenshteinDistance(lower, addr);
      if (dist > 0 && dist <= 2) {
        return { match: null, lookalike: c };
      }
    }
  }

  return { match: null, lookalike: null };
}

/** Format satoshis cleanly according to user display preference & active fiat currency */
export function formatAmount(sats, unit = 'sats', fiatRate = BARK_CONSTANTS.BTC_USD_RATE, fiatCode = 'USD') {
  const n = Math.round(Number(sats) || 0);
  if (unit === 'btc') {
    return `${(n / 1e8).toFixed(8)} BTC`;
  }
  if (unit === 'usd' || unit === 'fiat') {
    const meta = SUPPORTED_FIAT_CURRENCIES[fiatCode] || SUPPORTED_FIAT_CURRENCIES.USD;
    const rate = Number.isFinite(Number(fiatRate)) && Number(fiatRate) > 0
      ? Number(fiatRate)
      : BARK_CONSTANTS.BTC_USD_RATE;
    const val = (n / 1e8) * rate;
    return `~${meta.symbol}${val.toLocaleString('en-US', {
      minimumFractionDigits: meta.decimals,
      maximumFractionDigits: meta.decimals,
    })}`;
  }
  return `${n.toLocaleString('en-US')} sats`;
}

/**
 * Validate custom Ark or Esplora server URLs (v1.1):
 * - Empty string allowed (uses network default)
 * - Remote URLs must use HTTPS; localhost/127.0.0.1 allowed over HTTP for local regtest/dev nodes
 * - Rejects embedded credentials and non-HTTP(S) schemes
 */
export function validateRemoteServiceUrl(rawUrl, label = 'Server URL') {
  const cleaned = String(rawUrl || '').trim().replace(/\/+$/, '');
  if (!cleaned) return '';
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error(`${label} is not a valid URL.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not embed credentials.`);
  }
  const isLoopback =
    parsed.hostname === '127.0.0.1' ||
    parsed.hostname === 'localhost' ||
    parsed.hostname === '[::1]';
  if (parsed.protocol === 'https:' || (parsed.protocol === 'http:' && isLoopback)) {
    return cleaned;
  }
  throw new Error(`${label} must use HTTPS (or http://127.0.0.1 for local nodes).`);
}

/**
 * Compute maximum safe satoshis that can be boarded from BDK L1 Reserve into Ark
 * without eating into the required emergency unilateral-exit fee buffer (R5-06).
 * Preserves at least max(25,000 sats, ceil(exitBroadcastFeeSats * 1.25)).
 */
export function computeSafeBoardAmountSats(confirmedOnchainSats, exitBroadcastFeeSats = 0) {
  const confirmed = Math.max(0, Math.floor(Number(confirmedOnchainSats) || 0));
  const estExitFee = Math.max(0, Number(exitBroadcastFeeSats) || 0);
  const requiredReserveSats = Math.max(25_000, Math.ceil(estExitFee * 1.25));
  const surplus = confirmed - requiredReserveSats;
  return {
    boardableSats: surplus >= 1000 ? surplus : 0,
    requiredReserveSats,
  };
}

/**
 * Strictly parse a fiat amount string (e.g. "20", "15.50", "1500" JPY) into whole satoshis (v1.3).
 * Rejects scientific notation, negatives, excessive decimals, non-positive rates, and > 21M BTC.
 */
export function parseFiatToSatoshis(rawFiat, fiatRate, { decimals = 2, allowZero = false } = {}) {
  const rate = Number(fiatRate);
  if (!Number.isFinite(rate) || rate <= 0) return null;
  const dec = Number.isInteger(decimals) && decimals >= 0 && decimals <= 4 ? decimals : 2;
  const cleaned = String(rawFiat ?? '')
    .trim()
    .replace(/^[$€£¥]\s*/, '');
  if (cleaned === '') return allowZero ? 0 : null;
  const pattern = dec === 0 ? /^\d+$/ : new RegExp(`^\\d+(?:\\.\\d{1,${dec}})?$`);
  if (!pattern.test(cleaned)) return null;
  const fiatVal = Number(cleaned);
  if (!Number.isFinite(fiatVal) || fiatVal < 0) return null;
  if (fiatVal === 0) return allowZero ? 0 : null;
  const sats = Math.round((fiatVal / rate) * 1e8);
  if (!Number.isSafeInteger(sats) || sats <= 0 || sats > BARK_CONSTANTS.MAX_SUPPLY_SATS) {
    return null;
  }
  return sats;
}

/** Format an integer satoshi amount into a plain editable fiat decimal string (v1.3) */
export function formatSatsAsFiatInput(sats, fiatRate, decimals = 2) {
  const n = Number(sats);
  const rate = Number(fiatRate);
  if (!Number.isFinite(n) || n <= 0 || !Number.isFinite(rate) || rate <= 0) return '';
  const dec = Number.isInteger(decimals) && decimals >= 0 && decimals <= 4 ? decimals : 2;
  const val = (n / 1e8) * rate;
  return dec === 0 ? String(Math.round(val)) : val.toFixed(dec);
}
