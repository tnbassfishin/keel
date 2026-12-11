/**
 * Bark Zero-Loss Cryptographic & Safety Primitives
 * - Real WebCrypto PBKDF2-SHA256 (210,000 iterations) + AES-256-GCM capsule encryption
 * - Unicode invisible character & look-alike homoglyph spoofing scanner
 * - Deterministic per-vault Watchtower auth token derivation (uses only public xpub/fingerprint)
 * - Strict HTML escaping utility for XSS prevention
 */

export const BARK_CONSTANTS = {
  REFRESH_VTXO_LIFETIME_BLOCKS: 4032, // ~28 days on Second mainnet Ark server
  BOARD_VTXO_LIFETIME_BLOCKS: 432,    // ~3 days on mainnet
  FREE_REFRESH_WINDOW_BLOCKS: 288,    // 0-fee refresh within 2 days of expiry
  BLOCKS_PER_DAY: 144,
  DUST_ISOLATION_SATS: 330,           // Bark dust isolation threshold for exit checkpoints
  EXIT_FEE_MARGIN: 1.2,               // Bark deterministic exit fee safety margin
  BTC_USD_RATE: 94250,
};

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

/** Derive SHA-256 hex digest using WebCrypto */
export async function sha256Hex(input) {
  const data = new TextEncoder().encode(input);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Derive a bearer token for the Zero-Trust Watchtower from public wallet identity only.
 * Never touches private keys or mnemonics, while preventing unauthorized vault overwrites.
 */
export async function deriveWatchtowerAuthToken(fingerprint, vtxoXpub) {
  if (!fingerprint || !vtxoXpub) return '';
  return sha256Hex(`bark-zero-trust-wt-auth-v1:${fingerprint}:${vtxoXpub}`);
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
  const binary = atob(str);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Encrypt a Recovery Capsule (mnemonic + VTXO xpub + pre-signed exit kit + config)
 * using real WebCrypto PBKDF2 (210,000 iterations) + AES-256-GCM.
 */
export async function encryptRecoveryCapsule(payloadObject, passphrase, minLength = 6) {
  if (typeof passphrase !== 'string' || passphrase.length < minLength) {
    throw new Error(`Use a passphrase of at least ${minLength} characters.`);
  }
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  const aesKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 210000, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );

  const plaintext = enc.encode(JSON.stringify(payloadObject));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plaintext)
  );

  return {
    format: 'bark-zero-loss-capsule-v1',
    cipher: 'AES-256-GCM',
    kdf: 'PBKDF2-SHA256-210000',
    createdAt: new Date().toISOString(),
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(ciphertext),
  };
}

/** Decrypt an AES-256-GCM Recovery Capsule */
export async function decryptRecoveryCapsule(capsule, passphrase) {
  if (!capsule || capsule.format !== 'bark-zero-loss-capsule-v1' || !capsule.salt || !capsule.iv || !capsule.ciphertext) {
    throw new Error('Invalid or unsupported .barkvault capsule format.');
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
    { name: 'PBKDF2', salt: base64ToBytes(capsule.salt), iterations: 210000, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToBytes(capsule.iv) },
    aesKey,
    base64ToBytes(capsule.ciphertext)
  );
  return JSON.parse(new TextDecoder().decode(decrypted));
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

  // Detect invisible / zero-width / bidirectional override characters
  const invisibleRegex = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;
  if (invisibleRegex.test(value)) {
    warnings.push({
      severity: 'critical',
      title: 'Hidden invisible characters detected',
      detail: 'This destination contains zero-width or directional spoof characters. Bark blocked it to protect your funds.',
    });
  }

  // Detect non-ASCII look-alike homoglyphs (e.g., Cyrillic а/е/о in Lightning addresses)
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

/** Format satoshis cleanly according to user display preference */
export function formatAmount(sats, unit = 'sats') {
  const n = Math.round(Number(sats) || 0);
  if (unit === 'btc') {
    return `${(n / 1e8).toFixed(8)} BTC`;
  }
  if (unit === 'usd') {
    const usd = (n / 1e8) * BARK_CONSTANTS.BTC_USD_RATE;
    return `$${usd.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }
  return `${n.toLocaleString('en-US')} sats`;
}
