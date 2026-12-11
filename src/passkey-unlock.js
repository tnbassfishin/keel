/**
 * WebAuthn Passkey PRF Biometric Unlock (Keel v1.2)
 * - Uses hardware-backed Face ID / Touch ID / Windows Hello via WebAuthn PRF extension.
 * - Never stores the vault passphrase in plaintext; wraps it with HKDF-SHA256 + AES-256-GCM + AAD
 *   bound to the credentialId and rpId.
 * - Passphrase remains the universal root recovery factor; passkey is a local convenience wrapper.
 */

const enc = new TextEncoder();
const dec = new TextDecoder();

export function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  for (let i = 0; i < arr.length; i++) binary += String.fromCharCode(arr[i]);
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const binary = atob(String(b64 || ''));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function isPasskeySupported() {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    typeof navigator.credentials?.create === 'function' &&
    typeof navigator.credentials?.get === 'function' &&
    window.isSecureContext !== false
  );
}

export async function derivePasskeyWrappingKey(prfOutputBytes, hkdfSaltBytes) {
  const prfArr = prfOutputBytes instanceof Uint8Array ? prfOutputBytes : new Uint8Array(prfOutputBytes);
  const saltArr = hkdfSaltBytes instanceof Uint8Array ? hkdfSaltBytes : new Uint8Array(hkdfSaltBytes);
  if (prfArr.byteLength < 16 || saltArr.byteLength !== 16) {
    throw new Error('Invalid passkey PRF key derivation parameters.');
  }
  const ikm = await crypto.subtle.importKey('raw', prfArr, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: saltArr,
      info: enc.encode('keel-passkey-wrap-v1'),
    },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function wrapPassphraseWithPrf({ passphrase, prfOutputBytes, credentialIdB64, rpId, prfSaltB64 }) {
  if (typeof passphrase !== 'string' || passphrase.length < 6) {
    throw new Error('Valid vault passphrase is required to bind biometric unlock.');
  }
  if (!credentialIdB64 || !rpId || !prfSaltB64) {
    throw new Error('Missing passkey credential metadata.');
  }
  const hkdfSalt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aesKey = await derivePasskeyWrappingKey(prfOutputBytes, hkdfSalt);
  const aad = enc.encode(`keel-passkey-v1:${credentialIdB64}:${rpId}`);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    enc.encode(JSON.stringify({ passphrase }))
  );

  return {
    format: 'keel-passkey-v1',
    credentialId: credentialIdB64,
    rpId,
    prfSalt: prfSaltB64,
    hkdfSalt: bytesToBase64(hkdfSalt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ct)),
    createdAt: new Date().toISOString(),
  };
}

export async function unwrapPassphraseWithPrf(record, prfOutputBytes) {
  if (!record || record.format !== 'keel-passkey-v1' || !record.credentialId || !record.rpId) {
    throw new Error('Invalid or unsupported passkey vault record.');
  }
  const hkdfSalt = base64ToBytes(record.hkdfSalt);
  const iv = base64ToBytes(record.iv);
  const ct = base64ToBytes(record.ciphertext);
  if (hkdfSalt.byteLength !== 16 || iv.byteLength !== 12 || ct.byteLength < 17) {
    throw new Error('Malformed passkey cryptographic parameters.');
  }
  const aesKey = await derivePasskeyWrappingKey(prfOutputBytes, hkdfSalt);
  const aad = enc.encode(`keel-passkey-v1:${record.credentialId}:${record.rpId}`);
  const plainBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    ct
  );
  const parsed = JSON.parse(dec.decode(plainBuf));
  if (typeof parsed?.passphrase !== 'string' || !parsed.passphrase) {
    throw new Error('Passkey vault payload did not contain a valid passphrase.');
  }
  return parsed.passphrase;
}

/**
 * Verify WebAuthn authenticatorData flags byte (offset 32):
 * Requires both User Present (UP = 0x01) and User Verified (UV = 0x04) bits to be set (R5-03).
 */
export function verifyAuthenticatorFlags(authenticatorData) {
  if (!authenticatorData) return false;
  let bytes;
  if (authenticatorData instanceof Uint8Array) {
    bytes = authenticatorData;
  } else if (ArrayBuffer.isView(authenticatorData)) {
    bytes = new Uint8Array(authenticatorData.buffer, authenticatorData.byteOffset, authenticatorData.byteLength);
  } else if (authenticatorData instanceof ArrayBuffer) {
    bytes = new Uint8Array(authenticatorData);
  } else {
    return false;
  }
  if (bytes.byteLength < 37) return false;
  const flags = bytes[32];
  return (flags & 0x05) === 0x05;
}

/**
 * Enroll a platform biometric passkey (Face ID / Touch ID / Windows Hello) with WebAuthn PRF.
 * Evaluates PRF during create() or falls back to a single immediate get() assertion when needed.
 */
export async function enrollBiometricPasskey(passphrase) {
  if (!isPasskeySupported()) {
    throw new Error('Biometric Passkey unlock requires a modern HTTPS browser with WebAuthn support.');
  }

  const rpId = window.location.hostname;
  const prfSalt = crypto.getRandomValues(new Uint8Array(32));
  const userId = crypto.getRandomValues(new Uint8Array(16));
  const challenge = crypto.getRandomValues(new Uint8Array(32));

  const cred = await navigator.credentials.create({
    publicKey: {
      rp: { name: 'Keel Bitcoin Vault', id: rpId },
      user: { id: userId, name: 'keel-local-vault', displayName: 'Keel Bitcoin Vault' },
      challenge,
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },   // ES256
        { type: 'public-key', alg: -257 }, // RS256
      ],
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        residentKey: 'preferred',
        userVerification: 'required',
      },
      timeout: 60_000,
      extensions: {
        prf: { eval: { first: prfSalt } },
      },
    },
  });

  if (!cred || !cred.rawId || cred.rawId.byteLength < 16) {
    throw new Error('Biometric passkey creation was canceled or returned an invalid credential ID.');
  }

  const credentialIdB64 = bytesToBase64(new Uint8Array(cred.rawId));
  const ext = typeof cred.getClientExtensionResults === 'function' ? cred.getClientExtensionResults() : {};
  let prfFirst = ext?.prf?.results?.first ? new Uint8Array(ext.prf.results.first) : null;

  if (!prfFirst) {
    if (ext?.prf && ext.prf.enabled === false) {
      throw new Error('This device authenticator does not support WebAuthn PRF encryption. Use your passphrase to unlock.');
    }
    // Many authenticators (including iOS/macOS Safari) return prf.enabled=true on create() and output prf.results.first on get()
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId,
        allowCredentials: [{ type: 'public-key', id: new Uint8Array(cred.rawId) }],
        userVerification: 'required',
        timeout: 60_000,
        extensions: {
          prf: { eval: { first: prfSalt } },
        },
      },
    });
    if (!verifyAuthenticatorFlags(assertion?.response?.authenticatorData)) {
      throw new Error('Biometric user verification (UV) flag was not attested by the authenticator.');
    }
    const getExt = typeof assertion?.getClientExtensionResults === 'function' ? assertion.getClientExtensionResults() : {};
    prfFirst = getExt?.prf?.results?.first ? new Uint8Array(getExt.prf.results.first) : null;
  }

  if (!prfFirst || prfFirst.byteLength < 16) {
    throw new Error('Your browser or authenticator did not return a WebAuthn PRF key. Passphrase unlock remains active.');
  }

  try {
    return await wrapPassphraseWithPrf({
      passphrase,
      prfOutputBytes: prfFirst,
      credentialIdB64,
      rpId,
      prfSaltB64: bytesToBase64(prfSalt),
    });
  } finally {
    prfFirst.fill(0);
  }
}

/**
 * Prompt Face ID / Touch ID / Windows Hello to unwrap the locally stored vault passphrase.
 */
export async function unlockWithBiometricPasskey(record) {
  if (!isPasskeySupported()) {
    throw new Error('Biometric unlock is not supported in this browser.');
  }
  if (!record || record.format !== 'keel-passkey-v1') {
    throw new Error('No biometric passkey is enrolled on this device.');
  }
  if (record.rpId !== window.location.hostname) {
    throw new Error('Passkey relying party ID does not match the current origin.');
  }

  const credIdBytes = base64ToBytes(record.credentialId);
  const prfSaltBytes = base64ToBytes(record.prfSalt);
  if (credIdBytes.byteLength < 16 || prfSaltBytes.byteLength !== 32) {
    throw new Error('Malformed passkey credential metadata.');
  }

  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rpId: record.rpId,
      allowCredentials: [{ type: 'public-key', id: credIdBytes }],
      userVerification: 'required',
      timeout: 60_000,
      extensions: {
        prf: { eval: { first: prfSaltBytes } },
      },
    },
  });

  if (!verifyAuthenticatorFlags(assertion?.response?.authenticatorData)) {
    throw new Error('Biometric user verification (UV) was not attested by the authenticator. Unlock with your passphrase instead.');
  }

  const ext = typeof assertion?.getClientExtensionResults === 'function' ? assertion.getClientExtensionResults() : {};
  const prfFirst = ext?.prf?.results?.first ? new Uint8Array(ext.prf.results.first) : null;
  if (!prfFirst || prfFirst.byteLength < 16) {
    throw new Error('Biometric verification did not yield a PRF key. Unlock with your passphrase instead.');
  }

  try {
    return await unwrapPassphraseWithPrf(record, prfFirst);
  } finally {
    prfFirst.fill(0);
  }
}
