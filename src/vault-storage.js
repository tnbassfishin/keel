/**
 * Encrypted IndexedDB Vault Storage (Hardened for F-01, F-02, F-10)
 * - Encrypts BIP-39 mnemonic & random 256-bit watchtowerSecret with PBKDF2-SHA256 (600k) + AES-256-GCM + AAD
 * - Encrypts pre-signed local exit snapshots at rest in IndexedDB (never stores signed CPFP txs in plaintext)
 * - Complete wipe removes Keel vault AND Bark/BDK IndexedDB databases
 */

import {
  encryptRecoveryCapsule,
  decryptRecoveryCapsule,
  generateWatchtowerSecret,
  encryptWithSessionKey,
  decryptWithSessionKey,
} from './zero-loss-engine.js';

const DB_NAME = 'bark_zero_loss_secure_vault_v1';
const STORE_NAME = 'vaults';
const VAULT_RECORD_KEY = 'primary_vault';
const LOCAL_EXIT_KEY = 'local_exit_snapshot_enc';
const CONTACTS_KEY = 'encrypted_contacts_v1';
const PASSKEY_KEY = 'vault_passkey_v1';

const BARK_INDEXED_DBS = [
  'bark-zl-ark-signet',
  'bark-zl-ark-bitcoin',
  'bark-zl-onchain-signet',
  'bark-zl-onchain-bitcoin',
];

let cachedDbPromise = null;

function openDb() {
  if (!cachedDbPromise) {
    cachedDbPromise = new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          db.createObjectStore(STORE_NAME);
        }
      };
      req.onsuccess = () => {
        const db = req.result;
        db.onversionchange = () => {
          try { db.close(); } catch { /* ignore */ }
          cachedDbPromise = null;
        };
        resolve(db);
      };
      req.onerror = () => {
        cachedDbPromise = null;
        reject(req.error);
      };
    });
  }
  return cachedDbPromise;
}

export async function closeVaultDb() {
  if (!cachedDbPromise) return;
  const p = cachedDbPromise;
  cachedDbPromise = null;
  try {
    const db = await p;
    db.close();
  } catch {
    // ignore
  }
}

async function idbGet(key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const req = tx.objectStore(STORE_NAME).get(key);
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error);
  });
}

async function idbPut(key, value) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const req = tx.objectStore(STORE_NAME).put(value, key);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}

async function idbDelete(key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const req = tx.objectStore(STORE_NAME).delete(key);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}

function deleteDatabase(name, blockedGraceMs = 1500) {
  return new Promise((resolve) => {
    let settled = false;
    let blockedTimer = null;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      if (blockedTimer) clearTimeout(blockedTimer);
      resolve(result);
    };
    try {
      const req = indexedDB.deleteDatabase(name);
      req.onsuccess = () => finish({ name, deleted: true, blocked: false });
      req.onerror = () => finish({ name, deleted: false, blocked: false });
      req.onblocked = () => {
        // Give other contexts a brief window to close via onversionchange before reporting blocked (R4-04)
        blockedTimer = setTimeout(() => finish({ name, deleted: false, blocked: true }), blockedGraceMs);
      };
    } catch {
      finish({ name, deleted: false, blocked: false });
    }
  });
}

export async function hasEncryptedVault() {
  const rec = await idbGet(VAULT_RECORD_KEY);
  return Boolean(rec && rec.encryptedSeed);
}

export async function getVaultMetadata() {
  const rec = await idbGet(VAULT_RECORD_KEY);
  if (!rec) return null;
  return {
    network: rec.network || 'Signet',
    createdAt: rec.createdAt,
    seedVerified: Boolean(rec.seedVerified),
    capsuleExported: Boolean(rec.capsuleExported),
    settings: rec.settings || {},
  };
}

export async function saveEncryptedVault({
  mnemonic,
  network = 'Signet',
  passphrase,
  watchtowerSecret = null,
  settings = {},
  seedVerified = false,
  capsuleExported = false,
}) {
  const secret = watchtowerSecret || generateWatchtowerSecret();
  const minLen = network === 'Bitcoin' ? 10 : 6;
  const encryptedSeed = await encryptRecoveryCapsule({ mnemonic, network, watchtowerSecret: secret }, passphrase, minLen);
  await idbDelete(PASSKEY_KEY);
  await idbPut(VAULT_RECORD_KEY, {
    encryptedSeed,
    network,
    createdAt: new Date().toISOString(),
    seedVerified,
    capsuleExported,
    settings,
  });
  return secret;
}

export async function updateVaultMeta(patch) {
  const existing = await idbGet(VAULT_RECORD_KEY);
  if (!existing) return;
  await idbPut(VAULT_RECORD_KEY, {
    ...existing,
    ...patch,
    settings: { ...(existing.settings || {}), ...(patch.settings || {}) },
  });
}

export async function unlockEncryptedVault(passphrase) {
  const rec = await idbGet(VAULT_RECORD_KEY);
  if (!rec || !rec.encryptedSeed) {
    throw new Error('No encrypted vault found on this device.');
  }

  let decrypted;
  try {
    decrypted = await decryptRecoveryCapsule(rec.encryptedSeed, passphrase);
  } catch {
    throw new Error('Incorrect vault passphrase.');
  }

  const hadExistingSecret = Boolean(decrypted.watchtowerSecret);
  let watchtowerSecret = decrypted.watchtowerSecret;
  const network = rec.network || decrypted.network || 'Signet';

  // Seamless upgrade for legacy v1 vaults lacking a random secret or 600k KDF (R2-07, R4-07)
  if (!hadExistingSecret || rec.encryptedSeed.format !== 'keel-vault-v2') {
    watchtowerSecret = watchtowerSecret || generateWatchtowerSecret();
    try {
      const upgraded = await encryptRecoveryCapsule(
        { mnemonic: decrypted.mnemonic, network, watchtowerSecret },
        passphrase,
        1 // preserve existing passphrase during silent upgrade
      );
      await idbPut(VAULT_RECORD_KEY, { ...rec, encryptedSeed: upgraded });
    } catch (err) {
      // Never proceed with an unpersisted newly generated secret (would orphan Watchtower/contacts/exits)
      if (!hadExistingSecret) {
        throw new Error(`Could not persist upgraded vault credentials to IndexedDB: ${err?.message || 'storage error'}`);
      }
      console.warn('Vault silent v2 KDF upgrade deferred (storage error):', err);
    }
  }

  return {
    mnemonic: decrypted.mnemonic,
    watchtowerSecret,
    network,
    seedVerified: Boolean(rec.seedVerified),
    capsuleExported: Boolean(rec.capsuleExported),
    settings: rec.settings || {},
  };
}

/** Clear Bark/BDK IndexedDB stores, cached local exit snapshots, and encrypted contacts (R3-01, R4-04, v1.1) */
export async function clearBarkWasmDatabases() {
  await idbDelete(LOCAL_EXIT_KEY);
  await idbDelete('local_exit_snapshot'); // clean up any legacy plaintext snapshot
  await idbDelete(CONTACTS_KEY);
  const results = await Promise.all(BARK_INDEXED_DBS.map((name) => deleteDatabase(name)));
  return {
    results,
    blocked: results.filter((r) => r.blocked).map((r) => r.name),
  };
}

/** Complete wipe: clears Keel vault, biometric passkey binding, encrypted exit snapshots, contacts, and all Bark/BDK IndexedDB stores (F-10, R4-04) */
export async function clearEncryptedVault() {
  await idbDelete(VAULT_RECORD_KEY);
  await idbDelete(PASSKEY_KEY);
  const wasmClear = await clearBarkWasmDatabases();
  await closeVaultDb();
  return wasmClear;
}

/** Store pre-signed exit snapshot encrypted at rest with the non-extractable HKDF key (F-02, R2-06) */
export async function saveLocalExitSnapshot(bundle, sessionAesKey) {
  await idbDelete('local_exit_snapshot'); // remove any legacy plaintext entry
  if (!sessionAesKey) return;
  const encrypted = await encryptWithSessionKey(sessionAesKey, {
    ...bundle,
    savedAt: new Date().toISOString(),
  });
  await idbPut(LOCAL_EXIT_KEY, {
    encrypted,
    vtxoCount: bundle.vtxos?.length || 0,
    savedAt: new Date().toISOString(),
  });
}

export async function getLocalExitSnapshot(sessionAesKey) {
  const rec = await idbGet(LOCAL_EXIT_KEY);
  if (!rec || !rec.encrypted || !sessionAesKey) return null;
  try {
    return await decryptWithSessionKey(sessionAesKey, rec.encrypted);
  } catch {
    return null;
  }
}

/** Store Contact Book encrypted at rest in IndexedDB (zero plaintext addresses/names on disk — v1.1) */
export async function saveEncryptedContacts(contacts, sessionAesKey) {
  if (!sessionAesKey || !Array.isArray(contacts)) return;
  const cleaned = contacts.slice(0, 100).map((c) => ({
    id: String(c.id || ''),
    name: String(c.name || '').trim().slice(0, 60),
    address: String(c.address || '').trim().slice(0, 512),
    note: String(c.note || '').trim().slice(0, 120),
    createdAt: c.createdAt || new Date().toISOString(),
  }));
  const encrypted = await encryptWithSessionKey(sessionAesKey, cleaned);
  await idbPut(CONTACTS_KEY, { encrypted, count: cleaned.length, updatedAt: new Date().toISOString() });
}

export async function getEncryptedContacts(sessionAesKey) {
  const rec = await idbGet(CONTACTS_KEY);
  if (!rec || !rec.encrypted || !sessionAesKey) return [];
  try {
    const list = await decryptWithSessionKey(sessionAesKey, rec.encrypted);
    return Array.isArray(list) ? list : [];
  } catch {
    return [];
  }
}

/** Store hardware-backed WebAuthn PRF wrapped passphrase record (v1.2) */
export async function savePasskeyRecord(record) {
  if (!record || record.format !== 'keel-passkey-v1') {
    throw new Error('Invalid passkey record.');
  }
  await idbPut(PASSKEY_KEY, record);
}

export async function getPasskeyRecord() {
  const rec = await idbGet(PASSKEY_KEY);
  return rec && rec.format === 'keel-passkey-v1' ? rec : null;
}

export async function hasPasskeyRecord() {
  const rec = await getPasskeyRecord();
  return Boolean(rec);
}

export async function clearPasskeyRecord() {
  await idbDelete(PASSKEY_KEY);
}
