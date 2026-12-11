/**
 * Encrypted IndexedDB Vault Storage
 * Never stores BIP-39 mnemonics in plaintext localStorage.
 * Encrypts secrets using WebCrypto PBKDF2-SHA256 (210,000 iterations) + AES-256-GCM.
 */

import { encryptRecoveryCapsule, decryptRecoveryCapsule } from './zero-loss-engine.js';

const DB_NAME = 'bark_zero_loss_secure_vault_v1';
const STORE_NAME = 'vaults';
const VAULT_RECORD_KEY = 'primary_vault';

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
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

export async function saveEncryptedVault({ mnemonic, network = 'Signet', passphrase, settings = {}, seedVerified = false, capsuleExported = false }) {
  const encryptedSeed = await encryptRecoveryCapsule({ mnemonic, network }, passphrase);
  await idbPut(VAULT_RECORD_KEY, {
    encryptedSeed,
    network,
    createdAt: new Date().toISOString(),
    seedVerified,
    capsuleExported,
    settings,
  });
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
  try {
    const decrypted = await decryptRecoveryCapsule(rec.encryptedSeed, passphrase);
    return {
      mnemonic: decrypted.mnemonic,
      network: rec.network || decrypted.network || 'Signet',
      seedVerified: Boolean(rec.seedVerified),
      capsuleExported: Boolean(rec.capsuleExported),
      settings: rec.settings || {},
    };
  } catch {
    throw new Error('Incorrect vault passphrase.');
  }
}

export async function clearEncryptedVault() {
  await idbDelete(VAULT_RECORD_KEY);
  await idbDelete('local_exit_snapshot');
}

export async function saveLocalExitSnapshot(bundle) {
  await idbPut('local_exit_snapshot', {
    ...bundle,
    savedAt: new Date().toISOString(),
  });
}

export async function getLocalExitSnapshot() {
  return idbGet('local_exit_snapshot');
}
