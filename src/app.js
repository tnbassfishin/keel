import QRCode from 'qrcode';
import {
  RealBarkSession,
  ensureWasmInitialized,
  createRealMnemonic,
  isValidRealMnemonic,
} from './bark-wasm-engine.js';
import {
  hasEncryptedVault,
  getVaultMetadata,
  saveEncryptedVault,
  unlockEncryptedVault,
  updateVaultMeta,
  clearEncryptedVault,
  clearBarkWasmDatabases,
  saveLocalExitSnapshot,
  getLocalExitSnapshot,
  saveEncryptedContacts,
  getEncryptedContacts,
  savePasskeyRecord,
  getPasskeyRecord,
  hasPasskeyRecord,
  clearPasskeyRecord,
} from './vault-storage.js';
import {
  isPasskeySupported,
  enrollBiometricPasskey,
  unlockWithBiometricPasskey,
} from './passkey-unlock.js';
import {
  WatchtowerClient,
  validateWatchtowerBaseUrl,
  validateClientAlertWebhookUrl,
} from './watchtower-client.js';
import {
  BARK_CONSTANTS,
  SUPPORTED_FIAT_CURRENCIES,
  encryptRecoveryCapsule,
  decryptRecoveryCapsule,
  scanDestinationSafety,
  deriveVaultIdFromSecret,
  deriveLocalExitAesKey,
  parseStrictSatoshis,
  isValidOnchainAddressForNetwork,
  matchSavedContacts,
  validateRemoteServiceUrl,
  computeSafeBoardAmountSats,
  parseFiatToSatoshis,
  formatSatsAsFiatInput,
  escapeHtml,
  formatAmount,
} from './zero-loss-engine.js';
import {
  QrCameraScanner,
  parseScannedPaymentPayload,
  decodeQrFromImageFile,
} from './qr-scanner.js';
import { fetchLiveBtcUsdRate, loadCachedFiatRates, getRateForCurrency } from './price-feed.js';

const session = new RealBarkSession();
const qrScanner = new QrCameraScanner();
const isStaticGithubPages = typeof window !== 'undefined' && window.location.hostname.endsWith('github.io');
const defaultWatchtowerUrl = isStaticGithubPages ? '' : '/watchtower-api';
const watchtower = new WatchtowerClient(defaultWatchtowerUrl || '/watchtower-api');
const AUTO_LOCK_IDLE_MS = 15 * 60 * 1000; // 15-minute idle vault auto-lock
const PRICE_REFRESH_MS = 5 * 60 * 1000; // 5-minute background multi-currency refresh
const UNLOCK_BACKOFF_STEPS_MS = [500, 1500, 3000, 5000];
const MAX_CAPSULE_FILE_BYTES = 5 * 1024 * 1024; // 5 MB max capsule JSON import (R3-05)

const initialCachedRates = loadCachedFiatRates();
const savedFiatPref = localStorage.getItem('keel_fiat_currency') || 'USD';

const appState = {
  theme: localStorage.getItem('bark_theme') || 'light',
  unit: 'sats',
  sendAmountUnit: 'sats', // 'sats' | 'fiat' (v1.3)
  recvAmountUnit: 'sats', // 'sats' | 'fiat' (v1.3)
  unsinkableDismissed: localStorage.getItem('keel_unsinkable_dismissed') === '1',
  unlocked: false,
  biometricEnrolled: false,
  lastExpiryNotifKey: '',
  network: 'Signet',
  seedVerified: false,
  capsuleExported: false,
  snapshot: null,
  selectedVtxoId: null,
  watchtowerVaultId: '',
  sessionAesKey: null, // deterministic HKDF non-extractable key for encrypted local exit snapshots & contacts (R2-06, v1.1)
  contacts: [], // decrypted in-memory only while unlocked, stored encrypted in IndexedDB (v1.1)
  btcUsd: initialCachedRates
    ? { rates: initialCachedRates.rates, rate: initialCachedRates.rate, status: 'cached', source: initialCachedRates.source, updatedAt: initialCachedRates.updatedAt }
    : { rates: { USD: BARK_CONSTANTS.BTC_USD_RATE }, rate: BARK_CONSTANTS.BTC_USD_RATE, status: 'fallback', source: 'static', updatedAt: 0 },
  pwaStatus: 'Checking...',
  watchtowerStatus: {
    mode: 'local', // 'local' | 'remote' | 'remote-error'
    online: false,
    localGuardReady: false,
    localVtxosCached: 0,
    armedVtxos: 0,
    presignedWaves: 0,
    hasEncryptedCapsule: false,
    lastSyncedAt: null,
  },
  lastReceiveData: null,
  verifiedSendIntent: null, // frozen snapshot of validated send tuple (F-03)
  scannedQrAmountSats: null, // tracks BIP-321 query ?amount= to detect conflicts with BOLT11 (R2-03)
  pendingColdOffboardAddr: '',
  settings: {
    homoglyphGuard: true,
    undoBuffer: true,
    cooloffThresholdSat: 100000,
    hotCapSat: 2000000,
    coldAddress: '',
    watchtowerUrl: defaultWatchtowerUrl,
    alertWebhookUrl: '',
    alertFormat: 'auto',
    fiatCurrency: SUPPORTED_FIAT_CURRENCIES[savedFiatPref] ? savedFiatPref : 'USD',
    customServer: '',
    customEsplora: '',
    cachedOnchainAddresses: {},
  },
};

let holdInterval = null;
let holdProgressPct = 0;
let parseDebounce = null;
let recvDebounce = null;
let autoSyncTimer = null;
let priceTimer = null;
let idleLockTimer = null;
let sendEvalSeq = 0; // monotonic sequence ID to eliminate async parse races (F-03)
let unlockFailCount = 0; // progressive client-side passphrase backoff (R2-07, R3-04)
let transientSeedWords = null; // only populated while Seed Checkup modal is open, wiped on close (F-02)
const pendingUndoTimers = new Map(); // timer -> reservedSats (R4-05)
let inFlightBroadcastSats = 0;
let isUnlockInProgress = false;
let pendingSwUpdate = false;

function getReservedPendingSats() {
  let sum = inFlightBroadcastSats;
  for (const sats of pendingUndoTimers.values()) {
    sum += Number(sats) || 0;
  }
  return sum;
}

function getAvailableSendableSats() {
  const raw = Number(appState.snapshot?.balanceSummary?.spendableSats || 0);
  return Math.max(0, raw - getReservedPendingSats());
}

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Shared passphrase unlock with progressive backoff across Gate, Seed Checkup, and Capsule Export (R3-04) */
async function unlockWithBackoff(passphrase, onWaitMsg = null) {
  try {
    const unlocked = await unlockEncryptedVault(passphrase);
    unlockFailCount = 0;
    return unlocked;
  } catch (err) {
    unlockFailCount += 1;
    const delayMs = UNLOCK_BACKOFF_STEPS_MS[Math.min(unlockFailCount - 1, UNLOCK_BACKOFF_STEPS_MS.length - 1)];
    if (onWaitMsg) onWaitMsg(`${err.message} (wait ${(delayMs / 1000).toFixed(1)}s)`);
    await sleepMs(delayMs);
    throw err;
  }
}

function cancelAllPendingUndoTimers() {
  for (const t of pendingUndoTimers.keys()) {
    clearTimeout(t);
  }
  pendingUndoTimers.clear();
  inFlightBroadcastSats = 0;
}

function clearPrintBackupSheet() {
  const sheet = document.getElementById('print-backup-sheet');
  if (sheet) sheet.innerHTML = '';
}

function printSwissBackupSheet() {
  if (!transientSeedWords || transientSeedWords.length < 12) {
    showToast('Unlock your 12-word phrase first to print a backup sheet.');
    return;
  }
  const sheet = document.getElementById('print-backup-sheet');
  if (!sheet) return;

  const snap = appState.snapshot;
  const fingerprint = snap?.fingerprint || '—';
  const xpub = snap?.debugInfo?.vtxoXpub || '—';
  const wtVaultId = appState.watchtowerVaultId || '—';
  const today = new Date().toISOString().slice(0, 10);

  sheet.innerHTML = `
    <div class="print-header">
      <div>
        <div style="font-size:10px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;margin-bottom:4px;">KEEL ZERO-LOSS BITCOIN VAULT</div>
        <h1 class="print-title">Self-Custodial Paper Recovery Sheet</h1>
      </div>
      <div style="text-align:right;font-family:var(--font-mono);font-size:11px;">
        <div>NETWORK: ${escapeHtml(appState.network.toUpperCase())}</div>
        <div>DATE: ${escapeHtml(today)}</div>
      </div>
    </div>
    <div class="print-meta-grid">
      <div class="print-meta-cell">
        <div class="print-meta-label">Master Fingerprint</div>
        <div style="font-family:var(--font-mono);font-weight:700;">${escapeHtml(fingerprint)}</div>
      </div>
      <div class="print-meta-cell">
        <div class="print-meta-label">Watchtower Vault ID (Public Handle)</div>
        <div style="font-family:var(--font-mono);word-break:break-all;">${escapeHtml(wtVaultId)}</div>
      </div>
      <div class="print-meta-cell" style="grid-column:1 / -1;">
        <div class="print-meta-label">VTXO Extended Public Key (xpub)</div>
        <div style="font-family:var(--font-mono);word-break:break-all;font-size:10px;">${escapeHtml(xpub)}</div>
      </div>
    </div>
    <div style="font-size:10px;font-weight:700;letter-spacing:0.1em;text-transform:uppercase;margin-bottom:8px;">12-Word BIP-39 Recovery Phrase — Keep Offline &amp; Private</div>
    <div class="print-seed-grid">
      ${transientSeedWords
        .map(
          (w, i) =>
            `<div class="print-seed-cell"><span class="print-seed-num">${String(i + 1).padStart(2, '0')}</span>${escapeHtml(w)}</div>`
        )
        .join('')}
    </div>
    <div class="print-meta-cell" style="margin-bottom:18px;">
      <div class="print-meta-label">Vault Passphrase Reminder (Write by Hand Only — Never Printed Digitally)</div>
      <div style="height:26px;border-bottom:1px dashed #000;"></div>
    </div>
    <div class="print-footer-note">
      <strong>Recovery Instructions:</strong> Anyone with these 12 words can spend all Ark &amp; Layer 1 funds in this vault. Store in a fireproof, offline location. To recover, open Keel (or any standard Bark / BIP-86 BDK wallet), choose Restore, and enter the 12 words above or import your encrypted <code>.keelvault</code> capsule.
    </div>
  `;

  window.print();
  // Immediate fallback cleanup in case afterprint does not fire in headless/restricted browsers
  setTimeout(clearPrintBackupSheet, 1500);
}

function clearTransientSeedModal() {
  transientSeedWords = null;
  clearPrintBackupSheet();
  const grid = document.getElementById('seed-grid');
  const quiz = document.getElementById('seed-quiz-area');
  const passEl = document.getElementById('seed-unlock-pass');
  if (grid) {
    grid.innerHTML = '';
    grid.style.display = 'none';
    grid.classList.add('blurred');
  }
  if (quiz) {
    quiz.innerHTML = '';
    quiz.style.display = 'none';
  }
  if (passEl) passEl.value = '';
  const actionsRow = document.getElementById('seed-actions-row');
  if (actionsRow) actionsRow.style.display = 'none';
  const unlockRow = document.getElementById('seed-unlock-row');
  if (unlockRow) unlockRow.style.display = 'flex';
  const errEl = document.getElementById('seed-unlock-error');
  if (errEl) errEl.textContent = '';
}

async function lockAndClearSession() {
  qrScanner.stop();
  cancelAllPendingUndoTimers();
  clearTransientSeedModal();
  clearInterval(autoSyncTimer);
  clearInterval(priceTimer);
  clearTimeout(idleLockTimer);
  appState.unlocked = false;
  appState.sessionAesKey = null;
  appState.contacts = [];
  appState.watchtowerVaultId = '';
  appState.verifiedSendIntent = null;
  watchtower.setAuthToken('');
  await session.close();
  location.reload();
}

async function refreshBtcUsdRate() {
  const next = await fetchLiveBtcUsdRate();
  appState.btcUsd = next;
  if (appState.snapshot) {
    renderAll();
  } else {
    const el = document.getElementById('settings-price-feed');
    if (el) el.textContent = formatPriceFeedSummary();
  }
  return next;
}

function formatPriceFeedSummary() {
  const p = appState.btcUsd;
  const { code, rate } = getRateForCurrency(p, appState.settings.fiatCurrency);
  const meta = SUPPORTED_FIAT_CURRENCIES[code] || SUPPORTED_FIAT_CURRENCIES.USD;
  const priceStr = `${meta.symbol}${Number(rate).toLocaleString('en-US', { maximumFractionDigits: 0 })}/BTC (${code})`;
  if (p.status === 'live') return `${priceStr} · live (${p.source})`;
  if (p.status === 'cached') return `${priceStr} · cached offline (${p.source})`;
  return `${priceStr} · static fallback`;
}

async function registerOfflinePwa() {
  const APP_VERSION_LABEL = 'v1.3.0';
  const updateStatus = (text) => {
    appState.pwaStatus = text;
    const el = document.getElementById('settings-pwa-status');
    if (el) el.textContent = text;
  };

  const hasGateInput = () =>
    ['unlock-passphrase', 'create-passphrase', 'restore-passphrase', 'restore-mnemonic'].some((id) => {
      const el = document.getElementById(id);
      return Boolean(el && el.value && el.value.length > 0);
    });

  const isSafeToAutoReload = () => {
    if (appState.unlocked || isUnlockInProgress || hasGateInput()) return false;
    try {
      const last = Number(sessionStorage.getItem('keel_sw_reloaded_at') || 0);
      if (last > 0 && Date.now() - last < 15_000) return false;
    } catch {
      // ignore sessionStorage restrictions
    }
    return true;
  };

  if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) {
    updateStatus(`${APP_VERSION_LABEL} · Unavailable in this browser`);
    return;
  }
  try {
    const hadController = Boolean(navigator.serviceWorker.controller);
    let reloadingForUpdate = false;
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      if (!hadController || reloadingForUpdate) return;
      // Never kick the user back to the login screen mid-unlock or after unlocking
      if (!isSafeToAutoReload()) {
        pendingSwUpdate = true;
        updateStatus(`${APP_VERSION_LABEL} · Update ready (applies on next unlock)`);
        if (appState.unlocked) {
          showToast('Keel update downloaded — will activate on your next unlock.');
        }
        return;
      }
      reloadingForUpdate = true;
      try { sessionStorage.setItem('keel_sw_reloaded_at', String(Date.now())); } catch { /* ignore */ }
      location.reload();
    });

    const base = import.meta.env.BASE_URL || './';
    const swUrl = `${base.endsWith('/') ? base : `${base}/`}sw.js`;
    const reg = await navigator.serviceWorker.register(swUrl, { updateViaCache: 'none' });

    const activateWaitingIfIdle = (worker) => {
      if (!worker) return;
      if (isSafeToAutoReload()) {
        worker.postMessage({ type: 'SKIP_WAITING' });
      } else {
        pendingSwUpdate = true;
        updateStatus(`${APP_VERSION_LABEL} · Update ready (applies on next unlock)`);
      }
    };

    if (reg.waiting) {
      activateWaitingIfIdle(reg.waiting);
    }

    reg.update().catch(() => {});
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible') {
        reg.update().catch(() => {});
      }
    });

    updateStatus(reg.active ? `${APP_VERSION_LABEL} · Offline shell & WASM cached` : `${APP_VERSION_LABEL} · Installing offline cache...`);
    reg.addEventListener('updatefound', () => {
      const installing = reg.installing;
      if (!installing) return;
      installing.addEventListener('statechange', () => {
        if (installing.state === 'installed' && navigator.serviceWorker.controller) {
          activateWaitingIfIdle(installing);
        } else if (installing.state === 'activated') {
          updateStatus(`${APP_VERSION_LABEL} · Offline shell & WASM cached`);
        }
      });
    });
  } catch {
    updateStatus(`${APP_VERSION_LABEL} · Standard web mode`);
  }
}

function resetIdleAutoLock() {
  clearTimeout(idleLockTimer);
  if (!appState.unlocked) return;
  idleLockTimer = setTimeout(() => {
    if (appState.unlocked) lockAndClearSession();
  }, AUTO_LOCK_IDLE_MS);
}

function showToast(message, { undoAction = null, durationMs = 4500 } = {}) {
  const tray = document.getElementById('toast-tray');
  const toast = document.createElement('div');
  toast.className = 'toast';
  const span = document.createElement('span');
  span.textContent = message;
  toast.appendChild(span);

  let undone = false;
  if (undoAction) {
    const btn = document.createElement('button');
    btn.className = 'toast-undo-btn';
    btn.type = 'button';
    btn.textContent = 'Undo Payment';
    btn.addEventListener('click', () => {
      undone = true;
      undoAction();
      toast.remove();
    });
    toast.appendChild(btn);
  }
  tray.appendChild(toast);
  setTimeout(() => {
    if (!undone && toast.isConnected) toast.remove();
  }, durationMs);
}

function applyTheme() {
  document.documentElement.setAttribute('data-theme', appState.theme);
  localStorage.setItem('bark_theme', appState.theme);
  const lbl = document.getElementById('theme-toggle-label');
  if (lbl) lbl.textContent = appState.theme === 'dark' ? 'Switch to Warm Paper' : 'Switch to Dark Obsidian';
  const mobileIcon = document.getElementById('mobile-theme-icon');
  if (mobileIcon) {
    mobileIcon.innerHTML =
      appState.theme === 'dark'
        ? '<circle cx="12" cy="12" r="4"></circle><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"></path>'
        : '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path>';
  }
}

function syncModalBodyLock() {
  const anyOverlayOpen = Boolean(document.querySelector('.modal-backdrop.open:not(#vault-gate)'));
  document.body.classList.toggle('modal-open', anyOverlayOpen);
}

function openModal(id) {
  document.getElementById(id).classList.add('open');
  syncModalBodyLock();
}
function closeModal(id) {
  document.getElementById(id).classList.remove('open');
  syncModalBodyLock();
  if (id === 'modal-qr-scanner') qrScanner.stop();
  if (id === 'modal-send') {
    appState.scannedQrAmountSats = null;
    const amtEl = document.getElementById('send-amount');
    if (amtEl) amtEl.readOnly = false;
  }
  if (id === 'modal-seed') clearTransientSeedModal();
  if (id === 'modal-capsule') {
    const vp = document.getElementById('capsule-vault-pass');
    const cp = document.getElementById('capsule-passphrase');
    if (vp) vp.value = '';
    if (cp) cp.value = '';
  }
}

function downloadJsonFile(filename, dataObj) {
  const blob = new Blob([JSON.stringify(dataObj, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function computeZeroLossScore() {
  const snap = appState.snapshot;
  const exitFee = snap?.exitFeeEstimate?.exitBroadcastFeeSats || 0;
  const onchainBal = snap?.onchainBalance?.totalSats || 0;
  const reserveOk = exitFee === 0 || onchainBal >= exitFee;

  const checks = [
    true, // Delegated auto-refresh active in Bark config
    (appState.watchtowerStatus.online || appState.watchtowerStatus.localGuardReady) && reserveOk,
    appState.seedVerified,
    isValidOnchainAddressForNetwork(appState.settings.coldAddress, appState.network),
    appState.settings.homoglyphGuard && appState.settings.undoBuffer,
  ];
  return {
    passed: checks.filter(Boolean).length,
    total: 5,
    checks,
    exitFee,
    onchainBal,
    reserveOk,
  };
}

function getSpendableVtxos() {
  return (appState.snapshot?.vtxos || []).filter((v) => v.state?.type === 'spendable');
}

function renderVtxoTreeSvg() {
  const container = document.getElementById('vtxo-tree-svg');
  if (!container) return;

  const active = (appState.snapshot?.vtxos || []).filter((v) => v.state?.type !== 'spent').slice(0, 4);
  const tip = appState.snapshot?.tipHeight || 0;

  if (active.length === 0) {
    container.innerHTML = `
      <div style="padding:26px;text-align:center;border-radius:16px;background:var(--bg-canvas);border:1px dashed var(--border-strong);color:var(--ink-secondary);font-size:13.5px;">
        <strong>No active VTXOs yet.</strong>
        <div style="margin-top:4px;">Receive Signet/Mainnet Bitcoin via Ark or Lightning, and your live VTXO Taproot exit tree will render here automatically.</div>
      </div>
    `;
    return;
  }

  // Desktop SVG Blueprint Tree (larger, crisp typography)
  const width = 760;
  const height = 266;
  const leafSpacing = width / (active.length + 1);
  const rootX = width / 2;
  const rootY = 36;
  const branchLeftX = width * 0.3;
  const branchRightX = width * 0.7;
  const branchY = 112;

  let lines = `<path d="M ${rootX} ${rootY + 21} C ${rootX} 74, ${branchLeftX} 74, ${branchLeftX} ${branchY - 19}" fill="none" stroke="var(--border-strong)" stroke-width="2"/>`
    + `<path d="M ${rootX} ${rootY + 21} C ${rootX} 74, ${branchRightX} 74, ${branchRightX} ${branchY - 19}" fill="none" stroke="var(--border-strong)" stroke-width="2"/>`;
  let nodes = '';

  const leftBranchItems = [];
  const rightBranchItems = [];

  active.forEach((v, idx) => {
    const lx = leafSpacing * (idx + 1);
    const ly = 206;
    const isLeft = idx < Math.ceil(active.length / 2);
    const parentX = isLeft ? branchLeftX : branchRightX;
    const isSel = v.id === appState.selectedVtxoId;
    const blocksLeft = tip > 0 ? Math.max(0, v.expiryHeight - tip) : 0;
    const daysLeft = blocksLeft / BARK_CONSTANTS.BLOCKS_PER_DAY;
    const isExited = v.state?.type === 'exited';

    if (isSel) {
      lines += `<path d="M ${rootX} ${rootY + 21} C ${rootX} 74, ${parentX} 74, ${parentX} ${branchY - 19}" fill="none" stroke="var(--accent-amber)" stroke-width="2.5"/>`;
    }
    lines += `<path d="M ${parentX} ${branchY + 19} C ${parentX} 154, ${lx} 154, ${lx} ${ly - 29}" fill="none" stroke="${isSel ? 'var(--accent-amber)' : isExited ? 'var(--safe-green)' : 'var(--border-strong)'}" stroke-width="${isSel ? 2.5 : 1.8}" ${isExited ? 'stroke-dasharray="4 3"' : ''}/>`;

    const safeVtxoId = escapeHtml(v.id);
    const amountLabel = escapeHtml(formatAmount(v.amountSats, 'sats'));
    const badge = isExited ? 'ON L1 · Safe' : tip > 0 ? `${daysLeft.toFixed(1)}d · Depth ${Number(v.exitDepth) || 0}` : `Exp #${Number(v.expiryHeight) || 0}`;

    const leafW = Math.min(176, Math.max(150, leafSpacing - 14));
    nodes += `
      <g class="tree-leaf-node" data-vtxo-id="${safeVtxoId}" style="cursor:pointer;">
        <rect x="${lx - leafW / 2}" y="${ly - 29}" width="${leafW}" height="58" rx="12" fill="var(--bg-surface)" stroke="${isSel ? 'var(--accent-amber)' : 'var(--border-strong)'}" stroke-width="${isSel ? 2.2 : 1.4}"/>
        <text x="${lx}" y="${ly - 5}" text-anchor="middle" fill="var(--ink-primary)" font-size="14.5" font-weight="700" font-family="var(--font-sans)">${amountLabel}</text>
        <text x="${lx}" y="${ly + 16}" text-anchor="middle" fill="var(--safe-green)" font-size="12.5" font-weight="600" font-family="var(--font-mono)">${escapeHtml(badge)}</text>
      </g>
    `;

    const mobileLeafHtml = `
      <button type="button" class="vtxo-tree-leaf-mobile tree-leaf-node ${isSel ? 'selected' : ''} ${isExited ? 'exited' : ''}" data-vtxo-id="${safeVtxoId}">
        <span class="vtxo-tree-leaf-amt">${amountLabel}</span>
        <span class="vtxo-tree-leaf-meta">${escapeHtml(badge)}</span>
      </button>
    `;
    if (isLeft) leftBranchItems.push(mobileLeafHtml);
    else rightBranchItems.push(mobileLeafHtml);
  });

  const mobileBranchesHtml = [
    leftBranchItems.length
      ? `<div class="vtxo-tree-branch">
          <div class="vtxo-tree-branch-head">MuSig2 Branch A</div>
          <div class="vtxo-tree-leaves">${leftBranchItems.join('')}</div>
        </div>`
      : '',
    rightBranchItems.length
      ? `<div class="vtxo-tree-branch">
          <div class="vtxo-tree-branch-head">MuSig2 Branch B</div>
          <div class="vtxo-tree-leaves">${rightBranchItems.join('')}</div>
        </div>`
      : '',
  ].join('');

  container.innerHTML = `
    <div class="vtxo-tree-desktop">
      <svg width="100%" viewBox="0 0 ${width} ${height}" style="max-width:780px;display:block;margin:0 auto;">
        ${lines}
        <g>
          <rect x="${rootX - 142}" y="${rootY - 21}" width="284" height="42" rx="11" fill="var(--ink-primary)"/>
          <text x="${rootX}" y="${rootY + 5}" text-anchor="middle" fill="var(--ink-inverse)" font-size="14" font-weight="700" font-family="var(--font-sans)">Bitcoin L1 Shared Root UTXO</text>
        </g>
        <g>
          <rect x="${branchLeftX - 88}" y="${branchY - 19}" width="176" height="38" rx="10" fill="var(--bg-subtle)" stroke="var(--border-strong)"/>
          <text x="${branchLeftX}" y="${branchY + 5}" text-anchor="middle" fill="var(--ink-primary)" font-size="13.5" font-weight="600" font-family="var(--font-sans)">MuSig2 Branch A</text>
        </g>
        <g>
          <rect x="${branchRightX - 88}" y="${branchY - 19}" width="176" height="38" rx="10" fill="var(--bg-subtle)" stroke="var(--border-strong)"/>
          <text x="${branchRightX}" y="${branchY + 5}" text-anchor="middle" fill="var(--ink-primary)" font-size="13.5" font-weight="600" font-family="var(--font-sans)">MuSig2 Branch B</text>
        </g>
        ${nodes}
      </svg>
    </div>
    <div class="vtxo-tree-mobile" aria-label="Live VTXO Ownership Tree">
      <div class="vtxo-tree-root">Bitcoin L1 Shared Root UTXO</div>
      <div class="vtxo-tree-trunk">
        ${mobileBranchesHtml}
      </div>
    </div>
  `;

  container.querySelectorAll('.tree-leaf-node').forEach((el) => {
    el.addEventListener('click', () => {
      appState.selectedVtxoId = el.dataset.vtxoId;
      renderCoins();
    });
  });
}

function getActiveFiatContext() {
  const { code, rate } = getRateForCurrency(appState.btcUsd, appState.settings.fiatCurrency);
  const meta = SUPPORTED_FIAT_CURRENCIES[code] || SUPPORTED_FIAT_CURRENCIES.USD;
  return { code, rate, meta, decimals: meta.decimals };
}

function syncAmountUnitUi(which) {
  const isSend = which === 'send';
  const mode = isSend ? appState.sendAmountUnit : appState.recvAmountUnit;
  const { code, meta, decimals } = getActiveFiatContext();
  const labelEl = document.getElementById(isSend ? 'send-amount-label' : 'recv-amount-label');
  const toggleBtn = document.getElementById(isSend ? 'btn-send-unit-toggle' : 'btn-recv-unit-toggle');
  const inputEl = document.getElementById(isSend ? 'send-amount' : 'recv-amount');
  if (!inputEl) return;

  if (mode === 'fiat') {
    if (labelEl) {
      labelEl.textContent = isSend
        ? `Amount (${code})`
        : `Request Amount (optional, ${code} — required for BOLT11)`;
    }
    if (toggleBtn) toggleBtn.textContent = '⇄ sats';
    inputEl.setAttribute('inputmode', decimals === 0 ? 'numeric' : 'decimal');
    inputEl.placeholder = decimals === 0 ? 'e.g. 1500' : `e.g. ${meta.symbol}15.00`;
  } else {
    if (labelEl) {
      labelEl.textContent = isSend
        ? 'Amount (sats)'
        : 'Request Amount (optional, sats — required for BOLT11)';
    }
    if (toggleBtn) toggleBtn.textContent = `⇄ ${code}`;
    inputEl.setAttribute('inputmode', 'numeric');
    inputEl.placeholder = isSend ? '10000' : 'e.g. 25000';
  }
}

function parseModalAmountSats(which, rawStr, { allowZero = false } = {}) {
  const mode = which === 'send' ? appState.sendAmountUnit : appState.recvAmountUnit;
  if (mode === 'fiat') {
    const { rate, decimals } = getActiveFiatContext();
    return parseFiatToSatoshis(rawStr, rate, { decimals, allowZero });
  }
  return parseStrictSatoshis(rawStr, { allowZero });
}

function updateModalAmountEquiv(which, parsedSats, rawStr) {
  const equivEl = document.getElementById(which === 'send' ? 'send-amount-equiv' : 'recv-amount-equiv');
  if (!equivEl) return;
  const mode = which === 'send' ? appState.sendAmountUnit : appState.recvAmountUnit;
  const { code, rate } = getActiveFiatContext();
  const trimmed = String(rawStr || '').trim();

  if (!trimmed) {
    equivEl.textContent =
      which === 'send'
        ? (mode === 'fiat' ? `≈ 0 sats (${code} live rate)` : `≈ ${formatAmount(0, 'usd', rate, code)} ${code}`)
        : 'Open receive (Ark + L1) — add an amount to include Lightning BOLT11';
    return;
  }
  if (parsedSats === null) {
    equivEl.textContent =
      mode === 'fiat'
        ? `Enter a valid ${code} amount`
        : 'Enter a whole satoshi integer';
    return;
  }
  if (parsedSats === 0) {
    equivEl.textContent =
      which === 'recv'
        ? 'Open receive (Ark + L1) — add an amount to include Lightning BOLT11'
        : `≈ ${formatAmount(0, 'usd', rate, code)} ${code}`;
    return;
  }
  const suffix = which === 'recv' ? ' · BOLT11 Lightning included' : '';
  equivEl.textContent =
    mode === 'fiat'
      ? `≈ ${parsedSats.toLocaleString('en-US')} sats${suffix}`
      : `≈ ${formatAmount(parsedSats, 'usd', rate, code)} ${code}${suffix}`;
}

function renderUnsinkableChecklist() {
  const card = document.getElementById('unsinkable-card');
  if (!card) return;
  if (!appState.unlocked || appState.unsinkableDismissed) {
    card.style.display = 'none';
    return;
  }
  card.style.display = 'block';

  const supportsBio = isPasskeySupported();
  const step1Done = Boolean(appState.seedVerified);
  const step2Done = Boolean(appState.capsuleExported);
  const step3Done = supportsBio
    ? Boolean(appState.biometricEnrolled)
    : Boolean(appState.watchtowerStatus.online || appState.settings.alertWebhookUrl);

  const bioTitle = document.getElementById('unsinkable-bio-title');
  const bioDesc = document.getElementById('unsinkable-bio-desc');
  if (bioTitle && bioDesc) {
    if (supportsBio) {
      bioTitle.textContent = 'Enable Face ID / Passkey Unlock';
      bioDesc.textContent = '1-tap biometric unlock backed by your device hardware.';
    } else {
      bioTitle.textContent = 'Arm 24/7 Watchtower or Push Alerts';
      bioDesc.textContent = 'Get pinged before VTXOs expire with automatic L1 exit protection.';
    }
  }

  const updateStepRow = (stepId, checkId, idxLabel, done) => {
    const row = document.getElementById(stepId);
    const chk = document.getElementById(checkId);
    if (row) row.classList.toggle('done', done);
    if (chk) chk.textContent = done ? '✓' : idxLabel;
  };
  updateStepRow('unsinkable-step-seed', 'unsinkable-check-seed', '1', step1Done);
  updateStepRow('unsinkable-step-capsule', 'unsinkable-check-capsule', '2', step2Done);
  updateStepRow('unsinkable-step-bio', 'unsinkable-check-bio', '3', step3Done);

  const doneCount = [step1Done, step2Done, step3Done].filter(Boolean).length;
  const allDone = doneCount === 3;
  card.classList.toggle('all-done', allDone);

  const pill = document.getElementById('unsinkable-progress-pill');
  if (pill) {
    pill.textContent = `${doneCount}/3`;
    pill.className = `pill-status ${allDone ? 'ok' : 'warn'}`;
  }
  const titleEl = document.getElementById('unsinkable-title');
  const subEl = document.getElementById('unsinkable-subtitle');
  const trackEl = document.getElementById('unsinkable-track');
  const fillEl = document.getElementById('unsinkable-progress-fill');
  const stepsEl = document.getElementById('unsinkable-steps');

  if (allDone) {
    if (titleEl) titleEl.textContent = 'Unsinkable · 100% Protected';
    if (subEl) subEl.textContent = 'Seed verified, encrypted capsule saved, and hardware protection armed.';
    if (trackEl) trackEl.style.display = 'none';
    if (stepsEl) stepsEl.style.display = 'none';
  } else {
    if (titleEl) titleEl.textContent = 'Make Your Vault Unsinkable';
    if (subEl) subEl.textContent = `${3 - doneCount} quick step${3 - doneCount === 1 ? '' : 's'} left so you can never lose access to your bitcoin.`;
    if (trackEl) trackEl.style.display = 'block';
    if (fillEl) fillEl.style.width = `${Math.round((doneCount / 3) * 100)}%`;
    if (stepsEl) stepsEl.style.display = 'flex';
  }
}

function renderAll() {
  applyTheme();
  const snap = appState.snapshot;
  if (!snap) return;

  renderUnsinkableChecklist();
  syncAmountUnitUi('send');
  syncAmountUnitUi('recv');

  const { passed, total, checks, exitFee, onchainBal, reserveOk } = computeZeroLossScore();
  const arkTotal = snap.balanceSummary?.totalSats || 0;
  const arkSpendable = snap.balanceSummary?.spendableSats || 0;
  const combinedSats = arkTotal + onchainBal;
  const spendableVtxos = getSpendableVtxos();
  const tip = snap.tipHeight || 0;

  // Sidebar & Header
  document.getElementById('sidebar-network-label').textContent = `Built on Bark · ${snap.network}`;
  const netBadge = document.getElementById('hero-network-badge');
  const netText = document.getElementById('hero-network-text');
  if (netText) netText.textContent = snap.network.toUpperCase();
  else if (netBadge) netBadge.textContent = snap.network.toUpperCase();
  if (netBadge) netBadge.classList.toggle('mainnet-beacon', snap.network === 'Bitcoin');
  document.getElementById('nav-safety-badge').textContent = `${passed}/${total}`;
  document.getElementById('nav-safety-badge').className = `nav-badge ${passed < total ? 'warn' : ''}`;
  const mobPill = document.getElementById('mobile-shield-pill');
  if (mobPill) {
    mobPill.textContent = `${passed}/${total}`;
    mobPill.className = `pill-status ${passed < total ? 'warn' : 'ok'}`;
  }
  document.getElementById('nav-vtxo-count').textContent = String(spendableVtxos.length);
  document.getElementById('block-height-chip').textContent = tip > 0 ? `#${tip.toLocaleString('en-US')}` : '#syncing';
  document.getElementById('server-dot').classList.toggle('offline', !snap.connectedServer);
  document.getElementById('server-status-label').textContent = snap.connectedServer
    ? `${snap.network} Ark Online`
    : 'Server Offline (L1 Safe)';

  // Home Hero (v1.1 Multi-Currency)
  const { code: fiatCode, rate: fiatRate } = getRateForCurrency(appState.btcUsd, appState.settings.fiatCurrency);
  const fiatMeta = SUPPORTED_FIAT_CURRENCIES[fiatCode] || SUPPORTED_FIAT_CURRENCIES.USD;
  const fiatUnitBtn = document.getElementById('unit-fiat-btn');
  if (fiatUnitBtn) fiatUnitBtn.textContent = fiatCode;
  const rateSuffix =
    appState.btcUsd.status === 'live'
      ? `${fiatCode} · ${fiatMeta.symbol}${Math.round(fiatRate).toLocaleString('en-US')}/BTC live`
      : appState.btcUsd.status === 'cached'
        ? `${fiatCode} · ${fiatMeta.symbol}${Math.round(fiatRate).toLocaleString('en-US')}/BTC cached`
        : `${fiatCode} est.`;
  const heroBalEl = document.getElementById('hero-balance');
  const formattedHero = formatAmount(combinedSats, appState.unit, fiatRate, fiatCode);
  if (appState.unit === 'usd') {
    heroBalEl.innerHTML = `<span class="hero-balance-num">${escapeHtml(formattedHero)}</span><span class="hero-balance-unit">${escapeHtml(fiatCode)}</span>`;
  } else {
    const parts = formattedHero.split(' ');
    const numPart = parts[0] || formattedHero;
    const unitPart = parts.slice(1).join(' ');
    heroBalEl.innerHTML = `<span class="hero-balance-num">${escapeHtml(numPart)}</span>${unitPart ? `<span class="hero-balance-unit">${escapeHtml(unitPart)}</span>` : ''}`;
  }
  document.getElementById('hero-fiat-equiv').textContent =
    appState.unit === 'usd'
      ? `${formatAmount(combinedSats, 'sats')} · ${rateSuffix}`
      : `${formatAmount(combinedSats, 'usd', fiatRate, fiatCode)} ${rateSuffix}`;
  document.getElementById('hero-breakdown').textContent =
    `${arkSpendable.toLocaleString('en-US')} Ark spendable · ${onchainBal.toLocaleString('en-US')} L1 Exit Reserve`;

  document.querySelectorAll('.unit-btn[data-unit]').forEach((b) => {
    b.classList.toggle('active', b.dataset.unit === appState.unit);
  });

  // Signet quick-fund card when empty
  const faucetCard = document.getElementById('signet-faucet-card');
  if (snap.network === 'Signet' && combinedSats === 0 && snap.arkAddress) {
    faucetCard.style.display = 'block';
    document.getElementById('faucet-ark-addr').textContent = snap.arkAddress;
  } else {
    faucetCard.style.display = 'none';
  }

  // Zero-Loss Shield Strip
  const strip = document.getElementById('home-shield-strip');
  strip.className = `shield-strip ${!snap.connectedServer || passed < total ? 'warning' : ''}`;
  document.getElementById('home-shield-title').textContent = !snap.connectedServer
    ? 'Ark Server Unreachable — Unilateral L1 Exit Ready'
    : `Zero-Loss Shield · ${passed}/${total} Guards Active`;
  document.getElementById('home-shield-meta').textContent = appState.watchtowerStatus.online
    ? `Delegated auto-refresh active · 24/7 Watchtower armed (${appState.watchtowerStatus.armedVtxos} VTXO${appState.watchtowerStatus.armedVtxos === 1 ? '' : 's'})`
    : appState.watchtowerStatus.localGuardReady
      ? 'Delegated auto-refresh active · Local encrypted exit kit cached · Optional 24/7 Watchtower available'
      : 'Delegated auto-refresh active · Syncing local exit kit...';

  document.getElementById('last-sync-label').textContent = snap.lastSyncAt
    ? `Synced ${new Date(snap.lastSyncAt).toLocaleTimeString()}`
    : 'Synced';

  // Movements / Activity
  const actEl = document.getElementById('activity-list');
  const movements = snap.movements || [];
  if (movements.length === 0) {
    actEl.innerHTML = `
      <div class="empty-ledger-state">
        <div>
          <div class="empty-ledger-title">Ledger Clear — 0 Movements</div>
          <div class="empty-ledger-sub">Generate a unified BIP-321 QR code to receive Ark, Lightning, or Layer 1 sats.</div>
        </div>
        <button class="btn btn-secondary btn-sm" id="btn-empty-receive" type="button" style="flex-shrink:0;">Receive Sats</button>
      </div>
    `;
    document.getElementById('btn-empty-receive')?.addEventListener('click', () => {
      document.getElementById('btn-open-receive')?.click();
    });
  } else {
    actEl.innerHTML = movements
      .slice()
      .reverse()
      .map((m) => {
        const delta = m.effectiveBalanceSats || m.intendedBalanceSats || 0;
        const isPos = delta > 0;
        const rail = m.lightningInvoice || m.paymentHash ? 'lightning' : m.subsystemName?.toLowerCase().includes('onchain') || m.subsystemName?.toLowerCase().includes('board') ? 'onchain' : 'ark';
        const title = `${m.subsystemName || 'Ark'} · ${m.subsystemKind || m.status}`;
        const created = m.createdAt ? new Date(m.createdAt).toLocaleString() : 'Recent';
        return `
          <div class="activity-item" data-mov-id="${Number(m.id)}" role="button" tabindex="0">
            <div class="activity-left">
              <div class="activity-icon ${isPos ? 'in' : ''}">${isPos ? '&darr;' : '&uarr;'}</div>
              <div style="min-width:0;">
                <div class="activity-title">${escapeHtml(title)}</div>
                <div class="activity-meta">
                  <span class="rail-tag ${rail}">${rail.toUpperCase()}</span>
                  <span>${escapeHtml(created)}</span>
                </div>
              </div>
            </div>
            <div class="activity-right">
              <div class="activity-amount ${isPos ? 'positive' : ''}">${isPos ? '+' : ''}${escapeHtml(formatAmount(delta, appState.unit === 'usd' ? 'sats' : appState.unit))}</div>
              <div class="activity-fiat">${(m.offchainFeeSats || 0).toLocaleString('en-US')} sats fee</div>
            </div>
          </div>
        `;
      })
      .join('');
    actEl.querySelectorAll('.activity-item').forEach((el) => {
      const openItem = () => openReceiptModal(Number(el.dataset.movId));
      el.addEventListener('click', openItem);
      el.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          openItem();
        }
      });
    });
  }

  // Safety Vault View — 5-Cell Bulkhead Integrity Bar
  document.getElementById('safety-score-num').innerHTML = `${passed}/${total}<span>GUARDS ARMED</span>`;
  document.querySelectorAll('[data-guard-cell]').forEach((cell) => {
    const idx = Number(cell.dataset.guardCell);
    const isOk = Boolean(checks[idx]);
    cell.className = `bulkhead-cell ${isOk ? 'ok' : 'warn'}`;
  });

  // 1. Runway
  const firstExp = snap.firstExpiringHeight;
  if (firstExp && tip > 0) {
    const blocksLeft = Math.max(0, firstExp - tip);
    const daysLeft = blocksLeft / BARK_CONSTANTS.BLOCKS_PER_DAY;
    document.getElementById('shortest-runway-label').textContent = `${daysLeft.toFixed(1)} days (${blocksLeft.toLocaleString('en-US')} blocks)`;
    const pct = Math.min(100, Math.max(5, (blocksLeft / 4032) * 100));
    document.getElementById('runway-meter-fill').style.width = `${pct}%`;
  } else {
    document.getElementById('shortest-runway-label').textContent = spendableVtxos.length ? 'Synced' : 'No VTXOs expiring';
    document.getElementById('runway-meter-fill').style.width = '100%';
  }

  // 2. Watchtower & Exit Reserve
  const pillWt = document.getElementById('pill-watchtower');
  const wt = appState.watchtowerStatus;
  if (wt.online) {
    pillWt.textContent = '24/7 Watchtower Armed';
    pillWt.className = 'pill-status ok';
  } else if (wt.mode === 'remote-error') {
    pillWt.textContent = 'Remote Unreachable (Local OK)';
    pillWt.className = 'pill-status warn';
  } else {
    pillWt.textContent = 'Local Guardian Ready';
    pillWt.className = 'pill-status ok';
  }
  document.getElementById('exit-reserve-label').textContent =
    exitFee > 0 ? `${onchainBal.toLocaleString('en-US')} sats (${(onchainBal / exitFee).toFixed(1)}× covered)` : `${onchainBal.toLocaleString('en-US')} sats confirmed/pending`;
  document.getElementById('exit-cost-estimate').textContent = `Real Bark est. exit: ${exitFee.toLocaleString('en-US')} sats (1.2× margin)`;
  document.getElementById('watchtower-armed-meta').textContent = wt.online
    ? `24/7 Armed: ${wt.armedVtxos} VTXO(s) · ${wt.presignedWaves} wave(s)`
    : wt.mode === 'remote-error'
      ? `Encrypted IndexedDB snapshot (${wt.localVtxosCached} VTXO) · Check remote URL`
      : `Encrypted IndexedDB snapshot (${wt.localVtxosCached} VTXO)`;
  const inlineWtInput = document.getElementById('inline-watchtower-url');
  if (inlineWtInput && document.activeElement !== inlineWtInput) {
    inlineWtInput.value = appState.settings.watchtowerUrl || '';
  }
  const resFill = document.getElementById('exit-reserve-fill');
  resFill.style.width = reserveOk ? '100%' : '20%';
  resFill.className = `meter-fill ${reserveOk ? '' : 'danger'}`;

  // 3. Recovery Capsule
  const xpub = snap.debugInfo?.vtxoXpub || '—';
  document.getElementById('recovery-xpub-short').textContent = xpub.length > 24 ? `${xpub.slice(0, 12)}...${xpub.slice(-8)}` : xpub;
  document.getElementById('recovery-fingerprint').textContent = snap.fingerprint || '—';
  const pillBackup = document.getElementById('pill-backup-status');
  pillBackup.textContent = appState.capsuleExported ? 'Capsule Synced' : appState.seedVerified ? 'Verified' : 'Verify Seed';
  pillBackup.className = `pill-status ${appState.seedVerified ? 'ok' : 'warn'}`;

  // 4. Cold Sweep & Guardrails
  const coldInput = document.getElementById('input-cold-addr');
  if (document.activeElement !== coldInput) coldInput.value = appState.settings.coldAddress;
  document.getElementById('input-hot-cap').value = appState.settings.hotCapSat;
  document.getElementById('toggle-homoglyph').checked = appState.settings.homoglyphGuard;
  document.getElementById('toggle-undo-buffer').checked = appState.settings.undoBuffer;
  document.getElementById('input-cooloff-sats').value = appState.settings.cooloffThresholdSat;
  document.getElementById('pill-send-guard').textContent =
    appState.settings.homoglyphGuard && appState.settings.undoBuffer ? 'Active' : 'Partial';
  const coldValid = isValidOnchainAddressForNetwork(appState.settings.coldAddress, appState.network);
  document.getElementById('pill-cold-sweep').textContent = coldValid ? 'Armed' : 'Set Address';
  document.getElementById('pill-cold-sweep').className = `pill-status ${coldValid ? 'ok' : 'warn'}`;

  // 5. Network / Settings View
  document.getElementById('mode-pill').textContent = `Live ${snap.network} WASM`;
  document.getElementById('settings-ark-server').textContent = appState.settings.customServer || snap.preset.serverAddress;
  document.getElementById('settings-esplora').textContent = appState.settings.customEsplora || snap.preset.esploraAddress;
  document.getElementById('settings-ark-addr').textContent = snap.arkAddress || '—';
  document.getElementById('settings-l1-addr').textContent = snap.onchainAddress || '—';
  document.getElementById('settings-mailbox').textContent = snap.debugInfo?.mailboxId || '—';
  const priceEl = document.getElementById('settings-price-feed');
  if (priceEl) priceEl.textContent = formatPriceFeedSummary();
  const pwaEl = document.getElementById('settings-pwa-status');
  if (pwaEl) pwaEl.textContent = appState.pwaStatus;
  const fiatSel = document.getElementById('select-fiat-currency');
  if (fiatSel) fiatSel.value = appState.settings.fiatCurrency || 'USD';
  const wtSettingsInput = document.getElementById('input-watchtower-url');
  if (document.activeElement !== wtSettingsInput) wtSettingsInput.value = appState.settings.watchtowerUrl;
  const customArkEl = document.getElementById('input-custom-ark');
  if (customArkEl && document.activeElement !== customArkEl) customArkEl.value = appState.settings.customServer || '';
  const customEspEl = document.getElementById('input-custom-esplora');
  if (customEspEl && document.activeElement !== customEspEl) customEspEl.value = appState.settings.customEsplora || '';
  const alertUrlEl = document.getElementById('input-alert-webhook');
  if (alertUrlEl && document.activeElement !== alertUrlEl) alertUrlEl.value = appState.settings.alertWebhookUrl || '';
  const alertFmtEl = document.getElementById('select-alert-format');
  if (alertFmtEl) alertFmtEl.value = appState.settings.alertFormat || 'auto';

  renderBiometricAndAlertsUi();
  renderContacts();
  renderCoins();
}

function renderBiometricAndAlertsUi() {
  const pill = document.getElementById('biometric-status-pill');
  const enrollInput = document.getElementById('biometric-enroll-pass');
  const enableBtn = document.getElementById('btn-enable-biometric');
  const disableBtn = document.getElementById('btn-disable-biometric');
  const helper = document.getElementById('biometric-helper-text');
  const supported = isPasskeySupported();

  if (pill) {
    if (!supported) {
      pill.textContent = 'Unsupported';
      pill.className = 'pill-status warn';
    } else if (appState.biometricEnrolled) {
      pill.textContent = 'Face ID / Passkey On';
      pill.className = 'pill-status ok';
    } else {
      pill.textContent = 'Off';
      pill.className = 'pill-status warn';
    }
  }
  if (enableBtn) {
    enableBtn.disabled = !supported;
    enableBtn.style.display = appState.biometricEnrolled ? 'none' : 'inline-flex';
  }
  if (enrollInput) {
    enrollInput.disabled = !supported;
    enrollInput.style.display = appState.biometricEnrolled ? 'none' : 'block';
  }
  if (disableBtn) {
    disableBtn.style.display = appState.biometricEnrolled ? 'inline-flex' : 'none';
  }
  if (helper) {
    if (!supported) {
      helper.textContent = 'WebAuthn Passkey PRF requires a secure HTTPS browser with platform biometrics. Your passphrase unlock remains active.';
    } else if (appState.biometricEnrolled) {
      helper.textContent = 'Biometric unlock is armed on this device (AES-256-GCM wrapped via WebAuthn PRF). Passphrase remains your universal backup.';
    } else {
      helper.textContent = 'Wraps your local passphrase using hardware-backed WebAuthn PRF + AES-256-GCM. Passphrase always stays your universal backup.';
    }
  }

  const notifBtn = document.getElementById('btn-enable-browser-notifs');
  if (notifBtn) {
    if (typeof Notification === 'undefined') {
      notifBtn.textContent = 'Device Notifications Unavailable';
      notifBtn.disabled = true;
    } else if (Notification.permission === 'granted') {
      notifBtn.textContent = 'Device Notifications Enabled';
      notifBtn.disabled = false;
    } else if (Notification.permission === 'denied') {
      notifBtn.textContent = 'Notifications Blocked in Browser';
      notifBtn.disabled = true;
    } else {
      notifBtn.textContent = 'Enable Device Notifications';
      notifBtn.disabled = false;
    }
  }
}

async function showLocalDeviceNotification(title, body) {
  if (typeof Notification === 'undefined' || Notification.permission !== 'granted') return;
  try {
    const reg = await navigator.serviceWorker?.getRegistration();
    if (reg && typeof reg.showNotification === 'function') {
      await reg.showNotification(title, {
        body,
        icon: './apple-touch-icon.png',
        badge: './favicon.svg',
        tag: 'keel-zero-loss-alert',
      });
      return;
    }
    new Notification(title, { body, icon: './apple-touch-icon.png' });
  } catch {
    // Non-fatal if OS/browser suppresses background notifications
  }
}

function maybeSendBrowserExpiryNotification() {
  if (!appState.snapshot || typeof Notification === 'undefined' || Notification.permission !== 'granted') return;
  const tip = appState.snapshot.tipHeight || 0;
  if (tip <= 0) return;
  const expiringSoon = (appState.snapshot.vtxos || []).filter(
    (v) => v.state?.type === 'spendable' && v.expiryHeight - tip <= 288
  );
  if (expiringSoon.length === 0) return;
  const minLeft = Math.min(...expiringSoon.map((v) => Math.max(0, v.expiryHeight - tip)));
  const key = `${expiringSoon.length}:${Math.floor(minLeft / 12)}`;
  if (appState.lastExpiryNotifKey === key) return;
  appState.lastExpiryNotifKey = key;
  showLocalDeviceNotification(
    'Keel VTXO Refresh Reminder',
    `${expiringSoon.length} VTXO(s) expire in ~${minLeft} blocks. Open Keel to refresh cooperatively or let your Watchtower handle exit.`
  );
}

/** Render Encrypted Contact Book in Vault Settings and 1-tap chips in Send modal (v1.1) */
function renderContacts() {
  const listEl = document.getElementById('contacts-list');
  const pillEl = document.getElementById('contacts-count-pill');
  const sendBar = document.getElementById('send-contacts-bar');
  const contacts = appState.contacts || [];

  if (pillEl) pillEl.textContent = `${contacts.length} Saved`;

  if (listEl) {
    if (contacts.length === 0) {
      listEl.innerHTML = `<div style="font-size:12.5px;color:var(--ink-muted);padding:6px 2px;">No saved contacts yet. Add trusted Ark or Lightning addresses above to send in 1 tap and enable look-alike spoof warnings.</div>`;
    } else {
      listEl.innerHTML = contacts
        .map(
          (c) => `
          <div class="contact-row">
            <div class="contact-row-info">
              <div class="contact-row-name">${escapeHtml(c.name)}</div>
              <div class="contact-row-addr">${escapeHtml(c.address)}</div>
            </div>
            <div class="button-group" style="flex-shrink:0;">
              <button class="btn btn-secondary btn-sm" data-send-contact="${escapeHtml(c.id)}" type="button">Send</button>
              <button class="btn btn-ghost btn-sm" data-del-contact="${escapeHtml(c.id)}" type="button" style="color:var(--danger-red);">Remove</button>
            </div>
          </div>`
        )
        .join('');

      listEl.querySelectorAll('[data-send-contact]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const contact = appState.contacts.find((x) => x.id === btn.dataset.sendContact);
          if (!contact) return;
          document.getElementById('send-dest').value = contact.address;
          openModal('modal-send');
          evaluateSendForm();
        });
      });

      listEl.querySelectorAll('[data-del-contact]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          appState.contacts = appState.contacts.filter((x) => x.id !== btn.dataset.delContact);
          await saveEncryptedContacts(appState.contacts, appState.sessionAesKey);
          renderContacts();
          showToast('Contact removed from encrypted vault.');
        });
      });
    }
  }

  if (sendBar) {
    if (contacts.length === 0) {
      sendBar.style.display = 'none';
      sendBar.innerHTML = '';
    } else {
      sendBar.style.display = 'flex';
      sendBar.innerHTML = contacts
        .slice(0, 8)
        .map(
          (c) => `<button class="chip" data-pick-contact="${escapeHtml(c.id)}" type="button">@ ${escapeHtml(c.name)}</button>`
        )
        .join('');
      sendBar.querySelectorAll('[data-pick-contact]').forEach((chip) => {
        chip.addEventListener('click', () => {
          const contact = appState.contacts.find((x) => x.id === chip.dataset.pickContact);
          if (!contact) return;
          document.getElementById('send-dest').value = contact.address;
          appState.scannedQrAmountSats = null;
          evaluateSendForm();
        });
      });
    }
  }
}

function renderCoins() {
  renderVtxoTreeSvg();
  const snap = appState.snapshot;
  if (!snap) return;

  const vtxos = (snap.vtxos || []).filter((v) => v.state?.type !== 'spent');
  const tip = snap.tipHeight || 0;
  const onchainBal = snap.onchainBalance?.totalSats || 0;

  document.getElementById('vtxo-summary-sub').textContent =
    `${vtxos.length} active ${vtxos.length === 1 ? 'VTXO' : 'VTXOs'} + BDK L1 Exit Reserve (${onchainBal.toLocaleString('en-US')} sats)`;

  const list = document.getElementById('vtxo-list');
  const rows = vtxos
    .map((v) => {
      const blocksLeft = tip > 0 ? Math.max(0, v.expiryHeight - tip) : 0;
      const daysLeft = blocksLeft / BARK_CONSTANTS.BLOCKS_PER_DAY;
      const isSel = v.id === appState.selectedVtxoId;
      const safeId = escapeHtml(v.id);
      return `
        <div class="vtxo-row ${isSel ? 'selected' : ''}" data-select-vtxo="${safeId}">
          <div>
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              <strong>${escapeHtml(formatAmount(v.amountSats, 'sats'))}</strong>
              <span class="rail-tag ark">${escapeHtml(v.kind)}</span>
              <span class="rail-tag safe">${escapeHtml(v.state?.type || 'spendable')}</span>
            </div>
            <div class="mono" style="color:var(--ink-muted);margin-top:3px;">${escapeHtml(v.id.slice(0, 26))}... · Depth ${Number(v.exitDepth) || 0} · ${Number(v.exitTxWeightWu) || 0} WU</div>
          </div>
          <div class="meter-block">
            <div class="meter-labels">
              <span>Expires #${(Number(v.expiryHeight) || 0).toLocaleString('en-US')}</span>
              <span class="pill-status ok">${tip > 0 ? `${daysLeft.toFixed(1)}d left` : 'Active'}</span>
            </div>
            <div class="meter-track"><div class="meter-fill" style="width:${Math.min(100, Math.max(6, (blocksLeft / 4032) * 100))}%;"></div></div>
          </div>
          <button class="btn btn-secondary btn-sm" data-refresh-one="${safeId}" type="button">Refresh</button>
        </div>
      `;
    })
    .join('');

  const reserveRow = `
    <div class="vtxo-row" style="border-style:dashed;">
      <div>
        <div style="display:flex;align-items:center;gap:8px;">
          <strong>${onchainBal.toLocaleString('en-US')} sats</strong>
          <span class="rail-tag safe">Real BDK Taproot L1 Exit Reserve</span>
        </div>
        <div class="mono" style="color:var(--ink-muted);margin-top:3px;word-break:break-all;">${escapeHtml(snap.onchainAddress || '—')}</div>
      </div>
      <div style="font-size:12.5px;color:var(--ink-secondary);">Funds P2A CPFP emergency exit fee bumps or boards into Ark</div>
      <span class="pill-status ok">L1 Sovereign</span>
    </div>
  `;

  list.innerHTML = rows + reserveRow;

  list.querySelectorAll('[data-select-vtxo]').forEach((row) => {
    row.addEventListener('click', (e) => {
      if (e.target.closest('button')) return;
      appState.selectedVtxoId = row.dataset.selectVtxo;
      renderCoins();
    });
  });
  list.querySelectorAll('[data-refresh-one]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        showToast('Scheduling delegated Bark refresh...');
        await session.refreshVtxos([btn.dataset.refreshOne]);
        await refreshSnapshotAndWatchtower();
        showToast('Delegated refresh submitted!');
      } catch (err) {
        showToast(`Refresh failed: ${err.message}`);
      }
    });
  });
}

function openReceiptModal(movId) {
  const m = (appState.snapshot?.movements || []).find((x) => x.id === movId);
  if (!m) return;
  const delta = m.effectiveBalanceSats || m.intendedBalanceSats || 0;
  document.getElementById('receipt-body').innerHTML = `
    <div style="display:flex;flex-direction:column;gap:10px;font-size:13px;">
      <div style="padding:14px;border-radius:14px;background:var(--bg-canvas);border:1px solid var(--border-hairline);text-align:center;">
        <div style="color:var(--ink-secondary);">${escapeHtml(m.subsystemName)} (${escapeHtml(m.subsystemKind)})</div>
        <div style="font-size:24px;font-weight:750;font-variant-numeric:tabular-nums;margin-top:2px;">${escapeHtml(formatAmount(Math.abs(delta), 'sats'))}</div>
      </div>
      <div style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border-hairline);"><span style="color:var(--ink-secondary);">Movement ID</span><span class="mono">#${Number(m.id)}</span></div>
      <div style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border-hairline);"><span style="color:var(--ink-secondary);">Status</span><strong>${escapeHtml(m.status)}</strong></div>
      <div style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border-hairline);"><span style="color:var(--ink-secondary);">Offchain Fee</span><span class="mono">${(m.offchainFeeSats || 0).toLocaleString('en-US')} sats</span></div>
      ${m.paymentHash ? `<div style="display:flex;justify-content:space-between;gap:8px;padding:6px 0;border-bottom:1px solid var(--border-hairline);"><span style="color:var(--ink-secondary);">Payment Hash</span><span class="mono" style="word-break:break-all;text-align:right;">${escapeHtml(m.paymentHash)}</span></div>` : ''}
      <div style="display:flex;justify-content:space-between;padding:6px 0;"><span style="color:var(--ink-secondary);">Created</span><span>${escapeHtml(m.createdAt)}</span></div>
    </div>
  `;
  openModal('modal-receipt');
}

/** Sync encrypted local Exit Guardian + optional 24/7 Remote Watchtower (F-01, F-02) */
async function syncWatchtower(encryptedCapsule = null) {
  if (!appState.snapshot) return;
  let bundle = null;
  try {
    bundle = await session.buildPresignedWatchtowerBundle();
    await saveLocalExitSnapshot(bundle, appState.sessionAesKey);
    appState.watchtowerStatus.localGuardReady = true;
    appState.watchtowerStatus.localVtxosCached = bundle.vtxos?.length || 0;
  } catch (err) {
    console.warn('Local encrypted exit snapshot warning:', err);
  }

  const targetUrl = (appState.settings.watchtowerUrl || '').trim();
  if (!targetUrl || !appState.watchtowerVaultId) {
    appState.watchtowerStatus = { ...appState.watchtowerStatus, mode: 'local', online: false };
    renderAll();
    return;
  }

  try {
    watchtower.setBaseUrl(targetUrl);
    await watchtower.health();
    if (!bundle) bundle = await session.buildPresignedWatchtowerBundle();
    const res = await watchtower.syncVault(appState.watchtowerVaultId, {
      network: bundle.network,
      esploraAddress: bundle.esploraAddress,
      mailboxId: bundle.mailboxId,
      tipHeight: bundle.tipHeight,
      vtxos: bundle.vtxos,
      remainingExits: bundle.remainingExits,
      presignedExits: bundle.presignedExits,
      triggerLeadBlocks: bundle.network === 'Bitcoin' ? 144 : 18,
      alertWebhookUrl: appState.settings.alertWebhookUrl || '',
      alertFormat: appState.settings.alertFormat || 'auto',
      ...(encryptedCapsule ? { encryptedCapsule } : {}),
    });
    appState.watchtowerStatus = {
      ...appState.watchtowerStatus,
      mode: 'remote',
      online: true,
      armedVtxos: res.armedVtxos,
      presignedWaves: res.presignedWaves,
      hasEncryptedCapsule: res.hasEncryptedCapsule,
      alertWebhookConfigured: Boolean(res.alertWebhookConfigured),
      lastSyncedAt: res.lastSyncedAt,
    };
  } catch {
    appState.watchtowerStatus = {
      ...appState.watchtowerStatus,
      mode: isStaticGithubPages && targetUrl === '/watchtower-api' ? 'local' : 'remote-error',
      online: false,
    };
  }
  maybeSendBrowserExpiryNotification();
  renderAll();
}

async function refreshSnapshotAndWatchtower() {
  appState.snapshot = await session.sync();
  if (!appState.selectedVtxoId && appState.snapshot?.vtxos?.length) {
    appState.selectedVtxoId = appState.snapshot.vtxos[0].id;
  }
  renderAll();
  await syncWatchtower();
}

/** Open real wallet after Create / Unlock / Restore — discards mnemonic immediately after open (F-02) */
async function openLiveSession({ mnemonic, watchtowerSecret, network, seedVerified = false, capsuleExported = false, settings = {} }) {
  const gateStatus = document.getElementById('gate-status');
  gateStatus.textContent = `Initializing @secondts/bark WebAssembly on ${network}...`;

  appState.network = network;
  appState.seedVerified = seedVerified;
  appState.capsuleExported = capsuleExported;
  appState.biometricEnrolled = await hasPasskeyRecord();
  appState.settings = {
    ...appState.settings,
    ...settings,
    cachedOnchainAddresses: { ...(appState.settings.cachedOnchainAddresses || {}), ...(settings.cachedOnchainAddresses || {}) },
  };
  // R2-06 / v1.1: Deterministic non-extractable HKDF key for local exit snapshots & encrypted Contact Book
  appState.sessionAesKey = await deriveLocalExitAesKey(watchtowerSecret);
  appState.contacts = await getEncryptedContacts(appState.sessionAesKey);
  if (appState.settings.fiatCurrency && SUPPORTED_FIAT_CURRENCIES[appState.settings.fiatCurrency]) {
    localStorage.setItem('keel_fiat_currency', appState.settings.fiatCurrency);
  }

  // F-01 / R2-02: Validate Watchtower URL strictly before setting & use random 256-bit bearer secret
  try {
    watchtower.setBaseUrl(appState.settings.watchtowerUrl);
  } catch {
    appState.settings.watchtowerUrl = '';
    watchtower.setBaseUrl('');
  }
  watchtower.setAuthToken(watchtowerSecret);
  appState.watchtowerVaultId = await deriveVaultIdFromSecret(watchtowerSecret);

  // R2-01 / v1.1: Reuse persisted BDK on-chain address & apply optional validated custom Ark/Esplora endpoints
  const savedOnchainAddress = appState.settings.cachedOnchainAddresses?.[network] || '';
  let customServer = null;
  let customEsplora = null;
  try {
    customServer = validateRemoteServiceUrl(appState.settings.customServer, 'Ark Server') || null;
    customEsplora = validateRemoteServiceUrl(appState.settings.customEsplora, 'Esplora API') || null;
  } catch {
    customServer = null;
    customEsplora = null;
  }

  appState.snapshot = await session.open({
    network,
    mnemonic,
    autoRefreshStrategy: 'delegated',
    savedOnchainAddress,
    customServer,
    customEsplora,
  });

  if (appState.snapshot?.onchainAddress && appState.snapshot.onchainAddress !== savedOnchainAddress) {
    appState.settings.cachedOnchainAddresses = {
      ...(appState.settings.cachedOnchainAddresses || {}),
      [network]: appState.snapshot.onchainAddress,
    };
    await updateVaultMeta({ settings: appState.settings });
  }

  appState.unlocked = true;
  resetIdleAutoLock();

  // Populate the entire dashboard BEFORE lifting the Vault Gate so 0 sats never flashes on screen
  renderAll();
  if (document.activeElement && typeof document.activeElement.blur === 'function') {
    document.activeElement.blur();
  }
  window.scrollTo(0, 0);
  document.getElementById('vault-gate').classList.remove('open');
  syncModalBodyLock();
  gateStatus.textContent = '';

  // Sync Watchtower smoothly in the background without blocking or janking the initial dashboard reveal
  syncWatchtower().catch(() => {});
  if (session._pendingInitialSync) {
    session._pendingInitialSync
      .then((freshSnap) => {
        if (freshSnap && appState.unlocked) {
          appState.snapshot = freshSnap;
          renderAll();
          syncWatchtower().catch(() => {});
        }
      })
      .catch(() => {});
  }

  clearInterval(autoSyncTimer);
  autoSyncTimer = setInterval(async () => {
    if (!appState.unlocked) return;
    try {
      appState.snapshot = await session.getSnapshot();
      renderAll();
    } catch {
      // ignore transient poll errors
    }
  }, 20000);

  showToast(`Keel connected live on Bitcoin ${network}!`);
}

/** Real BIP-321 Scannable QR Receive (strict satoshi & fiat parsing — F-05, v1.3) */
async function refreshReceiveQr() {
  const qrBox = document.getElementById('recv-qr-svg');
  const uriEl = document.getElementById('recv-uri-text');
  const rawAmt = document.getElementById('recv-amount').value;
  syncAmountUnitUi('recv');
  const amountSat = parseModalAmountSats('recv', rawAmt, { allowZero: true });
  updateModalAmountEquiv('recv', amountSat, rawAmt);
  if (amountSat === null) {
    uriEl.textContent = '';
    const { code } = getActiveFiatContext();
    const errMsg =
      appState.recvAmountUnit === 'fiat'
        ? `Enter a valid ${code} amount (e.g. 15.00).`
        : 'Enter a valid whole satoshi integer.';
    qrBox.innerHTML = `<span style="font-size:12px;color:#b91c1c;padding:8px;text-align:center;">${escapeHtml(errMsg)}</span>`;
    return;
  }

  qrBox.innerHTML = '<span style="font-size:12px;color:#5f5950;">Generating real BIP-321 URI...</span>';
  try {
    const data = await session.createUnifiedReceive(amountSat);
    appState.lastReceiveData = data;
    uriEl.textContent = data.uri;
    const svg = await QRCode.toString(data.uri, {
      type: 'svg',
      width: 196,
      margin: 1,
      color: { dark: '#171512', light: '#FFFFFF' },
    });
    qrBox.innerHTML = svg;
  } catch (err) {
    uriEl.textContent = appState.snapshot?.arkAddress || '';
    qrBox.innerHTML = `<span style="font-size:12px;color:#b91c1c;padding:8px;text-align:center;">${escapeHtml(err.message)}</span>`;
  }
}

/**
 * Real Send evaluation (Hardened for F-03, F-05 & v1.3 fiat entry):
 * - Monotonic sendEvalSeq discards stale async results
 * - Strict integer satoshi or validated fiat-to-satoshi parsing (rejects "1e6", >21M BTC)
 * - Freezes immutable verifiedSendIntent tuple used by executeSendPayment()
 */
async function evaluateSendForm() {
  const mySeq = ++sendEvalSeq;
  const dest = document.getElementById('send-dest').value;
  const amtInput = document.getElementById('send-amount');
  const unitToggleBtn = document.getElementById('btn-send-unit-toggle');
  const fb = document.getElementById('send-safety-feedback');
  const btn = document.getElementById('btn-confirm-send');
  const btnLabel = document.getElementById('send-btn-label');

  syncAmountUnitUi('send');
  const previewAmtStr = amtInput.value.trim();
  const previewSats = previewAmtStr ? parseModalAmountSats('send', previewAmtStr) : 0;
  updateModalAmountEquiv('send', previewSats, previewAmtStr);

  const sendAllBtn = document.getElementById('btn-send-all');
  const spendableHint = document.getElementById('send-spendable-hint');
  const currentSpendable = getAvailableSendableSats();
  const reservedPending = getReservedPendingSats();
  if (spendableHint) {
    spendableHint.textContent =
      reservedPending > 0
        ? `Available: ${currentSpendable.toLocaleString('en-US')} sats (${reservedPending.toLocaleString('en-US')} reserved)`
        : `Available: ${currentSpendable.toLocaleString('en-US')} sats`;
  }

  appState.verifiedSendIntent = null;
  btn.disabled = true;

  if (!dest.trim()) {
    amtInput.readOnly = false;
    if (sendAllBtn) sendAllBtn.disabled = false;
    if (unitToggleBtn) unitToggleBtn.disabled = false;
    fb.innerHTML = '';
    document.getElementById('send-rail-label').textContent = 'Waiting for address';
    document.getElementById('send-fee-label').textContent = '—';
    btnLabel.textContent = 'Enter destination & amount';
    return;
  }

  // 1. Homoglyph & invisible character shield FIRST
  const safety = scanDestinationSafety(dest);
  if (!safety.safe && appState.settings.homoglyphGuard) {
    fb.innerHTML = safety.warnings
      .map((w) => `<div class="callout danger"><strong>Blocked: ${escapeHtml(w.title)}</strong><span>${escapeHtml(w.detail)}</span></div>`)
      .join('');
    document.getElementById('send-rail-label').textContent = 'Blocked';
    document.getElementById('send-fee-label').textContent = '—';
    btnLabel.textContent = 'Blocked by Spoof Shield';
    return;
  }

  // 2. Enforce strict BIP-21 / BIP-321 / lightning: URI checks on pasted AND scanned inputs (R5-02)
  let uriParsed = null;
  if (/^(bitcoin|lightning):/i.test(dest.trim())) {
    try {
      uriParsed = parseScannedPaymentPayload(dest);
    } catch (uriErr) {
      fb.innerHTML = `<div class="callout danger"><strong>Blocked: Invalid Payment URI</strong><span>${escapeHtml(uriErr.message || 'Malformed payment URI.')}</span></div>`;
      document.getElementById('send-rail-label').textContent = 'Blocked';
      document.getElementById('send-fee-label').textContent = '—';
      btnLabel.textContent = 'Blocked Payment URI';
      return;
    }
  }
  const effectiveDest = uriParsed ? uriParsed.destination : dest.trim();
  const uriQueryAmt = uriParsed?.amountSats || appState.scannedQrAmountSats;

  // 3. Parse via Bark WASM
  try {
    const parsed = await session.parsePayment(effectiveDest);
    if (mySeq !== sendEvalSeq) return; // drop stale async resolution (F-03)

    const option = parsed.defaultOption || parsed.options?.find((o) => !o.errors || o.errors.length === 0) || parsed.options?.[0];
    const hasFixedInvoiceAmt = Number.isSafeInteger(parsed.amountSats) && parsed.amountSats > 0;
    if (hasFixedInvoiceAmt) {
      // Lock fixed-amount invoices to exact sats mode to eliminate fiat rounding ambiguity
      appState.sendAmountUnit = 'sats';
      syncAmountUnitUi('send');
      if (unitToggleBtn) unitToggleBtn.disabled = true;
      // R2-03 & R5-02: Detect BIP-321 ?amount= mismatch against embedded invoice amount for both pasted & scanned URIs
      if (uriQueryAmt && uriQueryAmt !== parsed.amountSats) {
        amtInput.value = String(parsed.amountSats);
        amtInput.readOnly = true;
        if (sendAllBtn) sendAllBtn.disabled = true;
        updateModalAmountEquiv('send', parsed.amountSats, String(parsed.amountSats));
        fb.innerHTML = `<div class="callout danger"><strong>Conflicting Payment Amounts Blocked</strong><span>Payment URI query requested ${uriQueryAmt.toLocaleString('en-US')} sats, but the embedded invoice specifies ${parsed.amountSats.toLocaleString('en-US')} sats. Verify directly with the recipient.</span></div>`;
        document.getElementById('send-rail-label').textContent = 'Conflict';
        document.getElementById('send-fee-label').textContent = '—';
        btnLabel.textContent = 'Amount Conflict Blocked';
        return;
      }
      amtInput.value = String(parsed.amountSats);
      amtInput.readOnly = true;
      if (sendAllBtn) sendAllBtn.disabled = true;
    } else {
      amtInput.readOnly = false;
      if (sendAllBtn) sendAllBtn.disabled = false;
      if (unitToggleBtn) unitToggleBtn.disabled = false;
      if (uriParsed?.amountSats && !amtInput.value.trim()) {
        appState.sendAmountUnit = 'sats';
        syncAmountUnitUi('send');
        amtInput.value = String(uriParsed.amountSats);
      }
    }

    const rawAmtStr = amtInput.value.trim();
    const parsedInputAmt = hasFixedInvoiceAmt
      ? parsed.amountSats
      : rawAmtStr
        ? parseModalAmountSats('send', rawAmtStr)
        : null;
    updateModalAmountEquiv('send', rawAmtStr ? parsedInputAmt : 0, rawAmtStr);
    const methodType = option?.method?.type || 'unknown';
    document.getElementById('send-rail-label').textContent = methodType.toUpperCase();

    if (!option || (option.errors && option.errors.length > 0)) {
      const errText = option?.errors?.map((e) => e.type || JSON.stringify(e)).join(', ') || 'No payable method found';
      fb.innerHTML = `<div class="callout warn"><strong>Payment Check</strong><span>${escapeHtml(errText)}</span></div>`;
      btnLabel.textContent = 'Destination not payable on this network';
      return;
    }

    if (rawAmtStr && parsedInputAmt === null) {
      const { code } = getActiveFiatContext();
      const detail =
        appState.sendAmountUnit === 'fiat'
          ? `Enter a valid positive ${code} amount (no scientific notation or negative numbers).`
          : 'Enter a positive whole integer (no decimals or scientific notation).';
      fb.innerHTML = `<div class="callout danger"><strong>Invalid Payment Amount</strong><span>${escapeHtml(detail)}</span></div>`;
      btnLabel.textContent = 'Invalid amount';
      return;
    }

    const contactCheck = matchSavedContacts(effectiveDest, appState.contacts);
    if (contactCheck.match) {
      fb.innerHTML = `<div class="callout safe"><strong>Trusted Contact: ${escapeHtml(contactCheck.match.name)}</strong><span>Verified ${escapeHtml(methodType.toUpperCase())} destination on ${escapeHtml(appState.network)}.</span></div>`;
    } else if (contactCheck.lookalike) {
      fb.innerHTML = `<div class="callout warn"><strong>Look-Alike Contact Warning</strong><span>This address closely resembles your saved contact <strong>${escapeHtml(contactCheck.lookalike.name)}</strong> (${escapeHtml(contactCheck.lookalike.address)}). Double-check every character before sending.</span></div>`;
    } else {
      fb.innerHTML = `<div class="callout safe"><strong>Verified by Spoof Shield &amp; Bark WASM</strong><span>Valid ${escapeHtml(methodType.toUpperCase())} destination on ${escapeHtml(appState.network)}.</span></div>`;
    }

    let estFee = 0;
    if (parsedInputAmt && parsedInputAmt > 0) {
      try {
        const feeEst = await session.estimateFee(option.method, parsedInputAmt);
        if (mySeq !== sendEvalSeq) return; // drop stale async resolution (F-03)
        estFee = feeEst.feeSats || 0;
        document.getElementById('send-fee-label').textContent = `${estFee.toLocaleString('en-US')} sats`;
      } catch {
        if (mySeq !== sendEvalSeq) return;
        document.getElementById('send-fee-label').textContent = methodType === 'ark' ? '0 sats' : 'Calculated on send';
      }
    } else {
      document.getElementById('send-fee-label').textContent = 'Enter amount';
    }

    const spendable = getAvailableSendableSats();
    const pendingReserved = getReservedPendingSats();
    const insufficient = Boolean(parsedInputAmt && parsedInputAmt + estFee > spendable);
    if (insufficient) {
      const reservedNote =
        pendingReserved > 0
          ? ` (${pendingReserved.toLocaleString('en-US')} sats reserved by pending sends)`
          : ' (your BDK L1 Exit Reserve stays protected)';
      fb.innerHTML += `<div class="callout danger" style="margin-top:6px;"><strong>Insufficient Spendable Ark Balance</strong><span>Available: ${spendable.toLocaleString('en-US')} sats${reservedNote}.</span></div>`;
    }

    const canSend = Boolean(parsedInputAmt && parsedInputAmt > 0 && !insufficient);
    if (!canSend) {
      btnLabel.textContent = 'Enter valid amount';
      return;
    }

    const needsHold = parsedInputAmt >= appState.settings.cooloffThresholdSat;
    // Freeze exact validated intent so click-time DOM edits cannot bypass guardrails (F-03)
    appState.verifiedSendIntent = Object.freeze({
      destination: effectiveDest,
      method: option.method,
      methodType,
      amountSat: parsedInputAmt,
      feeSat: estFee,
      needsHold,
    });

    btn.disabled = false;
    btn.dataset.needsHold = needsHold ? '1' : '0';
    btnLabel.textContent = needsHold
      ? `Hold to Confirm Large Send (${parsedInputAmt.toLocaleString('en-US')} sats)`
      : `Send ${parsedInputAmt.toLocaleString('en-US')} sats via ${methodType.toUpperCase()}`;
  } catch (err) {
    if (mySeq !== sendEvalSeq) return;
    fb.innerHTML = `<div class="callout warn"><strong>Unrecognized Payment Request</strong><span>${escapeHtml(err.message || 'Paste a valid Signet/Mainnet Ark, Lightning, or Bitcoin address.')}</span></div>`;
    document.getElementById('send-rail-label').textContent = 'Invalid';
    document.getElementById('send-fee-label').textContent = '—';
    btnLabel.textContent = 'Enter valid destination';
  }
}

function executeSendPayment() {
  const intent = appState.verifiedSendIntent;
  if (!intent || intent.amountSat <= 0) return;

  const reservedSats = intent.amountSat + (intent.feeSat || 0);
  if (reservedSats > getAvailableSendableSats()) {
    showToast('Insufficient available balance (pending payments are still reserved).');
    evaluateSendForm();
    return;
  }

  const comment = document.getElementById('send-note').value.trim();
  appState.verifiedSendIntent = null;
  document.getElementById('btn-confirm-send').disabled = true;

  closeModal('modal-send');
  document.getElementById('send-dest').value = '';
  document.getElementById('send-amount').value = '';
  document.getElementById('send-note').value = '';
  document.getElementById('send-hold-progress').style.width = '0%';

  const broadcastNow = async () => {
    if (!appState.unlocked) return;
    inFlightBroadcastSats += reservedSats;
    try {
      showToast(`Broadcasting ${intent.amountSat.toLocaleString('en-US')} sats via ${intent.methodType.toUpperCase()}...`);
      await session.sendPayment({ method: intent.method, amountSats: intent.amountSat, comment });
      await refreshSnapshotAndWatchtower();
      showToast(`Sent ${intent.amountSat.toLocaleString('en-US')} sats cleanly!`);
    } catch (err) {
      showToast(`Payment error: ${err.message}`);
    } finally {
      inFlightBroadcastSats = Math.max(0, inFlightBroadcastSats - reservedSats);
    }
  };

  if (appState.settings.undoBuffer) {
    const timer = setTimeout(() => {
      pendingUndoTimers.delete(timer);
      broadcastNow();
    }, 5000);
    pendingUndoTimers.set(timer, reservedSats);
    showToast(`Sending ${intent.amountSat.toLocaleString('en-US')} sats in 5s...`, {
      durationMs: 5000,
      undoAction: () => {
        clearTimeout(timer);
        pendingUndoTimers.delete(timer);
        showToast('Payment recalled before broadcast! Zero sats left your wallet.');
      },
    });
  } else {
    broadcastNow();
  }
}

/** Seed Checkup — decrypts phrase strictly on demand inside modal (F-02) */
function renderDecryptedSeed(words) {
  transientSeedWords = words;
  document.getElementById('seed-unlock-row').style.display = 'none';
  document.getElementById('seed-unlock-error').textContent = '';
  const grid = document.getElementById('seed-grid');
  grid.style.display = 'grid';
  grid.classList.add('blurred');
  grid.innerHTML = words
    .map((w, i) => `<div class="seed-word"><span class="seed-idx">${i + 1}.</span><span class="seed-text">${escapeHtml(w)}</span></div>`)
    .join('');
  document.getElementById('seed-actions-row').style.display = 'flex';
  document.getElementById('btn-toggle-seed').textContent = 'Reveal Words';
}

function startSeedQuiz() {
  if (!transientSeedWords || transientSeedWords.length < 12) return;
  const words = transientSeedWords;
  const quizArea = document.getElementById('seed-quiz-area');
  const indices = [2, 6, 10];
  quizArea.style.display = 'flex';
  quizArea.innerHTML = `
    <div style="font-size:13px;font-weight:600;">Confirm words #3, #7, and #11 from your phrase:</div>
    <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px;">
      ${indices
        .map(
          (idx) => `
          <div class="field">
            <label>Word #${idx + 1}</label>
            <input class="input input-mono quiz-word-input" data-idx="${idx}" type="text" placeholder="word" />
          </div>`
        )
        .join('')}
    </div>
    <button class="btn btn-safe btn-sm" id="btn-submit-quiz" type="button">Verify Backup</button>
  `;
  document.getElementById('btn-submit-quiz').addEventListener('click', async () => {
    const ok = Array.from(quizArea.querySelectorAll('.quiz-word-input')).every(
      (inp) => inp.value.trim().toLowerCase() === words[Number(inp.dataset.idx)]
    );
    if (ok) {
      appState.seedVerified = true;
      await updateVaultMeta({ seedVerified: true });
      renderAll();
      closeModal('modal-seed');
      showToast('Real BIP-39 recovery phrase verified!');
    } else {
      showToast('One or more words did not match. Reveal your phrase and try again.');
    }
  });
}

function bindEvents() {
  // Vault Gate tab switcher
  document.querySelectorAll('[data-gate-tab]').forEach((tab) => {
    tab.addEventListener('click', () => {
      const which = tab.dataset.gateTab;
      document.querySelectorAll('[data-gate-tab]').forEach((t) => t.classList.toggle('active', t.dataset.gateTab === which));
      document.getElementById('gate-unlock-panel').style.display = 'none';
      document.getElementById('gate-create-panel').style.display = which === 'create' ? 'flex' : 'none';
      document.getElementById('gate-restore-panel').style.display = which === 'restore' ? 'flex' : 'none';
    });
  });

  document.getElementById('btn-switch-to-new').addEventListener('click', () => {
    document.documentElement.removeAttribute('data-vault-hint');
    document.getElementById('gate-tabs').style.display = 'grid';
    document.getElementById('gate-unlock-panel').style.display = 'none';
    document.getElementById('gate-create-panel').style.display = 'flex';
  });

  // Create New Real Wallet (clears any prior Bark/BDK IndexedDB state — R3-01)
  document.getElementById('btn-create-vault').addEventListener('click', async () => {
    if (isUnlockInProgress) return;
    const network = document.getElementById('create-network').value;
    const passEl = document.getElementById('create-passphrase');
    const pass = passEl.value;
    const status = document.getElementById('gate-status');
    const btn = document.getElementById('btn-create-vault');
    const minLen = network === 'Bitcoin' ? 10 : 6;
    if (!pass || pass.length < minLen) {
      status.textContent = `Choose a passphrase of at least ${minLen} characters for ${network}.`;
      return;
    }
    passEl.blur();
    isUnlockInProgress = true;
    btn.disabled = true;
    try {
      status.textContent = 'Generating real BIP-39 seed via Bark WebAssembly...';
      const mnemonic = await createRealMnemonic();
      await session.close();
      await clearBarkWasmDatabases();
      appState.settings.cachedOnchainAddresses = {};
      const watchtowerSecret = await saveEncryptedVault({ mnemonic, network, passphrase: pass, settings: appState.settings });
      try { localStorage.setItem('keel_has_vault', '1'); } catch { /* ignore */ }
      passEl.value = '';
      await openLiveSession({ mnemonic, watchtowerSecret, network });
    } catch (err) {
      status.textContent = `Could not create wallet: ${err.message}`;
    } finally {
      isUnlockInProgress = false;
      btn.disabled = false;
    }
  });

  // Unlock Existing Encrypted Vault via Passkey Biometrics (WebAuthn PRF — v1.2)
  document.getElementById('btn-unlock-biometric')?.addEventListener('click', async () => {
    if (isUnlockInProgress) return;
    const status = document.getElementById('gate-status');
    const bioBtn = document.getElementById('btn-unlock-biometric');
    const passBtn = document.getElementById('btn-unlock-vault');
    isUnlockInProgress = true;
    bioBtn.disabled = true;
    if (passBtn) passBtn.disabled = true;
    try {
      const rec = await getPasskeyRecord();
      if (!rec) throw new Error('No biometric passkey found on this device. Unlock with your passphrase.');
      status.textContent = 'Waiting for Face ID / biometric confirmation...';
      const unwrappedPass = await unlockWithBiometricPasskey(rec);
      status.textContent = 'Decrypting IndexedDB vault...';
      const unlocked = await unlockWithBackoff(unwrappedPass, (msg) => {
        status.textContent = msg;
      });
      await openLiveSession(unlocked);
    } catch (err) {
      status.textContent = err?.name === 'NotAllowedError'
        ? 'Biometric prompt canceled. Try again or enter your passphrase.'
        : err.message;
    } finally {
      isUnlockInProgress = false;
      bioBtn.disabled = false;
      if (passBtn) passBtn.disabled = false;
    }
  });

  // Unlock Existing Encrypted Vault (shared progressive backoff — R2-07, R3-04)
  document.getElementById('btn-unlock-vault').addEventListener('click', async () => {
    if (isUnlockInProgress) return;
    const passEl = document.getElementById('unlock-passphrase');
    const pass = passEl.value;
    const status = document.getElementById('gate-status');
    const btn = document.getElementById('btn-unlock-vault');
    const bioBtn = document.getElementById('btn-unlock-biometric');
    passEl.blur();
    isUnlockInProgress = true;
    btn.disabled = true;
    if (bioBtn) bioBtn.disabled = true;
    try {
      status.textContent = 'Decrypting IndexedDB vault...';
      const unlocked = await unlockWithBackoff(pass, (msg) => {
        status.textContent = msg;
      });
      passEl.value = '';
      await openLiveSession(unlocked);
    } catch (err) {
      status.textContent = err.message;
    } finally {
      isUnlockInProgress = false;
      btn.disabled = false;
      if (bioBtn) bioBtn.disabled = false;
    }
  });

  document.getElementById('unlock-passphrase')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      document.getElementById('btn-unlock-vault')?.click();
    }
  });

  // Restore from 12-word phrase or .keelvault / .barkvault encrypted capsule (R3-01, R3-05)
  document.getElementById('btn-restore-vault').addEventListener('click', async () => {
    if (isUnlockInProgress) return;
    const network = document.getElementById('restore-network').value;
    const fileInput = document.getElementById('restore-capsule-file');
    const passEl = document.getElementById('restore-passphrase');
    const mnemEl = document.getElementById('restore-mnemonic');
    const pass = passEl.value;
    const status = document.getElementById('gate-status');
    const btn = document.getElementById('btn-restore-vault');

    if (!pass || pass.length < 6) {
      status.textContent = 'Enter a vault/capsule passphrase (min 6 characters).';
      return;
    }
    passEl.blur();
    mnemEl.blur();
    isUnlockInProgress = true;
    btn.disabled = true;
    try {
      let mnemonic = mnemEl.value.trim();
      let restoredNetwork = network;
      let restoredWtSecret = null;

      if (fileInput.files && fileInput.files[0]) {
        const file = fileInput.files[0];
        if (file.size > MAX_CAPSULE_FILE_BYTES) {
          throw new Error('Capsule file exceeds maximum allowed size (5 MB).');
        }
        status.textContent = 'Decrypting AES-256-GCM capsule...';
        const raw = await file.text();
        const decrypted = await decryptRecoveryCapsule(JSON.parse(raw), pass);
        mnemonic = Array.isArray(decrypted.mnemonic) ? decrypted.mnemonic.join(' ') : decrypted.mnemonic;
        if (decrypted.network) restoredNetwork = decrypted.network;
        if (decrypted.watchtowerSecret) restoredWtSecret = decrypted.watchtowerSecret;
      }

      const minLen = restoredNetwork === 'Bitcoin' ? 10 : 6;
      if (pass.length < minLen) {
        throw new Error(`Mainnet vaults require at least ${minLen} characters.`);
      }

      const valid = await isValidRealMnemonic(mnemonic);
      if (!valid) throw new Error('Invalid BIP-39 recovery phrase.');

      await session.close();
      await clearBarkWasmDatabases();
      appState.settings.cachedOnchainAddresses = {};
      const watchtowerSecret = await saveEncryptedVault({
        mnemonic,
        network: restoredNetwork,
        passphrase: pass,
        watchtowerSecret: restoredWtSecret,
        seedVerified: true,
        settings: appState.settings,
      });
      try { localStorage.setItem('keel_has_vault', '1'); } catch { /* ignore */ }
      passEl.value = '';
      mnemEl.value = '';
      await openLiveSession({ mnemonic, watchtowerSecret, network: restoredNetwork, seedVerified: true });
    } catch (err) {
      status.textContent = `Restore failed: ${err.message}`;
    } finally {
      isUnlockInProgress = false;
      btn.disabled = false;
    }
  });

  // Primary Navigation
  const switchView = (viewName) => {
    document.querySelectorAll('.view-panel').forEach((p) => p.classList.toggle('active', p.id === `view-${viewName}`));
    document.querySelectorAll('[data-view]').forEach((b) => b.classList.toggle('active', b.dataset.view === viewName));
  };
  document.querySelectorAll('[data-view]').forEach((btn) => btn.addEventListener('click', () => switchView(btn.dataset.view)));
  const shieldStrip = document.getElementById('home-shield-strip');
  shieldStrip.addEventListener('click', () => switchView('safety'));
  shieldStrip.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      switchView('safety');
    }
  });

  // Units & Theme
  document.querySelectorAll('.unit-btn[data-unit]').forEach((btn) => {
    btn.addEventListener('click', () => {
      appState.unit = btn.dataset.unit;
      renderAll();
    });
  });
  document.getElementById('hero-balance').addEventListener('click', () => {
    const order = ['sats', 'btc', 'usd'];
    appState.unit = order[(order.indexOf(appState.unit) + 1) % 3];
    renderAll();
  });
  const toggleTheme = () => {
    appState.theme = appState.theme === 'dark' ? 'light' : 'dark';
    applyTheme();
  };
  document.getElementById('theme-toggle').addEventListener('click', toggleTheme);
  document.getElementById('mobile-theme-btn').addEventListener('click', toggleTheme);

  // Modal Close
  document.querySelectorAll('[data-close-modal]').forEach((btn) => {
    btn.addEventListener('click', () => closeModal(btn.dataset.closeModal));
  });
  document.querySelectorAll('.modal-backdrop').forEach((backdrop) => {
    if (backdrop.id === 'vault-gate') return;
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) closeModal(backdrop.id);
    });
  });

  // Sync & Faucet Copy
  document.getElementById('btn-sync-now').addEventListener('click', async () => {
    showToast('Syncing Ark server & Esplora...');
    try {
      await refreshSnapshotAndWatchtower();
      showToast('Wallet synced with live chain tip!');
    } catch (err) {
      showToast(`Sync error: ${err.message}`);
    }
  });
  document.getElementById('btn-copy-faucet-addr').addEventListener('click', async () => {
    const addr = appState.snapshot?.arkAddress || '';
    await navigator.clipboard?.writeText(addr).catch(() => {});
    showToast("Copied real Signet Ark address! Paste it into Second's faucet.");
  });

  // Unsinkable 3-Step Checklist actions (v1.3)
  document.getElementById('btn-dismiss-unsinkable')?.addEventListener('click', () => {
    appState.unsinkableDismissed = true;
    try { localStorage.setItem('keel_unsinkable_dismissed', '1'); } catch { /* ignore */ }
    renderUnsinkableChecklist();
  });
  document.getElementById('unsinkable-step-seed')?.addEventListener('click', () => {
    clearTransientSeedModal();
    openModal('modal-seed');
  });
  document.getElementById('unsinkable-step-capsule')?.addEventListener('click', () => {
    document.getElementById('capsule-feedback').innerHTML = '';
    openModal('modal-capsule');
  });
  document.getElementById('unsinkable-step-bio')?.addEventListener('click', () => {
    if (isPasskeySupported()) {
      switchView('connect');
      document.getElementById('security-alerts-card')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } else {
      switchView('safety');
    }
  });

  // Send Modal — synchronously invalidates verified intent on ANY input change (F-03)
  document.getElementById('btn-open-send').addEventListener('click', () => {
    openModal('modal-send');
    evaluateSendForm();
  });
  const invalidateAndDebounceSend = () => {
    appState.verifiedSendIntent = null;
    appState.scannedQrAmountSats = null;
    document.getElementById('btn-confirm-send').disabled = true;
    const rawStr = document.getElementById('send-amount').value.trim();
    updateModalAmountEquiv('send', rawStr ? parseModalAmountSats('send', rawStr) : 0, rawStr);
    clearTimeout(parseDebounce);
    parseDebounce = setTimeout(evaluateSendForm, 180);
  };
  document.getElementById('send-dest').addEventListener('input', invalidateAndDebounceSend);
  document.getElementById('send-amount').addEventListener('input', invalidateAndDebounceSend);

  document.getElementById('btn-send-unit-toggle')?.addEventListener('click', () => {
    const amtEl = document.getElementById('send-amount');
    if (amtEl.readOnly) return;
    const currentRaw = amtEl.value.trim();
    const currentSats = currentRaw ? parseModalAmountSats('send', currentRaw) : null;
    const { rate, decimals } = getActiveFiatContext();
    appState.sendAmountUnit = appState.sendAmountUnit === 'sats' ? 'fiat' : 'sats';
    syncAmountUnitUi('send');
    if (currentSats && currentSats > 0) {
      amtEl.value =
        appState.sendAmountUnit === 'fiat'
          ? formatSatsAsFiatInput(currentSats, rate, decimals)
          : String(currentSats);
    }
    invalidateAndDebounceSend();
  });

  document.getElementById('btn-send-all')?.addEventListener('click', async () => {
    const amtEl = document.getElementById('send-amount');
    const dest = document.getElementById('send-dest').value.trim();
    if (amtEl.readOnly) {
      showToast('This invoice specifies a fixed amount.');
      return;
    }

    const spendable = getAvailableSendableSats();
    if (!Number.isFinite(spendable) || spendable <= 0) {
      const reserved = getReservedPendingSats();
      showToast(
        reserved > 0
          ? `All spendable sats (${reserved.toLocaleString('en-US')} sats) are reserved by pending sends.`
          : 'No spendable Ark sats available to send.'
      );
      return;
    }

    let estFee = 0;
    if (dest && session.wallet) {
      try {
        const parsed = await session.parsePayment(dest);
        const option =
          parsed.defaultOption ||
          parsed.options?.find((o) => !o.errors || o.errors.length === 0) ||
          parsed.options?.[0];
        if (option?.method) {
          const fee1 = await session.estimateFee(option.method, spendable).catch(() => null);
          estFee = Number(fee1?.feeSats || 0);
          if (estFee > 0 && estFee < spendable) {
            // Re-estimate at (spendable - estFee) so fee-rate tiers settle cleanly
            const fee2 = await session.estimateFee(option.method, spendable - estFee).catch(() => null);
            if (fee2 && Number.isFinite(fee2.feeSats)) {
              estFee = Math.max(estFee, Number(fee2.feeSats));
            }
          }
        }
      } catch {
        // Fallback to full spendable balance if destination isn't parsed yet
      }
    }

    const maxSendable = Math.floor(spendable - estFee);
    if (maxSendable <= 0) {
      showToast(`Balance (${spendable.toLocaleString('en-US')} sats) is too low to cover the estimated fee.`);
      return;
    }

    appState.verifiedSendIntent = null;
    appState.scannedQrAmountSats = null;
    appState.sendAmountUnit = 'sats';
    syncAmountUnitUi('send');
    amtEl.value = String(maxSendable);
    showToast(
      estFee > 0
        ? `Filled max sendable: ${maxSendable.toLocaleString('en-US')} sats (est. ${estFee.toLocaleString('en-US')} sats fee)`
        : `Filled max sendable: ${maxSendable.toLocaleString('en-US')} sats`
    );
    evaluateSendForm();
  });

  // Camera & Image QR Scanner (accessible directly from Home Scan button AND inside Send modal)
  const applyScannedQrText = (rawText) => {
    try {
      const parsed = parseScannedPaymentPayload(rawText);
      const destEl = document.getElementById('send-dest');
      const amtEl = document.getElementById('send-amount');
      const noteEl = document.getElementById('send-note');
      destEl.value = parsed.destination;
      appState.scannedQrAmountSats = parsed.amountSats || null;
      if (parsed.amountSats) {
        appState.sendAmountUnit = 'sats';
        syncAmountUnitUi('send');
        amtEl.value = String(parsed.amountSats);
      }
      if (parsed.note) noteEl.value = parsed.note;
      closeModal('modal-qr-scanner');
      // If Scan was launched directly from Home, open Send modal automatically with parsed payload
      if (!document.getElementById('modal-send').classList.contains('open')) {
        openModal('modal-send');
      }
      showToast(
        parsed.amountSats
          ? `Scanned QR (${parsed.amountSats.toLocaleString('en-US')} sats)`
          : 'QR payment request scanned!'
      );
      evaluateSendForm();
    } catch (err) {
      document.getElementById('qr-scan-status').textContent = err.message;
    }
  };

  const startCameraScanner = async (facingMode, { preferExact = false } = {}) => {
    const statusEl = document.getElementById('qr-scan-status');
    const videoEl = document.getElementById('qr-video');
    statusEl.textContent = 'Starting camera...';
    let reportedError = false;
    try {
      await qrScanner.start(videoEl, {
        facingMode,
        preferExact,
        onResult: (text) => applyScannedQrText(text),
        onError: (err) => {
          reportedError = true;
          statusEl.textContent = err?.message || 'Camera unavailable. Use "Take Photo" or "Upload Image" below.';
        },
      });
      if (qrScanner.running) {
        statusEl.textContent = 'Align a Bitcoin, Ark, Lightning, or BIP-321 QR code inside the frame.';
      }
    } catch (err) {
      if (!reportedError) {
        statusEl.textContent = err?.message || 'Could not start camera. Use "Take Photo" or "Upload Image" below.';
      }
    }
  };

  const openQrScannerModal = () => {
    openModal('modal-qr-scanner');
    startCameraScanner('environment');
  };
  document.getElementById('btn-open-qr-scan').addEventListener('click', openQrScannerModal);
  document.getElementById('btn-open-scan')?.addEventListener('click', openQrScannerModal);

  document.getElementById('btn-qr-flip').addEventListener('click', () => {
    const nextFacing = qrScanner.facingMode === 'environment' ? 'user' : 'environment';
    startCameraScanner(nextFacing, { preferExact: true });
  });

  document.getElementById('btn-qr-retry')?.addEventListener('click', () => {
    startCameraScanner(qrScanner.facingMode || 'environment');
  });

  const handleQrImageSelection = async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const statusEl = document.getElementById('qr-scan-status');
    statusEl.textContent = 'Decoding QR image...';
    try {
      const text = await decodeQrFromImageFile(file);
      applyScannedQrText(text);
    } catch (err) {
      statusEl.textContent = err.message;
    }
  };

  document.getElementById('qr-file-input').addEventListener('change', handleQrImageSelection);
  document.getElementById('qr-camera-input')?.addEventListener('change', handleQrImageSelection);
  document.querySelectorAll('[data-preset]').forEach((chip) => {
    chip.addEventListener('click', () => {
      const destEl = document.getElementById('send-dest');
      const amtEl = document.getElementById('send-amount');
      appState.sendAmountUnit = 'sats';
      syncAmountUnitUi('send');
      if (chip.dataset.preset === 'spoof') {
        destEl.value = 's\u0430toshi@trustedwallet.com';
        amtEl.value = '250000';
      } else if (chip.dataset.preset === 'self-ark' && appState.snapshot?.arkAddress) {
        destEl.value = appState.snapshot.arkAddress;
        amtEl.value = '1000';
      }
      evaluateSendForm();
    });
  });

  // Hold-to-Send Button
  const sendBtn = document.getElementById('btn-confirm-send');
  const progressBar = document.getElementById('send-hold-progress');
  const startHold = () => {
    if (sendBtn.disabled || !appState.verifiedSendIntent) return;
    if (!appState.verifiedSendIntent.needsHold) {
      executeSendPayment();
      return;
    }
    holdProgressPct = 0;
    clearInterval(holdInterval);
    holdInterval = setInterval(() => {
      holdProgressPct += 6;
      progressBar.style.width = `${Math.min(100, holdProgressPct)}%`;
      if (holdProgressPct >= 100) {
        clearInterval(holdInterval);
        executeSendPayment();
      }
    }, 55);
  };
  const stopHold = () => {
    clearInterval(holdInterval);
    holdProgressPct = 0;
    progressBar.style.width = '0%';
  };
  sendBtn.addEventListener('mousedown', startHold);
  sendBtn.addEventListener('touchstart', (e) => { e.preventDefault(); startHold(); });
  window.addEventListener('mouseup', stopHold);
  window.addEventListener('touchend', stopHold);

  // Receive Modal
  document.getElementById('btn-open-receive').addEventListener('click', () => {
    openModal('modal-receive');
    refreshReceiveQr();
  });
  document.getElementById('recv-amount').addEventListener('input', () => {
    const rawAmt = document.getElementById('recv-amount').value;
    updateModalAmountEquiv('recv', parseModalAmountSats('recv', rawAmt, { allowZero: true }), rawAmt);
    clearTimeout(recvDebounce);
    recvDebounce = setTimeout(refreshReceiveQr, 350);
  });
  document.getElementById('btn-recv-unit-toggle')?.addEventListener('click', () => {
    const amtEl = document.getElementById('recv-amount');
    const currentRaw = amtEl.value.trim();
    const currentSats = currentRaw ? parseModalAmountSats('recv', currentRaw, { allowZero: true }) : null;
    const { rate, decimals } = getActiveFiatContext();
    appState.recvAmountUnit = appState.recvAmountUnit === 'sats' ? 'fiat' : 'sats';
    syncAmountUnitUi('recv');
    if (currentSats && currentSats > 0) {
      amtEl.value =
        appState.recvAmountUnit === 'fiat'
          ? formatSatsAsFiatInput(currentSats, rate, decimals)
          : String(currentSats);
    }
    refreshReceiveQr();
  });
  document.getElementById('btn-copy-uri').addEventListener('click', async () => {
    await navigator.clipboard?.writeText(appState.lastReceiveData?.uri || '').catch(() => {});
    showToast('Copied real BIP-321 unified URI.');
  });
  document.getElementById('btn-copy-ark-only').addEventListener('click', async () => {
    await navigator.clipboard?.writeText(appState.lastReceiveData?.arkAddress || appState.snapshot?.arkAddress || '').catch(() => {});
    showToast('Copied Ark address.');
  });
  document.getElementById('btn-copy-l1-only').addEventListener('click', async () => {
    await navigator.clipboard?.writeText(appState.lastReceiveData?.onchainAddress || appState.snapshot?.onchainAddress || '').catch(() => {});
    showToast('Copied BDK Taproot L1 Reserve address.');
  });

  // Safety Shield Controls
  document.getElementById('btn-refresh-now').addEventListener('click', async () => {
    try {
      showToast('Running Bark maintenanceRefresh()...');
      await session.refreshVtxos(null);
      await refreshSnapshotAndWatchtower();
      showToast('Maintenance refresh check complete!');
    } catch (err) {
      showToast(`Refresh note: ${err.message}`);
    }
  });
  document.getElementById('btn-consolidate-vtxos').addEventListener('click', async () => {
    const ids = getSpendableVtxos().map((v) => v.id);
    if (!ids.length) {
      showToast('No spendable VTXOs to refresh yet.');
      return;
    }
    try {
      await session.refreshVtxos(ids);
      await refreshSnapshotAndWatchtower();
      showToast('Delegated refresh scheduled for all spendable VTXOs.');
    } catch (err) {
      showToast(`Refresh failed: ${err.message}`);
    }
  });
  document.getElementById('btn-board-reserve').addEventListener('click', async () => {
    const boardBtn = document.getElementById('btn-board-reserve');
    if (boardBtn.disabled) return;
    const confirmed = appState.snapshot?.onchainBalance?.confirmedSats || 0;
    const exitFee = appState.snapshot?.exitFeeEstimate?.exitBroadcastFeeSats || 0;
    const { boardableSats, requiredReserveSats } = computeSafeBoardAmountSats(confirmed, exitFee);
    if (boardableSats <= 0) {
      showToast(
        `Keeping ${requiredReserveSats.toLocaleString('en-US')} sats reserved on L1 for emergency exits. Fund above ${(requiredReserveSats + 1000).toLocaleString('en-US')} confirmed sats to board surplus into Ark.`
      );
      return;
    }
    const ok = window.confirm(
      `Board ${boardableSats.toLocaleString('en-US')} sats from your BDK L1 Reserve into Ark?\n\nKeel will leave ${requiredReserveSats.toLocaleString('en-US')} sats untouched on Layer 1 for emergency unilateral exit fees.`
    );
    if (!ok) return;

    boardBtn.disabled = true;
    try {
      await session.boardFromOnchain(boardableSats);
      await refreshSnapshotAndWatchtower();
      showToast(`Boarded ${boardableSats.toLocaleString('en-US')} sats from L1 into Ark!`);
    } catch (err) {
      showToast(`Board error: ${err.message}`);
    } finally {
      boardBtn.disabled = false;
    }
  });

  // Watchtower inline connect, sync & local/remote verification (HTTPS-enforced — R2-02)
  document.getElementById('btn-connect-watchtower').addEventListener('click', async () => {
    const rawUrl = document.getElementById('inline-watchtower-url').value.trim();
    let url = '';
    try {
      url = validateWatchtowerBaseUrl(rawUrl);
    } catch (err) {
      showToast(err.message);
      return;
    }
    appState.settings.watchtowerUrl = url;
    document.getElementById('input-watchtower-url').value = url;
    await updateVaultMeta({ settings: appState.settings });
    await syncWatchtower();
    if (!url) {
      showToast('Switched to Local Browser Guardian mode (no server needed).');
    } else if (appState.watchtowerStatus.online) {
      showToast(`Connected & armed 24/7 Watchtower (${appState.watchtowerStatus.armedVtxos} VTXO(s) guarded)!`);
    } else {
      showToast('Could not reach that Watchtower URL—Local Guardian remains active.');
    }
  });

  document.getElementById('btn-sync-watchtower').addEventListener('click', async () => {
    await syncWatchtower();
    if (appState.watchtowerStatus.online) {
      showToast(`24/7 Watchtower synced (${appState.watchtowerStatus.armedVtxos} VTXO(s) armed).`);
    } else if (appState.watchtowerStatus.localGuardReady) {
      showToast(`Local Encrypted Exit Guardian updated (${appState.watchtowerStatus.localVtxosCached} VTXO(s)).`);
    } else {
      showToast('Could not sync exit guardian yet—try syncing wallet first.');
    }
  });

  document.getElementById('btn-test-watchtower').addEventListener('click', async () => {
    if (!appState.snapshot) return;
    if (appState.watchtowerStatus.online && appState.watchtowerVaultId) {
      try {
        const rep = await watchtower.checkVault(appState.watchtowerVaultId, { dryRun: true, forceSimulateTrigger: true });
        showToast(`24/7 Watchtower verified live Esplora tip #${rep.currentTip.toLocaleString('en-US')} (${rep.monitoredVtxoCount} VTXO(s) guarded).`);
      } catch (err) {
        showToast(`Watchtower check failed: ${err.message}`);
      }
      return;
    }
    try {
      const localSnap = await getLocalExitSnapshot(appState.sessionAesKey);
      const base = appState.snapshot.preset.esploraAddress.replace(/\/+$/, '');
      const res = await fetch(`${base}/blocks/tip/height`);
      const tip = res.ok ? Number((await res.text()).trim()) : appState.snapshot.tipHeight;
      showToast(
        `Local Guardian verified! Live ${appState.network} tip #${tip.toLocaleString('en-US')} · ${localSnap?.vtxos?.length || 0} VTXO exit kit encrypted locally.`
      );
    } catch (err) {
      showToast(`Local check note: ${err.message}`);
    }
  });

  const downloadRealExitKit = async () => {
    try {
      const bundle = await session.buildPresignedWatchtowerBundle();
      downloadJsonFile(`keel-presigned-exit-kit-${bundle.network.toLowerCase()}-${bundle.fingerprint}.json`, bundle);
      showToast('Downloaded Keel pre-signed emergency exit kit.');
    } catch (err) {
      showToast(`Export error: ${err.message}`);
    }
  };
  document.getElementById('btn-download-exit-kit').addEventListener('click', downloadRealExitKit);
  document.getElementById('btn-download-exit-modal').addEventListener('click', downloadRealExitKit);

  // Real Unilateral Emergency Exit modal
  document.getElementById('btn-open-exit-drill').addEventListener('click', () => {
    document.getElementById('exit-modal-status').textContent = '';
    openModal('modal-exit-drill');
  });
  document.getElementById('btn-run-real-exit').addEventListener('click', async () => {
    const st = document.getElementById('exit-modal-status');
    st.textContent = 'Starting real Bark unilateral exit...';
    try {
      const res = await session.startRealEmergencyExit();
      st.textContent = `Exit started (${res.length} VTXO exit status entries). Check VTXO Coins for confirmation progress.`;
      await refreshSnapshotAndWatchtower();
    } catch (err) {
      st.textContent = `Exit note: ${err.message}`;
    }
  });

  // Guarded Cold Storage Offboard (F-05)
  document.getElementById('btn-sweep-now').addEventListener('click', () => {
    const addr = document.getElementById('input-cold-addr').value.trim();
    if (!isValidOnchainAddressForNetwork(addr, appState.network)) {
      showToast(`Enter a valid ${appState.network} on-chain address (${appState.network === 'Bitcoin' ? 'bc1...' : 'tb1...'}) first.`);
      return;
    }
    appState.pendingColdOffboardAddr = addr;
    document.getElementById('cold-confirm-net').textContent = appState.network;
    document.getElementById('cold-confirm-addr').textContent = addr;
    openModal('modal-cold-confirm');
  });

  document.getElementById('btn-confirm-cold-offboard').addEventListener('click', async () => {
    const addr = appState.pendingColdOffboardAddr;
    appState.pendingColdOffboardAddr = '';
    closeModal('modal-cold-confirm');
    if (!addr) return;
    try {
      const res = await session.offboardAllToCold(addr);
      await refreshSnapshotAndWatchtower();
      showToast(`Offboarded all Ark funds to cold storage! Txid: ${res.txid.slice(0, 14)}...`);
    } catch (err) {
      showToast(`Offboard error: ${err.message}`);
    }
  });

  // Seed Checkup Modal (On-demand decrypt — F-02)
  document.getElementById('btn-open-seed').addEventListener('click', () => {
    clearTransientSeedModal();
    openModal('modal-seed');
  });
  document.getElementById('btn-decrypt-seed').addEventListener('click', async () => {
    const passEl = document.getElementById('seed-unlock-pass');
    const errEl = document.getElementById('seed-unlock-error');
    const btn = document.getElementById('btn-decrypt-seed');
    const pass = passEl.value;
    errEl.textContent = '';
    btn.disabled = true;
    try {
      const unlocked = await unlockWithBackoff(pass, (msg) => {
        errEl.textContent = msg;
      });
      passEl.value = '';
      renderDecryptedSeed(unlocked.mnemonic.split(/\s+/).filter(Boolean));
    } catch (err) {
      errEl.textContent = err.message;
    } finally {
      btn.disabled = false;
    }
  });
  document.getElementById('btn-toggle-seed').addEventListener('click', () => {
    const blurred = document.getElementById('seed-grid').classList.toggle('blurred');
    document.getElementById('btn-toggle-seed').textContent = blurred ? 'Reveal Words' : 'Hide Words';
  });
  document.getElementById('btn-start-quiz').addEventListener('click', startSeedQuiz);
  document.getElementById('btn-print-seed').addEventListener('click', printSwissBackupSheet);

  // Encrypted Contact Book — add trusted contact encrypted at rest in IndexedDB (v1.1)
  document.getElementById('btn-add-contact').addEventListener('click', async () => {
    const nameEl = document.getElementById('contact-name');
    const addrEl = document.getElementById('contact-address');
    const name = nameEl.value.trim();
    const address = addrEl.value.trim();
    if (!name || name.length > 60) {
      showToast('Enter a contact name (1–60 characters).');
      return;
    }
    if (!address || address.length > 512) {
      showToast('Enter a valid Ark, Lightning, or Bitcoin address.');
      return;
    }
    const safety = scanDestinationSafety(address);
    if (!safety.safe) {
      showToast('Blocked: Contact address contains invisible or look-alike spoofing characters.');
      return;
    }
    if (appState.contacts.some((c) => c.address.toLowerCase() === address.toLowerCase())) {
      showToast('That address is already saved in your Contact Book.');
      return;
    }
    const id = `c_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`;
    appState.contacts = [...appState.contacts, { id, name, address, createdAt: new Date().toISOString() }];
    await saveEncryptedContacts(appState.contacts, appState.sessionAesKey);
    nameEl.value = '';
    addrEl.value = '';
    renderContacts();
    showToast(`Saved "${name}" to your encrypted Contact Book!`);
  });

  // Display Fiat Currency switcher (v1.1 — instant UI update before async IndexedDB save)
  document.getElementById('select-fiat-currency').addEventListener('change', async (e) => {
    const code = e.target.value;
    if (!SUPPORTED_FIAT_CURRENCIES[code]) return;
    appState.settings.fiatCurrency = code;
    localStorage.setItem('keel_fiat_currency', code);
    if (appState.snapshot) {
      renderAll();
    } else {
      const fiatBtn = document.getElementById('unit-fiat-btn');
      if (fiatBtn) fiatBtn.textContent = code;
      const priceEl = document.getElementById('settings-price-feed');
      if (priceEl) priceEl.textContent = formatPriceFeedSummary();
    }
    showToast(`Display currency switched to ${code}.`);
    await updateVaultMeta({ settings: appState.settings });
  });

  // Custom Ark & Esplora Server overrides (v1.1)
  document.getElementById('btn-save-custom-servers').addEventListener('click', async () => {
    const rawArk = document.getElementById('input-custom-ark').value.trim();
    const rawEsp = document.getElementById('input-custom-esplora').value.trim();
    try {
      const safeArk = validateRemoteServiceUrl(rawArk, 'Custom Ark Server');
      const safeEsp = validateRemoteServiceUrl(rawEsp, 'Custom Esplora URL');
      appState.settings.customServer = safeArk;
      appState.settings.customEsplora = safeEsp;
      await updateVaultMeta({ settings: appState.settings });
      if (appState.snapshot) renderAll();
      showToast('Saved custom node endpoints! Lock and unlock your vault to connect to them.');
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('btn-reset-custom-servers').addEventListener('click', async () => {
    appState.settings.customServer = '';
    appState.settings.customEsplora = '';
    document.getElementById('input-custom-ark').value = '';
    document.getElementById('input-custom-esplora').value = '';
    await updateVaultMeta({ settings: appState.settings });
    if (appState.snapshot) renderAll();
    showToast('Reset Ark & Esplora endpoints to Second defaults.');
  });

  // Encrypted Capsule Modal (On-demand decrypt with shared backoff — F-02, F-04, R3-04)
  document.getElementById('btn-open-capsule').addEventListener('click', () => {
    document.getElementById('capsule-feedback').innerHTML = '';
    openModal('modal-capsule');
  });
  document.getElementById('btn-generate-capsule').addEventListener('click', async () => {
    const vaultPassEl = document.getElementById('capsule-vault-pass');
    const capPassEl = document.getElementById('capsule-passphrase');
    const btn = document.getElementById('btn-generate-capsule');
    const vaultPass = vaultPassEl.value;
    const capPass = capPassEl.value || vaultPass;
    const fb = document.getElementById('capsule-feedback');
    btn.disabled = true;
    try {
      const unlocked = await unlockWithBackoff(vaultPass, (msg) => {
        fb.innerHTML = `<div class="callout warn"><strong>${escapeHtml(msg)}</strong></div>`;
      });
      const bundle = await session.buildPresignedWatchtowerBundle();
      const payload = {
        mnemonic: unlocked.mnemonic,
        watchtowerSecret: unlocked.watchtowerSecret,
        network: appState.network,
        fingerprint: bundle.fingerprint,
        vtxoXpub: appState.snapshot?.debugInfo?.vtxoXpub,
        encodedVtxos: bundle.encodedVtxos,
        presignedExits: bundle.presignedExits,
      };
      const minLen = appState.network === 'Bitcoin' ? 10 : 6;
      const capsule = await encryptRecoveryCapsule(payload, capPass, minLen);
      const check = await decryptRecoveryCapsule(capsule, capPass);
      if (check.mnemonic !== unlocked.mnemonic) throw new Error('Verification mismatch');
      vaultPassEl.value = '';
      capPassEl.value = '';

      downloadJsonFile(`keel-recovery-capsule-${bundle.fingerprint}.keelvault`, capsule);
      await syncWatchtower(capsule);
      appState.capsuleExported = true;
      await updateVaultMeta({ capsuleExported: true });
      renderAll();
      fb.innerHTML = `<div class="callout safe"><strong>PBKDF2-600k + AES-256-GCM Capsule Verified &amp; Downloaded</strong><span>Header authenticated via AAD. Safe for offline or Watchtower backup.</span></div>`;
      showToast('Zero-Loss Recovery Capsule encrypted, verified, and downloaded!');
    } catch (err) {
      fb.innerHTML = `<div class="callout danger"><strong>${escapeHtml(err.message)}</strong></div>`;
    } finally {
      btn.disabled = false;
    }
  });

  // Settings persistence
  const persistSettings = async () => {
    const wtInput = document.getElementById('input-watchtower-url');
    const rawWt = wtInput.value.trim();
    let safeWt = appState.settings.watchtowerUrl;
    try {
      safeWt = validateWatchtowerBaseUrl(rawWt);
    } catch (err) {
      showToast(err.message);
      wtInput.value = appState.settings.watchtowerUrl || '';
      return;
    }

    const alertUrlEl = document.getElementById('input-alert-webhook');
    const alertFmtEl = document.getElementById('select-alert-format');
    let safeAlertUrl = appState.settings.alertWebhookUrl || '';
    if (alertUrlEl) {
      try {
        safeAlertUrl = validateClientAlertWebhookUrl(alertUrlEl.value.trim());
      } catch (err) {
        const statusEl = document.getElementById('alert-config-status');
        if (statusEl) statusEl.textContent = err.message;
        showToast(err.message);
        alertUrlEl.value = appState.settings.alertWebhookUrl || '';
        return;
      }
    }

    appState.settings.homoglyphGuard = document.getElementById('toggle-homoglyph').checked;
    appState.settings.undoBuffer = document.getElementById('toggle-undo-buffer').checked;
    appState.settings.cooloffThresholdSat = parseStrictSatoshis(document.getElementById('input-cooloff-sats').value) || 100000;
    appState.settings.hotCapSat = parseStrictSatoshis(document.getElementById('input-hot-cap').value) || 2000000;
    appState.settings.coldAddress = document.getElementById('input-cold-addr').value.trim();
    appState.settings.watchtowerUrl = safeWt;
    appState.settings.alertWebhookUrl = safeAlertUrl;
    if (alertFmtEl) appState.settings.alertFormat = alertFmtEl.value || 'auto';
    watchtower.setBaseUrl(safeWt);
    await updateVaultMeta({ settings: appState.settings });
    await syncWatchtower();
  };
  [
    'toggle-homoglyph',
    'toggle-undo-buffer',
    'input-cooloff-sats',
    'input-hot-cap',
    'input-cold-addr',
    'input-watchtower-url',
    'input-alert-webhook',
    'select-alert-format',
  ].forEach((id) => {
    document.getElementById(id)?.addEventListener('change', persistSettings);
  });

  // Biometric Passkey PRF Enrollment & Disable (v1.2)
  document.getElementById('btn-enable-biometric')?.addEventListener('click', async () => {
    const passEl = document.getElementById('biometric-enroll-pass');
    const btn = document.getElementById('btn-enable-biometric');
    const pass = passEl?.value || '';
    if (!pass) {
      showToast('Enter your current vault passphrase first to bind biometric unlock.');
      return;
    }
    btn.disabled = true;
    try {
      await unlockWithBackoff(pass, (msg) => showToast(msg));
      const record = await enrollBiometricPasskey(pass);
      await savePasskeyRecord(record);
      passEl.value = '';
      appState.biometricEnrolled = true;
      renderBiometricAndAlertsUi();
      showToast('Face ID / Biometric Unlock enabled! Your passphrase stays your universal backup.');
    } catch (err) {
      showToast(err?.name === 'NotAllowedError' ? 'Biometric enrollment was canceled.' : err.message);
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById('btn-disable-biometric')?.addEventListener('click', async () => {
    await clearPasskeyRecord();
    appState.biometricEnrolled = false;
    renderBiometricAndAlertsUi();
    showToast('Biometric unlock disabled. Passphrase unlock remains active.');
  });

  // Zero-Loss Watchtower Test Alert & Browser Device Notifications (v1.2)
  document.getElementById('btn-test-alert')?.addEventListener('click', async () => {
    const alertUrlEl = document.getElementById('input-alert-webhook');
    const alertFmtEl = document.getElementById('select-alert-format');
    const statusEl = document.getElementById('alert-config-status');
    const btn = document.getElementById('btn-test-alert');
    const rawUrl = alertUrlEl?.value.trim() || '';
    const fmt = alertFmtEl?.value || 'auto';

    let safeAlertUrl = '';
    try {
      safeAlertUrl = validateClientAlertWebhookUrl(rawUrl);
    } catch (err) {
      showToast(err.message);
      if (statusEl) statusEl.textContent = err.message;
      return;
    }
    if (!safeAlertUrl) {
      showToast('Enter an HTTPS alert webhook URL (e.g. https://ntfy.sh/your-private-topic) first.');
      return;
    }

    btn.disabled = true;
    try {
      appState.settings.alertWebhookUrl = safeAlertUrl;
      appState.settings.alertFormat = fmt;
      await updateVaultMeta({ settings: appState.settings });
      await syncWatchtower();
      if (!appState.watchtowerStatus.online || !appState.watchtowerVaultId) {
        const msg = 'Saved alert URL locally. Configure and connect a remote Watchtower endpoint to deliver 24/7 offline alerts.';
        if (statusEl) statusEl.textContent = msg;
        showToast(msg);
        return;
      }
      const res = await watchtower.sendTestAlert(appState.watchtowerVaultId, {
        alertWebhookUrl: safeAlertUrl,
        alertFormat: fmt,
      });
      const okMsg = `Test alert delivered (${res.format?.toUpperCase() || 'OK'}, HTTP ${res.httpStatus || 200})!`;
      if (statusEl) statusEl.textContent = okMsg;
      showToast(okMsg);
    } catch (err) {
      if (statusEl) statusEl.textContent = `Test alert failed: ${err.message}`;
      showToast(`Test alert failed: ${err.message}`);
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById('btn-enable-browser-notifs')?.addEventListener('click', async () => {
    if (typeof Notification === 'undefined') {
      showToast('Device notifications are not available in this browser.');
      return;
    }
    try {
      const perm = Notification.permission === 'granted' ? 'granted' : await Notification.requestPermission();
      renderBiometricAndAlertsUi();
      if (perm === 'granted') {
        await showLocalDeviceNotification(
          'Keel Zero-Loss Alerts Enabled',
          'You will be notified if any VTXO nears expiry while Keel is open.'
        );
        showToast('Device notifications enabled!');
      } else {
        showToast('Notification permission was not granted.');
      }
    } catch (err) {
      showToast(`Could not enable notifications: ${err.message}`);
    }
  });

  // Lock & Confirmed Complete Wipe (F-10)
  document.getElementById('btn-lock-vault').addEventListener('click', lockAndClearSession);
  document.getElementById('btn-wipe-vault').addEventListener('click', () => {
    const inp = document.getElementById('wipe-confirm-input');
    inp.value = '';
    document.getElementById('btn-confirm-wipe').disabled = true;
    openModal('modal-wipe');
  });
  document.getElementById('wipe-confirm-input').addEventListener('input', (e) => {
    document.getElementById('btn-confirm-wipe').disabled = e.target.value.trim() !== 'WIPE';
  });
  document.getElementById('btn-confirm-wipe').addEventListener('click', async () => {
    const wipeBtn = document.getElementById('btn-confirm-wipe');
    wipeBtn.disabled = true;
    cancelAllPendingUndoTimers();
    clearTransientSeedModal();
    await session.close();
    const wipeRes = await clearEncryptedVault();
    if (wipeRes?.blocked?.length > 0) {
      showToast(
        `Vault wiped, but ${wipeRes.blocked.join(', ')} is locked by another Keel tab. Close other Keel tabs and retry Wipe for complete removal.`,
        { durationMs: 8000 }
      );
      wipeBtn.disabled = false;
      return;
    }
    try { localStorage.removeItem('keel_has_vault'); } catch { /* ignore */ }
    location.reload();
  });

  // Click-to-copy telemetry addresses in Network & Vault
  [
    ['settings-ark-addr', 'Primary Ark address'],
    ['settings-l1-addr', 'BDK L1 Exit Reserve address'],
  ].forEach(([id, label]) => {
    const el = document.getElementById(id);
    if (!el) return;
    const copyVal = async () => {
      const text = (el.textContent || '').trim();
      if (!text || text === '—') return;
      await navigator.clipboard?.writeText(text).catch(() => {});
      showToast(`Copied ${label}!`);
    };
    el.addEventListener('click', copyVal);
    el.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        copyVal();
      }
    });
  });
}

async function boot() {
  applyTheme();
  bindEvents();
  syncModalBodyLock();
  window.addEventListener('afterprint', clearPrintBackupSheet);
  const fiatSel = document.getElementById('select-fiat-currency');
  if (fiatSel) fiatSel.value = appState.settings.fiatCurrency;
  const fiatBtn = document.getElementById('unit-fiat-btn');
  if (fiatBtn) fiatBtn.textContent = appState.settings.fiatCurrency;
  renderBiometricAndAlertsUi();
  renderContacts();
  registerOfflinePwa();
  ensureWasmInitialized().catch(() => {});
  refreshBtcUsdRate();
  clearInterval(priceTimer);
  priceTimer = setInterval(() => {
    if (navigator.onLine !== false) refreshBtcUsdRate();
  }, PRICE_REFRESH_MS);
  ['pointerdown', 'keydown', 'touchstart'].forEach((evt) => {
    window.addEventListener(evt, resetIdleAutoLock, { passive: true });
  });

  try {
    const exists = await hasEncryptedVault();
    if (exists) {
      try { localStorage.setItem('keel_has_vault', '1'); } catch { /* ignore */ }
      document.documentElement.setAttribute('data-vault-hint', 'unlock');
      const meta = await getVaultMetadata();
      const hasBio = isPasskeySupported() && (await hasPasskeyRecord());
      appState.biometricEnrolled = hasBio;
      document.getElementById('gate-tabs').style.display = 'none';
      document.getElementById('gate-create-panel').style.display = 'none';
      document.getElementById('gate-restore-panel').style.display = 'none';
      document.getElementById('gate-unlock-panel').style.display = 'flex';
      const bioBtn = document.getElementById('btn-unlock-biometric');
      const bioDivider = document.getElementById('gate-bio-divider');
      const passUnlockBtn = document.getElementById('btn-unlock-vault');
      if (bioBtn) bioBtn.style.display = hasBio ? 'inline-flex' : 'none';
      if (bioDivider) bioDivider.style.display = hasBio ? 'flex' : 'none';
      if (passUnlockBtn) {
        passUnlockBtn.classList.toggle('btn-primary', !hasBio);
        passUnlockBtn.classList.toggle('btn-secondary', hasBio);
      }
      document.getElementById('gate-existing-meta').textContent = hasBio
        ? `Encrypted ${meta?.network || 'Signet'} vault ready. Unlock with Face ID / Biometrics or your passphrase.`
        : `Encrypted ${meta?.network || 'Signet'} vault stored in IndexedDB (AES-256-GCM). Enter passphrase to unlock.`;
    } else {
      try { localStorage.removeItem('keel_has_vault'); } catch { /* ignore */ }
      document.documentElement.removeAttribute('data-vault-hint');
    }
  } finally {
    requestAnimationFrame(() => {
      document.documentElement.classList.add('theme-transitions');
    });
  }
}

boot();
