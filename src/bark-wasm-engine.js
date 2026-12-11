/**
 * Real Bark WebAssembly Engine (@secondts/bark v0.29.0) — Hardened for F-02 & F-09
 * - Single-flight mutex prevents concurrent open()/close() races
 * - Never retains plaintext mnemonic on the session instance after Wallet.openWithOnchain()
 * - Awaits stopDaemonWait() before freeing WASM pointers & cleans up partial init on failure
 */

import initBarkWasm, {
  Wallet,
  OnchainWallet,
  generateMnemonic as barkGenerateMnemonic,
  validateMnemonic as barkValidateMnemonic,
} from '@secondts/bark/web';
import { EXPECTED_WASM_SHA256, isValidOnchainAddressForNetwork } from './zero-loss-engine.js';

const WASM_HASH_PREFIX = EXPECTED_WASM_SHA256.slice(0, 12);
const WASM_URL = `${import.meta.env.BASE_URL || '/'}bark_ffi_wasm_bg.wasm?v=${WASM_HASH_PREFIX}`;

export const NETWORK_PRESETS = {
  Signet: {
    network: 'Signet',
    label: 'Bitcoin Signet (Free Testnet)',
    serverAddress: 'https://ark.signet.2nd.dev',
    esploraAddress: 'https://esplora.signet.2nd.dev',
    faucetUrl: 'https://signet.2nd.dev',
    explorerTxPrefix: 'https://esplora.signet.2nd.dev/tx/',
  },
  Bitcoin: {
    network: 'Bitcoin',
    label: 'Bitcoin Mainnet (Real BTC)',
    serverAddress: 'https://ark.second.tech',
    esploraAddress: 'https://mempool.second.tech/api',
    faucetUrl: null,
    explorerTxPrefix: 'https://mempool.second.tech/tx/',
  },
};

let wasmReadyPromise = null;

async function fetchAndVerifyWasmBytes(url) {
  const res = await fetch(url, { credentials: 'omit' });
  if (!res.ok) {
    throw new Error(`Failed to fetch Bark WASM binary (HTTP ${res.status}).`);
  }
  const bytes = await res.arrayBuffer();
  const digestBuf = await crypto.subtle.digest('SHA-256', bytes);
  const actualHex = Array.from(new Uint8Array(digestBuf), (b) => b.toString(16).padStart(2, '0')).join('');
  if (actualHex !== EXPECTED_WASM_SHA256) {
    throw new Error('Bark WASM integrity check failed (SHA-256 mismatch). Reload or clear cached site data.');
  }
  return bytes;
}

export async function ensureWasmInitialized() {
  if (!wasmReadyPromise) {
    wasmReadyPromise = (async () => {
      const verifiedBytes = await fetchAndVerifyWasmBytes(WASM_URL);
      await initBarkWasm({ module_or_path: verifiedBytes });
    })().catch((err) => {
      wasmReadyPromise = null;
      throw err;
    });
  }
  await wasmReadyPromise;
}

export async function createRealMnemonic() {
  await ensureWasmInitialized();
  return barkGenerateMnemonic();
}

export async function isValidRealMnemonic(phrase) {
  await ensureWasmInitialized();
  try {
    return barkValidateMnemonic(phrase.trim());
  } catch {
    return false;
  }
}

export class RealBarkSession {
  constructor() {
    this.wallet = null;
    this.onchain = null;
    this.network = 'Signet';
    this.config = null;
    this.connectedServer = true;
    this.lastSyncAt = null;
    this._cachedOnchainAddress = '';
    this._lifecycleQueue = Promise.resolve();
  }

  _serialize(fn) {
    const next = this._lifecycleQueue.then(fn, fn);
    this._lifecycleQueue = next.catch(() => {});
    return next;
  }

  open({
    network = 'Signet',
    mnemonic,
    autoRefreshStrategy = 'delegated',
    customServer = null,
    customEsplora = null,
    savedOnchainAddress = '',
  }) {
    return this._serialize(async () => {
      await ensureWasmInitialized();
      await this._closeUnlocked();

      const preset = NETWORK_PRESETS[network] || NETWORK_PRESETS.Signet;
      this.network = preset.network;
      this._cachedOnchainAddress = isValidOnchainAddressForNetwork(savedOnchainAddress, this.network)
        ? savedOnchainAddress.trim()
        : '';
      const seedPhrase = mnemonic.trim();
      this.config = {
        serverAddress: customServer || preset.serverAddress,
        esploraAddress: customEsplora || preset.esploraAddress,
        autoRefreshStrategy,
        daemonSyncIntervalSecs: 15,
      };

      const dbSlug = this.network.toLowerCase();
      try {
        // 1. Open real BDK OnchainWallet (dedicated L1 Exit Fee Reserve + boarding source)
        this.onchain = await OnchainWallet.default({
          network: this.network,
          mnemonic: seedPhrase,
          config: this.config,
          dbName: `bark-zl-onchain-${dbSlug}`,
        });

        // 2. Open real Bark Ark Wallet borrowing the shared onchain wallet handle
        try {
          this.wallet = await Wallet.openWithOnchain(
            this.network,
            seedPhrase,
            this.config,
            this.onchain,
            {
              indexedDbName: `bark-zl-ark-${dbSlug}`,
              createIfNotExists: true,
              createWithoutServer: false,
              runDaemon: true,
            }
          );
          this.connectedServer = true;
        } catch (err) {
          this.wallet = await Wallet.openWithOnchain(
            this.network,
            seedPhrase,
            this.config,
            this.onchain,
            {
              indexedDbName: `bark-zl-ark-${dbSlug}`,
              createIfNotExists: true,
              createWithoutServer: true,
              runDaemon: false,
            }
          );
          this.connectedServer = false;
          console.warn('Opened Keel wallet in server-offline resilient mode:', err);
        }
      } catch (err) {
        // Clean up partial WASM allocation on failure (F-09)
        await this._closeUnlocked();
        throw err;
      }

      // Best-effort bounded initial sync so sluggish mobile cellular wakeups never freeze login
      const bgSync = this.sync().catch((e) => {
        console.warn('Initial sync warning:', e);
        return null;
      });
      this._pendingInitialSync = bgSync;
      await Promise.race([bgSync, new Promise((r) => setTimeout(r, 3500))]);
      return this.getSnapshot();
    });
  }

  async _closeUnlocked() {
    const w = this.wallet;
    const oc = this.onchain;
    this.wallet = null;
    this.onchain = null;
    this._cachedOnchainAddress = '';

    if (w) {
      try {
        await w.stopDaemonWait();
      } catch {
        try {
          w.stopDaemon();
        } catch {
          // ignore
        }
      }
      try {
        w.free();
      } catch {
        // ignore
      }
    }
    if (oc) {
      try {
        oc.free();
      } catch {
        // ignore
      }
    }
  }

  close() {
    return this._serialize(() => this._closeUnlocked());
  }

  /**
   * Cache active BDK on-chain address across polls to prevent BIP-86 gap-limit exhaustion (R2-01).
   */
  async getOrCreateOnchainAddress({ forceNew = false } = {}) {
    if (!this.onchain) return '';
    if (!forceNew && this._cachedOnchainAddress) {
      return this._cachedOnchainAddress;
    }
    try {
      const addr = await this.onchain.newAddress();
      if (addr) this._cachedOnchainAddress = addr;
      return this._cachedOnchainAddress;
    } catch {
      return this._cachedOnchainAddress || '';
    }
  }

  async sync() {
    if (!this.wallet) throw new Error('Wallet not open');
    const results = await Promise.allSettled([
      this.wallet.sync(),
      this.onchain ? this.onchain.sync() : Promise.resolve(),
    ]);
    this.connectedServer = results[0].status === 'fulfilled';
    this.lastSyncAt = new Date().toISOString();
    return this.getSnapshot();
  }

  async getSnapshot() {
    if (!this.wallet) return null;

    const [
      balanceSummary,
      balanceDetail,
      onchainBal,
      vtxos,
      movements,
      debugInfo,
      arkInfo,
      tipHeight,
      exitFeeEstimate,
      nextRefreshHeight,
      firstExpiringHeight,
      arkAddress,
      onchainAddress,
    ] = await Promise.all([
      this.wallet.balanceSummary().catch(() => ({ spendableSats: 0, needsRefreshSats: 0, pendingSats: 0, totalSats: 0 })),
      this.wallet.balance().catch(() => ({ spendableSats: 0, needsRefreshSats: 0, pendingInRoundSats: 0, pendingExitSats: 0, pendingBoardSats: 0 })),
      this.onchain ? this.onchain.balance().catch(() => ({ confirmedSats: 0, pendingSats: 0, immatureSats: 0, totalSats: 0 })) : Promise.resolve({ confirmedSats: 0, pendingSats: 0, immatureSats: 0, totalSats: 0 }),
      this.wallet.allVtxos().catch(() => []),
      this.wallet.history().catch(() => []),
      this.wallet.debugInfo().catch(() => ({ network: this.network, mailboxId: '', vtxoXpub: '' })),
      this.wallet.arkInfo().catch(() => null),
      this.onchain ? this.onchain.tipHeight().catch(() => 0) : Promise.resolve(0),
      this.wallet.estimateEmergencyExitFee([], null, null, 1.2).catch(() => ({ exitBroadcastFeeSats: 0, claimFeeSats: 0, totalFeeSats: 0 })),
      this.wallet.getNextRequiredRefreshBlockheight().catch(() => null),
      this.wallet.getFirstExpiringVtxoBlockheight().catch(() => null),
      this.wallet.peekAddress(0).catch(() => this.wallet.newAddress().catch(() => '')),
      this.getOrCreateOnchainAddress(),
    ]);

    return {
      network: this.network,
      preset: NETWORK_PRESETS[this.network] || NETWORK_PRESETS.Signet,
      connectedServer: this.connectedServer,
      lastSyncAt: this.lastSyncAt,
      fingerprint: this.wallet.fingerprint(),
      debugInfo,
      arkInfo,
      tipHeight: tipHeight || 0,
      balanceSummary,
      balanceDetail,
      onchainBalance: onchainBal,
      vtxos,
      movements,
      exitFeeEstimate,
      nextRefreshHeight,
      firstExpiringHeight,
      arkAddress,
      onchainAddress,
      recoveryStatus: this.wallet.recoveryStatus(),
    };
  }

  async createUnifiedReceive(amountSats = 0, onchainAddrOverride = null) {
    if (!this.wallet) throw new Error('Wallet not open');
    const l1Addr = onchainAddrOverride || (await this.getOrCreateOnchainAddress()) || undefined;
    const opts = {
      ark: true,
      lightning: amountSats > 0,
      onchainAddress: l1Addr,
    };
    if (amountSats > 0) opts.amountSats = Number(amountSats);
    return this.wallet.bip321Uri(opts);
  }

  async parsePayment(destination) {
    if (!this.wallet) throw new Error('Wallet not open');
    return this.wallet.parsePaymentRequest(destination.trim());
  }

  async estimateFee(method, amountSats) {
    if (!this.wallet) throw new Error('Wallet not open');
    return this.wallet.estimatePaymentFee({ method, amountSats: Number(amountSats) });
  }

  sendPayment({ method, amountSats, comment }) {
    return this._serialize(async () => {
      if (!this.wallet) throw new Error('Wallet not open');
      const args = { method, wait: true };
      if (amountSats && amountSats > 0) args.amountSats = Number(amountSats);
      if (comment) args.comment = comment;
      return this.wallet.sendPayment(args);
    });
  }

  refreshVtxos(vtxoIds = null) {
    return this._serialize(async () => {
      if (!this.wallet) throw new Error('Wallet not open');
      if (vtxoIds && vtxoIds.length > 0) {
        return this.wallet.refreshVtxosDelegated(vtxoIds);
      }
      return this.wallet.maintenanceRefresh();
    });
  }

  offboardAllToCold(coldAddress) {
    return this._serialize(async () => {
      if (!this.wallet) throw new Error('Wallet not open');
      return this.wallet.offboardAll(coldAddress.trim());
    });
  }

  boardFromOnchain(amountSats) {
    return this._serialize(async () => {
      if (!this.wallet) throw new Error('Wallet not open');
      return this.wallet.boardAmount(Number(amountSats));
    });
  }

  async buildPresignedWatchtowerBundle() {
    if (!this.wallet) throw new Error('Wallet not open');
    const [remaining, vtxos, debugInfo, tipHeight] = await Promise.all([
      this.wallet.remainingExitTransactions({}).catch(() => ({ exits: [], transactions: [] })),
      this.wallet.spendableVtxos().catch(() => []),
      this.wallet.debugInfo(),
      this.onchain ? this.onchain.tipHeight().catch(() => 0) : Promise.resolve(0),
    ]);

    let presigned = null;
    if (vtxos.length > 0) {
      presigned = await this.wallet.presignEmergencyExit({}).catch(() => null);
    }

    const encodedVtxos = [];
    for (const v of vtxos) {
      try {
        encodedVtxos.push({ id: v.id, encoded: await this.wallet.vtxoEncoded(v.id) });
      } catch {
        // skip if unavailable
      }
    }

    return {
      schema: 'keel.zero-loss.watchtower.v2',
      generatedAt: new Date().toISOString(),
      network: this.network,
      esploraAddress: this.config.esploraAddress,
      fingerprint: this.wallet.fingerprint(),
      mailboxId: debugInfo.mailboxId,
      tipHeight,
      vtxos: vtxos.map((v) => ({
        id: v.id,
        amountSats: v.amountSats,
        expiryHeight: v.expiryHeight,
        kind: v.kind,
        exitDepth: v.exitDepth,
      })),
      remainingExits: remaining,
      presignedExits: presigned,
      encodedVtxos,
    };
  }

  startRealEmergencyExit() {
    return this._serialize(async () => {
      if (!this.wallet) throw new Error('Wallet not open');
      await this.wallet.startExitForEntireWallet();
      return this.wallet.progressExits({});
    });
  }
}
