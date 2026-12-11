/**
 * Real Bark WebAssembly Engine (@secondts/bark v0.29.0)
 * Manages WASM initialization, dual Ark + BDK On-Chain L1 Exit Reserve wallets,
 * BIP-321 receive URIs, real payment parsing/sending, delegated auto-refresh,
 * pre-signed P2A CPFP emergency exit packages, and Zero-Trust Watchtower sync.
 */

import initBarkWasm, {
  Wallet,
  OnchainWallet,
  generateMnemonic as barkGenerateMnemonic,
  validateMnemonic as barkValidateMnemonic,
} from '@secondts/bark/web';

const WASM_URL = `${import.meta.env.BASE_URL || '/'}bark_ffi_wasm_bg.wasm`;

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

export async function ensureWasmInitialized() {
  if (!wasmReadyPromise) {
    wasmReadyPromise = initBarkWasm({ module_or_path: WASM_URL });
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
    this.mnemonic = '';
    this.connectedServer = true;
    this.lastSyncAt = null;
  }

  async open({ network = 'Signet', mnemonic, autoRefreshStrategy = 'delegated', customServer = null, customEsplora = null }) {
    await ensureWasmInitialized();
    await this.close();

    const preset = NETWORK_PRESETS[network] || NETWORK_PRESETS.Signet;
    this.network = preset.network;
    this.mnemonic = mnemonic.trim();
    this.config = {
      serverAddress: customServer || preset.serverAddress,
      esploraAddress: customEsplora || preset.esploraAddress,
      autoRefreshStrategy,
      daemonSyncIntervalSecs: 15,
    };

    const dbSlug = network.toLowerCase();
    // 1. Open real BDK OnchainWallet (dedicated L1 Exit Fee Reserve + boarding source)
    this.onchain = await OnchainWallet.default({
      network: this.network,
      mnemonic: this.mnemonic,
      config: this.config,
      dbName: `bark-zl-onchain-${dbSlug}`,
    });

    // 2. Open real Bark Ark Wallet borrowing the shared onchain wallet handle
    try {
      this.wallet = await Wallet.openWithOnchain(
        this.network,
        this.mnemonic,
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
      // Zero-loss resilience: even if Ark server is unreachable, open locally so unilateral exits still work!
      this.wallet = await Wallet.openWithOnchain(
        this.network,
        this.mnemonic,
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
      console.warn('Opened Bark wallet in server-offline resilient mode:', err);
    }

    // Best-effort initial sync (non-fatal if offline)
    await this.sync().catch((e) => console.warn('Initial sync warning:', e));
    return this.getSnapshot();
  }

  async close() {
    try {
      if (this.wallet) {
        this.wallet.stopDaemon();
        this.wallet.free();
      }
    } catch {
      // ignore
    }
    try {
      if (this.onchain) {
        this.onchain.free();
      }
    } catch {
      // ignore
    }
    this.wallet = null;
    this.onchain = null;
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
      this.onchain ? this.onchain.newAddress().catch(() => '') : Promise.resolve(''),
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

  /** Generate a real BIP-321 Unified Payment URI (Ark + optional BOLT11 + Taproot L1) */
  async createUnifiedReceive(amountSats = 0, onchainAddrOverride = null) {
    if (!this.wallet) throw new Error('Wallet not open');
    const l1Addr = onchainAddrOverride || (this.onchain ? await this.onchain.newAddress() : undefined);
    const opts = {
      ark: true,
      lightning: amountSats > 0,
      onchainAddress: l1Addr,
    };
    if (amountSats > 0) opts.amountSats = Number(amountSats);
    return this.wallet.bip321Uri(opts);
  }

  /** Parse any Ark, Lightning, On-Chain, or BIP-321 destination via Bark WASM */
  async parsePayment(destination) {
    if (!this.wallet) throw new Error('Wallet not open');
    return this.wallet.parsePaymentRequest(destination.trim());
  }

  async estimateFee(method, amountSats) {
    if (!this.wallet) throw new Error('Wallet not open');
    return this.wallet.estimatePaymentFee({ method, amountSats: Number(amountSats) });
  }

  /** Execute a real payment over Ark, Lightning, or On-Chain */
  async sendPayment({ method, amountSats, comment }) {
    if (!this.wallet) throw new Error('Wallet not open');
    const args = { method, wait: true };
    if (amountSats && amountSats > 0) args.amountSats = Number(amountSats);
    if (comment) args.comment = comment;
    return this.wallet.sendPayment(args);
  }

  /** Trigger real Bark delegated/maintenance refresh */
  async refreshVtxos(vtxoIds = null) {
    if (!this.wallet) throw new Error('Wallet not open');
    if (vtxoIds && vtxoIds.length > 0) {
      return this.wallet.refreshVtxosDelegated(vtxoIds);
    }
    return this.wallet.maintenanceRefresh();
  }

  /** Cooperative offboard to cold storage Taproot address */
  async offboardAllToCold(coldAddress) {
    if (!this.wallet) throw new Error('Wallet not open');
    return this.wallet.offboardAll(coldAddress.trim());
  }

  /** Board sats from on-chain L1 wallet into Ark */
  async boardFromOnchain(amountSats) {
    if (!this.wallet) throw new Error('Wallet not open');
    return this.wallet.boardAmount(Number(amountSats));
  }

  /**
   * Generate real pre-signed emergency exit packages (P2A CPFP) + read-only remaining exit txs.
   * Safe to hand to an untrusted Watchtower (zero private keys leave the device).
   */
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

    // Export full serialized VTXOs so the encrypted backup capsule can re-import them offline
    const encodedVtxos = [];
    for (const v of vtxos) {
      try {
        encodedVtxos.push({ id: v.id, encoded: await this.wallet.vtxoEncoded(v.id) });
      } catch {
        // skip if unavailable
      }
    }

    return {
      schema: 'bark.zero-loss.watchtower.v1',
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

  /** Start a real unilateral emergency exit for all VTXOs on-chain */
  async startRealEmergencyExit() {
    if (!this.wallet) throw new Error('Wallet not open');
    await this.wallet.startExitForEntireWallet();
    return this.wallet.progressExits({});
  }
}
