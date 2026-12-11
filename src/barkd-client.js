/**
 * Barkd REST API Client (compatible with Second's barkd v0.7+ HTTP API)
 * Supports connecting to a live local/Umbrel/Start9 barkd daemon with Bearer auth,
 * alongside a normalized adapter interface used by the interactive Sandbox mode.
 */

export class BarkdClient {
  constructor({ baseUrl = 'http://127.0.0.1:3000', bearerToken = '' } = {}) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.bearerToken = bearerToken;
  }

  configure({ baseUrl, bearerToken }) {
    if (baseUrl !== undefined) this.baseUrl = baseUrl.replace(/\/+$/, '');
    if (bearerToken !== undefined) this.bearerToken = bearerToken;
  }

  async _request(path, options = {}) {
    const headers = {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    };
    if (this.bearerToken) {
      headers.Authorization = `Bearer ${this.bearerToken}`;
    }

    const response = await fetch(`${this.baseUrl}${path}`, {
      ...options,
      headers,
    });

    if (!response.ok) {
      const detail = await response.text().catch(() => '');
      throw new Error(`barkd ${response.status}: ${detail || response.statusText}`);
    }

    const contentType = response.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      return response.json();
    }
    return response.text();
  }

  /** GET /api/v1/wallet/debug-info */
  getDebugInfo() {
    return this._request('/api/v1/wallet/debug-info');
  }

  /** GET /api/v1/wallet/balance */
  getBalance() {
    return this._request('/api/v1/wallet/balance');
  }

  /** GET /api/v1/wallet/vtxos */
  getVtxos() {
    return this._request('/api/v1/wallet/vtxos');
  }

  /** GET /api/v1/wallet/movements */
  getMovements() {
    return this._request('/api/v1/wallet/movements');
  }

  /**
   * POST /api/v1/wallet/send
   * Accepts BIP-321 URIs, Ark addresses, Lightning invoices/addresses, or on-chain addresses.
   */
  send({ destination, amountSat, method, comment }) {
    const payload = { destination };
    if (amountSat !== undefined && amountSat !== null) payload.amount_sat = Number(amountSat);
    if (method && method !== 'auto') payload.method = method;
    if (comment) payload.comment = comment;
    return this._request('/api/v1/wallet/send', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  /** POST /api/v1/wallet/refresh */
  refreshVtxos({ vtxoIds } = {}) {
    return this._request('/api/v1/wallet/refresh', {
      method: 'POST',
      body: JSON.stringify(vtxoIds ? { vtxos: vtxoIds } : { all: true }),
    });
  }

  /** POST /api/v1/wallet/offboard */
  offboard({ destination, vtxoIds } = {}) {
    return this._request('/api/v1/wallet/offboard', {
      method: 'POST',
      body: JSON.stringify({
        address: destination,
        ...(vtxoIds ? { vtxos: vtxoIds } : { all: true }),
      }),
    });
  }

  /** GET /api/v1/exits/remaining — pre-signed emergency exit transaction package */
  getRemainingExits() {
    return this._request('/api/v1/exits/remaining');
  }

  /** POST /api/v1/lightning/receive */
  createLightningInvoice({ amountSat, expirySecs = 3600 } = {}) {
    return this._request('/api/v1/lightning/receive', {
      method: 'POST',
      body: JSON.stringify({ amount_sat: Number(amountSat), expiry_secs: expirySecs }),
    });
  }

  /** GET /api/v1/wallet/addresses/next */
  getNextArkAddress() {
    return this._request('/api/v1/wallet/addresses/next');
  }
}
