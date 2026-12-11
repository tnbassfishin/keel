/**
 * Client for the Bark Zero-Trust Pre-Signed Exit Watchtower.
 * Only transmits pre-signed exit packages and client-side AES-256-GCM encrypted capsules.
 * Authenticates vault operations with a public-xpub-derived bearer token (zero private keys).
 */

export class WatchtowerClient {
  constructor(baseUrl = '/watchtower-api') {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.authToken = '';
  }

  setBaseUrl(url) {
    this.baseUrl = (url || '').replace(/\/+$/, '');
  }

  setAuthToken(token) {
    this.authToken = token || '';
  }

  async _fetch(path, options = {}) {
    if (!this.baseUrl) {
      throw new Error('Watchtower URL is not configured.');
    }
    const headers = {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    };
    if (this.authToken) {
      headers.Authorization = `Bearer ${this.authToken}`;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      const res = await fetch(`${this.baseUrl}${path}`, {
        ...options,
        headers,
        signal: controller.signal,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || `Watchtower HTTP ${res.status}`);
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  health() {
    return this._fetch('/health');
  }

  getVault(vaultId) {
    return this._fetch(`/api/v1/vaults/${encodeURIComponent(vaultId)}`);
  }

  syncVault(vaultId, payload) {
    return this._fetch(`/api/v1/vaults/${encodeURIComponent(vaultId)}/sync`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  checkVault(vaultId, { dryRun = true, forceSimulateTrigger = false } = {}) {
    return this._fetch(`/api/v1/vaults/${encodeURIComponent(vaultId)}/check`, {
      method: 'POST',
      body: JSON.stringify({ dryRun, forceSimulateTrigger }),
    });
  }

  fetchEncryptedCapsule(vaultId) {
    return this._fetch(`/api/v1/vaults/${encodeURIComponent(vaultId)}/capsule`);
  }
}
