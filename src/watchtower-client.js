/**
 * Client for the Bark Zero-Trust Pre-Signed Exit Watchtower.
 * Only transmits pre-signed exit packages and client-side AES-256-GCM encrypted capsules.
 */

export class WatchtowerClient {
  constructor(baseUrl = '/watchtower-api') {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
  }

  setBaseUrl(url) {
    this.baseUrl = (url || '/watchtower-api').replace(/\/+$/, '');
  }

  async _fetch(path, options = {}) {
    const res = await fetch(`${this.baseUrl}${path}`, {
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
      ...options,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Watchtower HTTP ${res.status}`);
    }
    return data;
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
