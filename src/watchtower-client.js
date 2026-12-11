/**
 * Client for the Keel Zero-Trust Pre-Signed Exit Watchtower (Hardened for R2-02 & R2-08).
 * - Only transmits pre-signed exit packages and client-side AES-256-GCM encrypted capsules.
 * - Authenticates vault operations with a random 256-bit vault-stored bearer secret (zero private keys).
 * - Enforces HTTPS for remote Watchtower URLs (allowing loopback http:// or same-origin /watchtower-api only).
 * - Never sends the Authorization Bearer secret on unauthenticated /health probes.
 */

export function validateWatchtowerBaseUrl(rawUrl) {
  const cleaned = String(rawUrl || '').trim().replace(/\/+$/, '');
  if (!cleaned) return '';

  // Allow same-origin relative paths (e.g. /watchtower-api), reject protocol-relative //evil.com
  if (cleaned.startsWith('/') && !cleaned.startsWith('//')) {
    return cleaned;
  }

  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error('Invalid Watchtower URL format.');
  }

  if (parsed.username || parsed.password) {
    throw new Error('Watchtower URL must not embed credentials.');
  }

  const isLoopback =
    parsed.hostname === '127.0.0.1' ||
    parsed.hostname === 'localhost' ||
    parsed.hostname === '[::1]';

  if (parsed.protocol === 'https:') {
    return cleaned;
  }
  if (parsed.protocol === 'http:' && isLoopback) {
    return cleaned;
  }

  throw new Error('Remote Watchtower URL must use HTTPS to protect your vault bearer token.');
}

export class WatchtowerClient {
  constructor(baseUrl = '/watchtower-api') {
    this.baseUrl = validateWatchtowerBaseUrl(baseUrl);
    this.authToken = '';
  }

  setBaseUrl(url) {
    this.baseUrl = validateWatchtowerBaseUrl(url);
  }

  setAuthToken(token) {
    this.authToken = token || '';
  }

  async _fetch(path, options = {}, { sendAuth = true } = {}) {
    if (!this.baseUrl) {
      throw new Error('Watchtower URL is not configured.');
    }
    const headers = {
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {}),
    };
    if (sendAuth && this.authToken) {
      headers.Authorization = `Bearer ${this.authToken}`;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      const res = await fetch(`${this.baseUrl}${path}`, {
        ...options,
        headers,
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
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

  /** Unauthenticated liveness probe — intentionally never transmits Bearer secret (R2-02) */
  health() {
    return this._fetch('/health', { method: 'GET' }, { sendAuth: false });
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

  sendTestAlert(vaultId, { alertWebhookUrl = undefined, alertFormat = undefined } = {}) {
    const payload = {};
    if (alertWebhookUrl !== undefined) payload.alertWebhookUrl = validateClientAlertWebhookUrl(alertWebhookUrl);
    if (alertFormat !== undefined) payload.alertFormat = alertFormat;
    return this._fetch(`/api/v1/vaults/${encodeURIComponent(vaultId)}/test-alert`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }
}

export function validateClientAlertWebhookUrl(rawUrl) {
  const cleaned = String(rawUrl || '').trim();
  if (!cleaned) return '';
  if (cleaned.length > 512) {
    throw new Error('Alert webhook URL exceeds 512 characters.');
  }
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error('Invalid alert webhook URL format.');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('Alert webhook URL must use HTTPS (e.g. https://ntfy.sh/your-topic).');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Alert webhook URL must not embed credentials.');
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    !host ||
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host === '::1' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    throw new Error('Alert webhook URL cannot target localhost or internal network hosts.');
  }
  return parsed.toString();
}
