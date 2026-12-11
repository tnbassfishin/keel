/**
 * Keel Live BTC/USD Exchange Rate Service (Zero-Cloudflare, Privacy-Safe, Offline Fallback)
 * - Primary: https://mempool.space/api/v1/prices (nginx, CORS *, Bitcoin-native)
 * - Fallback: https://api.gemini.com/v1/pubticker/btcusd (istio-envoy, CORS)
 * - Sends zero cookies, zero referrer, zero wallet identifiers
 * - Caches last live rate in localStorage for instant offline PWA use
 */

import { BARK_CONSTANTS } from './zero-loss-engine.js';

const CACHE_KEY = 'keel_btc_usd_cache_v1';
const MIN_VALID_USD = 1_000;
const MAX_VALID_USD = 100_000_000;
const FETCH_TIMEOUT_MS = 6_000;

export const PRICE_ENDPOINTS = [
  {
    name: 'mempool.space',
    url: 'https://mempool.space/api/v1/prices',
    extractUsd: (data) => Number(data?.USD),
  },
  {
    name: 'gemini',
    url: 'https://api.gemini.com/v1/pubticker/btcusd',
    extractUsd: (data) => Number(data?.last),
  },
];

export function isValidBtcUsdRate(val) {
  const n = Number(val);
  return Number.isFinite(n) && n >= MIN_VALID_USD && n <= MAX_VALID_USD;
}

export function loadCachedBtcUsdRate(storage = typeof localStorage !== 'undefined' ? localStorage : null) {
  if (!storage) return null;
  try {
    const raw = storage.getItem(CACHE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!isValidBtcUsdRate(parsed?.rate)) return null;
    return {
      rate: Number(parsed.rate),
      source: String(parsed.source || 'cached'),
      updatedAt: Number(parsed.updatedAt || 0),
    };
  } catch {
    return null;
  }
}

export function saveCachedBtcUsdRate(entry, storage = typeof localStorage !== 'undefined' ? localStorage : null) {
  if (!storage || !isValidBtcUsdRate(entry?.rate)) return;
  try {
    storage.setItem(
      CACHE_KEY,
      JSON.stringify({
        rate: Number(entry.rate),
        source: String(entry.source || 'live'),
        updatedAt: Number(entry.updatedAt || Date.now()),
      })
    );
  } catch {
    // ignore quota errors
  }
}

/**
 * Fetch live BTC/USD spot price from non-Cloudflare public endpoints with graceful offline fallback.
 * Returns { rate, status: 'live' | 'cached' | 'fallback', source, updatedAt }.
 */
export async function fetchLiveBtcUsdRate({
  fetchImpl = typeof fetch === 'function' ? fetch : null,
  storage = typeof localStorage !== 'undefined' ? localStorage : null,
} = {}) {
  if (fetchImpl) {
    for (const ep of PRICE_ENDPOINTS) {
      try {
        const res = await fetchImpl(ep.url, {
          method: 'GET',
          credentials: 'omit',
          referrerPolicy: 'no-referrer',
          signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(FETCH_TIMEOUT_MS) : undefined,
        });
        if (!res.ok) continue;
        const data = await res.json();
        const usd = ep.extractUsd(data);
        if (isValidBtcUsdRate(usd)) {
          const entry = {
            rate: Math.round(usd * 100) / 100,
            status: 'live',
            source: ep.name,
            updatedAt: Date.now(),
          };
          saveCachedBtcUsdRate(entry, storage);
          return entry;
        }
      } catch {
        // try next endpoint
      }
    }
  }

  const cached = loadCachedBtcUsdRate(storage);
  if (cached) {
    return {
      rate: cached.rate,
      status: 'cached',
      source: cached.source,
      updatedAt: cached.updatedAt,
    };
  }

  return {
    rate: BARK_CONSTANTS.BTC_USD_RATE,
    status: 'fallback',
    source: 'static',
    updatedAt: 0,
  };
}
