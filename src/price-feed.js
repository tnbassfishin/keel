/**
 * Keel Multi-Currency Live Exchange Rate Service (v1.1 — Zero-Cloudflare, Privacy-Safe, Offline Cache)
 * - Primary: https://mempool.space/api/v1/prices (nginx, CORS *, returns USD/EUR/GBP/CAD/CHF/AUD/JPY)
 * - Fallback: https://api.gemini.com/v1/pubticker/btcusd (istio-envoy, CORS, USD spot)
 * - Sends zero cookies, zero referrer, zero wallet identifiers
 * - Caches latest multi-currency rates in localStorage for instant offline PWA use
 */

import { BARK_CONSTANTS, SUPPORTED_FIAT_CURRENCIES } from './zero-loss-engine.js';

const CACHE_KEY = 'keel_btc_fiat_cache_v2';
const LEGACY_CACHE_KEY = 'keel_btc_usd_cache_v1';
const MIN_VALID_RATE = 500;
const MAX_VALID_RATE = 2_000_000_000;
const FETCH_TIMEOUT_MS = 6_000;

export const PRICE_ENDPOINTS = [
  {
    name: 'mempool.space',
    url: 'https://mempool.space/api/v1/prices',
    extractRates: (data) => {
      const rates = {};
      for (const code of Object.keys(SUPPORTED_FIAT_CURRENCIES)) {
        const val = Number(data?.[code]);
        if (isValidFiatRate(val)) rates[code] = Math.round(val * 100) / 100;
      }
      return rates;
    },
  },
  {
    name: 'gemini',
    url: 'https://api.gemini.com/v1/pubticker/btcusd',
    extractRates: (data) => {
      const usd = Number(data?.last);
      return isValidFiatRate(usd) ? { USD: Math.round(usd * 100) / 100 } : {};
    },
  },
];

export function isValidFiatRate(val) {
  const n = Number(val);
  return Number.isFinite(n) && n >= MIN_VALID_RATE && n <= MAX_VALID_RATE;
}

/** Backwards-compatible alias for USD validation */
export function isValidBtcUsdRate(val) {
  const n = Number(val);
  return Number.isFinite(n) && n >= 1_000 && n <= 100_000_000;
}

export function loadCachedFiatRates(storage = typeof localStorage !== 'undefined' ? localStorage : null) {
  if (!storage) return null;
  try {
    const raw = storage.getItem(CACHE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed?.rates && isValidFiatRate(parsed.rates.USD)) {
        return {
          rates: parsed.rates,
          rate: Number(parsed.rates.USD),
          source: String(parsed.source || 'cached'),
          updatedAt: Number(parsed.updatedAt || 0),
        };
      }
    }
    // Backwards-compatible read of v1.0 USD cache
    const legacy = storage.getItem(LEGACY_CACHE_KEY);
    if (legacy) {
      const parsed = JSON.parse(legacy);
      if (isValidBtcUsdRate(parsed?.rate)) {
        const rate = Number(parsed.rate);
        return {
          rates: { USD: rate },
          rate,
          source: String(parsed.source || 'cached'),
          updatedAt: Number(parsed.updatedAt || 0),
        };
      }
    }
    return null;
  } catch {
    return null;
  }
}

export function loadCachedBtcUsdRate(storage = typeof localStorage !== 'undefined' ? localStorage : null) {
  return loadCachedFiatRates(storage);
}

export function saveCachedFiatRates(entry, storage = typeof localStorage !== 'undefined' ? localStorage : null) {
  if (!storage || !entry?.rates || !isValidFiatRate(entry.rates.USD)) return;
  try {
    const payload = {
      rates: entry.rates,
      rate: Number(entry.rates.USD),
      source: String(entry.source || 'live'),
      updatedAt: Number(entry.updatedAt || Date.now()),
    };
    storage.setItem(CACHE_KEY, JSON.stringify(payload));
    // Keep legacy key populated for smooth continuity
    storage.setItem(
      LEGACY_CACHE_KEY,
      JSON.stringify({ rate: payload.rate, source: payload.source, updatedAt: payload.updatedAt })
    );
  } catch {
    // ignore quota errors
  }
}

export function getRateForCurrency(priceState, currency = 'USD') {
  const code = SUPPORTED_FIAT_CURRENCIES[currency] ? currency : 'USD';
  const direct = priceState?.rates?.[code];
  if (isValidFiatRate(direct)) return { code, rate: Number(direct), available: true };
  const usd = priceState?.rates?.USD || priceState?.rate || BARK_CONSTANTS.BTC_USD_RATE;
  return { code: 'USD', rate: Number(usd), available: code === 'USD' };
}

/**
 * Fetch live BTC spot rates across USD/EUR/GBP/CAD/CHF/AUD/JPY from non-Cloudflare endpoints.
 * Returns { rates, rate (USD), status: 'live' | 'cached' | 'fallback', source, updatedAt }.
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
        const rates = ep.extractRates(data);
        if (isValidBtcUsdRate(rates.USD)) {
          const entry = {
            rates,
            rate: rates.USD,
            status: 'live',
            source: ep.name,
            updatedAt: Date.now(),
          };
          saveCachedFiatRates(entry, storage);
          return entry;
        }
      } catch {
        // try next endpoint
      }
    }
  }

  const cached = loadCachedFiatRates(storage);
  if (cached) {
    return {
      rates: cached.rates,
      rate: cached.rate,
      status: 'cached',
      source: cached.source,
      updatedAt: cached.updatedAt,
    };
  }

  return {
    rates: { USD: BARK_CONSTANTS.BTC_USD_RATE },
    rate: BARK_CONSTANTS.BTC_USD_RATE,
    status: 'fallback',
    source: 'static',
    updatedAt: 0,
  };
}
