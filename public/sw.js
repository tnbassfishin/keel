/**
 * Keel Offline PWA Service Worker
 * - Precaches the app shell and verified Bark WebAssembly binary for instant offline startup
 * - Subpath-safe (works at both `/` and `/keel/` via registration scope)
 * - Strictly NEVER caches cross-origin requests, Watchtower API calls, or non-GET requests
 */

const APP_VERSION = 'v1.2.1';
const WASM_HASH_PREFIX = 'b0d70f9e2f81';
const CACHE_NAME = `keel-shell-${APP_VERSION}-${WASM_HASH_PREFIX}`;

const PRECACHE_REL_PATHS = [
  '',
  'index.html',
  'theme-boot.js',
  'manifest.webmanifest',
  'favicon.svg',
  'keel-logo.svg',
  'keel-icon-192.png',
  'keel-icon-512.png',
  'apple-touch-icon.png',
  `bark_ffi_wasm_bg.wasm?v=${WASM_HASH_PREFIX}`,
];

function scopeUrl(rel) {
  return new URL(rel, self.registration.scope).toString();
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) =>
        Promise.allSettled(
          PRECACHE_REL_PATHS.map((rel) =>
            cache.add(new Request(scopeUrl(rel), { cache: 'reload' }))
          )
        )
      )
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k.startsWith('keel-shell-') && k !== CACHE_NAME)
            .map((k) => caches.delete(k))
        )
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  // Never intercept cross-origin APIs (Ark, Esplora, price feeds, remote Watchtower)
  if (url.origin !== self.location.origin) return;
  // Never cache local Watchtower API proxy or service worker script itself
  if (url.pathname.includes('/watchtower-api/') || url.pathname.endsWith('/sw.js')) return;

  // Navigation requests: network-first (bypassing browser 10-min HTTP cache), fallback to cached app shell when offline
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(new Request(req.url, { cache: 'no-cache' }))
        .then((res) => {
          if (res && res.ok) {
            const clone = res.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(scopeUrl('index.html'), clone));
          }
          return res;
        })
        .catch(() => caches.match(scopeUrl('index.html')).then((hit) => hit || caches.match(scopeUrl(''))))
    );
    return;
  }

  // Immutable hashed Vite bundles & verified WASM: cache-first for instant startup
  const isImmutable = url.pathname.includes('/assets/') || url.pathname.endsWith('.wasm');
  if (isImmutable) {
    event.respondWith(
      caches.match(req).then((cached) => {
        if (cached) return cached;
        return fetch(req).then((res) => {
          if (res && res.ok && res.type === 'basic') {
            const clone = res.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(req, clone));
          }
          return res;
        });
      })
    );
    return;
  }

  // Other same-origin static assets (icons, manifest): stale-while-revalidate
  event.respondWith(
    caches.match(req).then((cached) => {
      const networkFetch = fetch(req)
        .then((res) => {
          if (res && res.ok && res.type === 'basic') {
            const clone = res.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(req, clone));
          }
          return res;
        })
        .catch(() => cached);
      return cached || networkFetch;
    })
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if (client.url.startsWith(self.registration.scope) && 'focus' in client) {
          return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(self.registration.scope);
      }
      return undefined;
    })
  );
});
