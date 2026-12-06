/*
 * CyberKit service worker.
 *
 * The app is local-first and every tool keeps its state in the browser, so the
 * offline target is the shell plus successful static pages already visited.
 * Hashed Next assets are cached on first use; navigations use network-first
 * and only cache HTTP 2xx HTML documents. API routes, encrypted /share/ links,
 * and Next RSC/prefetch payloads are never cached.
 */

const CACHE = 'cyberkit-shell-v2';
const MAX_CACHE_ENTRIES = 80;
const SHELL = ['/', '/dashboard', '/audit', '/workspaces', '/manifest.webmanifest'];

async function trimCache(cacheName) {
  const cache = await caches.open(cacheName);
  const keys = await cache.keys();
  if (keys.length <= MAX_CACHE_ENTRIES) return;
  const excess = keys.slice(0, keys.length - MAX_CACHE_ENTRIES);
  await Promise.all(excess.map((req) => cache.delete(req)));
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(SHELL)).catch(() => undefined)
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((key) => key !== CACHE).map((key) => caches.delete(key)))
    )
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/share/')) return;
  if (
    request.headers.get('RSC') ||
    request.headers.get('Next-Router-Prefetch') ||
    url.searchParams.has('_rsc')
  ) {
    return;
  }

  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request)
        .then((response) => {
          const contentType = response.headers.get('content-type') || '';
          if (response.ok && contentType.includes('text/html')) {
            const copy = response.clone();
            caches
              .open(CACHE)
              .then((cache) => cache.put(request, copy).then(() => trimCache(CACHE)))
              .catch(() => undefined);
          }
          return response;
        })
        .catch(async () => {
          const cached = await caches.match(request);
          return cached || caches.match('/dashboard') || Response.error();
        })
    );
    return;
  }

  event.respondWith(
    caches.match(request).then((cached) => {
      if (cached) return cached;
      return fetch(request).then((response) => {
        if (response.ok && (url.pathname.startsWith('/_next/static/') || url.pathname.startsWith('/icon'))) {
          const copy = response.clone();
          caches
            .open(CACHE)
            .then((cache) => cache.put(request, copy).then(() => trimCache(CACHE)))
            .catch(() => undefined);
        }
        return response;
      });
    })
  );
});
