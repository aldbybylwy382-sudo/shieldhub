/* ShieldHub Progressive Web App Service Worker
   Security-first: caches ONLY public static assets (CSS/JS/icons).
   Never caches authenticated HTML pages or API responses to preserve multi-tenant isolation. */

const CACHE_NAME = 'shieldhub-static-v1';
const STATIC_ASSETS = [
  '/static/css/shieldhub.css',
  '/static/js/shieldhub.js',
  '/static/img/logo.svg',
  '/static/img/icon-192.png',
  '/static/img/icon-512.png',
  '/static/manifest.json'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(STATIC_ASSETS)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);

  // Cache-first ONLY for /static/ assets
  if (url.origin === self.location.origin && url.pathname.startsWith('/static/')) {
    event.respondWith(
      caches.match(req).then((cached) => {
        if (cached) return cached;
        return fetch(req).then((resp) => {
          if (resp && resp.status === 200) {
            const copy = resp.clone();
            caches.open(CACHE_NAME).then((c) => c.put(req, copy));
          }
          return resp;
        });
      })
    );
    return;
  }

  // Network-only for authenticated pages; show clean Arabic offline screen if offline
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req).catch(() => new Response(
        '<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ShieldHub — غير متصل</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0B1220;color:#F3F6FA;font-family:Arial,sans-serif;text-align:center;padding:1.5rem}.box{max-width:420px;background:#111C2E;border:1px solid rgba(0,200,215,.35);border-radius:16px;padding:2rem}h1{color:#00C8D7;margin-top:0}button{margin-top:1rem;padding:.7rem 1.4rem;border:0;border-radius:10px;background:#00C8D7;color:#0B1220;font-weight:700;cursor:pointer}</style></head><body><div class="box"><h1>ShieldHub</h1><p>لا يوجد اتصال بالإنترنت حالياً. يرجى التحقق من الشبكة والمحاولة مرة أخرى.</p><button onclick="location.reload()">إعادة المحاولة</button></div></body></html>',
        { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8' } }
      ))
    );
  }
});
