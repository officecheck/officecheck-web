// OfficeCheck service worker: lets the app open fast and install on the home screen.
// It never stores attendance data; check-ins always go straight to the server.
const CACHE = 'officecheck-v6';
const SHELL = ['./', './index.html', './config.js', './manifest.json', './icons/icon-192.png', './icons/apple-touch-icon.png'];
const CDN = 'https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2';

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  const sameOrigin = url.origin === location.origin;
  if (!sameOrigin && !req.url.startsWith(CDN)) return;          // Supabase and everything else: straight to the network
  if (sameOrigin && /\/admin(\.html)?\/?$/.test(url.pathname)) return; // admin page is not cached
  // Network first (so updates show at once), cached copy when offline
  e.respondWith(fetch(req).then(res => {
    if (res.ok) { const copy = res.clone(); caches.open(CACHE).then(c => c.put(req, copy)); }
    return res;
  }).catch(() => caches.match(req, { ignoreSearch: sameOrigin }).then(r => r || caches.match('./index.html'))));
});
