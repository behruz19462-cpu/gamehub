const CACHE = 'gh-v1';
self.addEventListener('install', e => { e.waitUntil(caches.open(CACHE).then(c => c.add('/'))); self.skipWaiting(); });
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  const image = /^\/api\/(games\/\w+\/cover|promo\/\w+\/image)$/.test(u.pathname);
  if (u.pathname !== '/' && !image) return;
  e.respondWith(caches.open(CACHE).then(async c => {
    const key = image ? e.request : '/';
    const hit = await c.match(key);
    if (image && hit) return hit; // rasm qurilmadan olinadi
    try {
      const r = await fetch(e.request);
      if (r.ok) c.put(key, r.clone());
      return r;
    } catch (err) { if (hit) return hit; throw err; } // oflayn
  }));
});
