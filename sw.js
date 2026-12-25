const CACHE = 'jcf-lanzador-1.76';
const BASE = ['./', 'index.html', 'manifest.webmanifest', 'icon-512.png', 'icon-192.png', 'icon-maskable-512.png', 'apple-touch-icon.png', 'favicon-32.png', 'logo-jcf.svg', 'efirma/forge.min.js', 'efirma/efirma.js'];
self.addEventListener('install', e => { e.waitUntil(caches.open(CACHE).then(c => c.addAll(BASE.map(u => new Request(u, { cache: 'reload' })))).then(() => self.skipWaiting())); });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x !== CACHE).map(x => caches.delete(x)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  /* Red primero; si la red tarda más de 3 s y hay copia guardada, se abre la copia (la red la actualiza para la próxima vez) */
  const red = fetch(e.request, { cache: 'no-cache' }).then(r => { if (r.ok) { const c = r.clone(); caches.open(CACHE).then(x => x.put(e.request, c)); } return r; });
  const lenta = new Promise(res => setTimeout(res, 3000)).then(() => caches.match(e.request)).then(c => c || red);
  e.respondWith(Promise.race([red.catch(() => caches.match(e.request)), lenta]));
});
