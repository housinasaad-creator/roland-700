// Opens the encrypted files on this device, once the private link has left its key here.
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', json: 'application/json', jpg: 'image/jpeg', png: 'image/png', svg: 'image/svg+xml' };
const enc = new TextEncoder();
const bytes = (b64) => Uint8Array.from(atob(b64.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url); const scope = new URL(self.registration.scope);
  if (url.origin !== scope.origin || !url.pathname.startsWith(scope.pathname) || !['GET', 'HEAD'].includes(e.request.method)) return;
  let rel = decodeURIComponent(url.pathname.slice(scope.pathname.length));
  if (rel === '' || rel.endsWith('/')) rel += 'index.html';
  if (rel === 'sw.js' || rel.startsWith('f/')) return;
  e.respondWith(serve(e.request, url, rel));
});

async function readKey() {
  const hit = await (await caches.open('r705-lock')).match('key');
  return hit ? hit.text() : null;
}

/** The plain bytes of one file, or null when this key does not have it */
async function open(k, rel, query) {
  const raw = bytes(k);
  const mac = await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const name = [...new Uint8Array(await crypto.subtle.sign('HMAC', mac, enc.encode(`name:${rel}`)))].slice(0, 16).map((b) => b.toString(16).padStart(2, '0')).join('');
  const res = await fetch(new URL(`f/${name}${query}`, self.registration.scope), { cache: 'no-cache' });
  if (!res.ok) return null;
  const buf = new Uint8Array(await res.arrayBuffer());
  const aes = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  try { return await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.subarray(0, 12) }, aes, buf.subarray(12)); } catch { return null; }
}

async function serve(request, url, rel) {
  const k = await readKey();
  if (!k) return fetch(request);
  const data = await open(k, rel, url.search);
  if (data) {
    const type = TYPES[rel.split('.').pop()] || 'application/octet-stream';
    return new Response(request.method === 'HEAD' ? null : data, { headers: { 'content-type': type } });
  }
  // a folder written without its closing slash
  if (!rel.includes('.') && await open(k, `${rel}/index.html`, '')) return Response.redirect(`${url.origin}${url.pathname}/${url.search}`, 301);
  return request.mode === 'navigate' ? fetch(request) : new Response('', { status: 404 });
}
