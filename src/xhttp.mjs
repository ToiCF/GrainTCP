import { utf8ToBytes } from '@noble/hashes/utils.js';

const enc = new TextEncoder();
const dec = new TextDecoder();
const concat = (...parts) => { const n = parts.reduce((s, p) => s + p.length, 0), out = new Uint8Array(n); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
const rand = n => { const x = new Uint8Array(n); crypto.getRandomValues(x); return x; };
const u16 = n => Uint8Array.of(n >>> 8, n & 255);
const readU16 = (b, o) => (b[o] << 8) | b[o + 1];
const b64 = b => { let s = ''; for (const x of b) s += String.fromCharCode(x); return btoa(s).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', ''); };
const fromB64 = s => { const p = s.replaceAll('-', '+').replaceAll('_', '/').padEnd(Math.ceil(s.length / 4) * 4, '='); const x = atob(p), b = new Uint8Array(x.length); for (let i = 0; i < x.length; i++) b[i] = x.charCodeAt(i); return b; };

export const XHTTP = Object.freeze({ STREAM_ONE: 'stream-one', STREAM_UP: 'stream-up', PACKET_UP: 'packet-up' });

export function randomSessionId(length = 16) { return b64(rand(length)); }
export function appendPath(path, value) { return path.endsWith('/') ? path + value : `${path}/${value}`; }

export function extractMeta(req, path, { sessionPlacement = 'path', seqPlacement = 'path', sessionKey = 'session', seqKey = 'seq' } = {}) {
  const q = new URL(req.url).searchParams;
  const get = (placement, key, index) => placement === 'path' ? new URL(req.url).pathname.slice(path.length).split('/').filter(Boolean)[index] || '' : placement === 'query' ? q.get(key) || '' : req.headers.get(key) || '';
  const session = get(sessionPlacement, sessionKey, 0);
  const seq = get(seqPlacement, seqKey, sessionPlacement === 'path' ? 1 : 0);
  return { session, seq };
}

export function makePadding(n = 128) { return 'x'.repeat(n); }
export function xhttpHeaders(mode = XHTTP.STREAM_ONE) {
  const h = { 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no', 'X-Padding': makePadding() };
  if (mode !== XHTTP.PACKET_UP) h['Content-Type'] = 'text/event-stream';
  return h;
}

export function frameStream(readable) {
  const r = readable.getReader();
  return new ReadableStream({ async pull(controller) { const { done, value } = await r.read(); if (done) controller.close(); else controller.enqueue(value); }, async cancel(reason) { await r.cancel(reason); } });
}

export function makePacketPath(path, session, seq) { return appendPath(appendPath(path, session), String(seq)); }
export { concat, readU16, u16, b64, fromB64, enc, dec, utf8ToBytes };
