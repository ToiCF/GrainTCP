import { ws as relayWs } from './relay.mjs';
import { extractMeta, XHTTP, xhttpHeaders } from './xhttp.mjs';
import { viaDOHttp } from './route.mjs';

const text = s => new TextEncoder().encode(s);
const concat = (...p) => { const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length; } return o; };

async function streamOne(req) {
  if (req.method !== 'POST') return new Response('method', { status: 405 });
  const body = req.body || new ReadableStream();
  const out = new TransformStream();
  const response = new Response(out.readable, { status: 200, headers: xhttpHeaders(XHTTP.STREAM_ONE) });
  const reader = body.getReader(), writer = out.writable.getWriter();
  (async () => { try { for (;;) { const { done, value } = await reader.read(); if (done) break; await writer.write(value); } } catch {} finally { try { await writer.close(); } catch {} } })();
  return response;
}

export async function http(req, env = {}, out = {}) {
  const path = new URL(req.url).pathname;
  if (path.startsWith('/xh')) return streamOne(req);
  if (path.endsWith('/Tun')) return new Response(null, { status: 200, headers: { 'content-type': 'application/grpc' } });
  return new Response(text('GrainTCP ready'));
}

export async function handleHttp(req, env = {}, protocolHandler) {
  const handler = protocolHandler || (request => http(request, env));
  return viaDOHttp(req, env, handler);
}
export function isCarrierRequest(req) { const path = new URL(req.url).pathname; return req.method === 'POST' && (path.startsWith('/xh') || path.endsWith('/Tun')); }
export { extractMeta, XHTTP, xhttpHeaders, concat, relayWs };