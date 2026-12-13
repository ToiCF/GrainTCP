import { dial } from './dial.mjs';
import { parseClientHello } from './tls.mjs';
import { wsResponse } from './http.mjs';

const CONFIG = { chunk: 64 * 1024, pack: 32 * 1024, direct: 8 * 1024, high: 2 * 1024 * 1024, low: 512 * 1024, upPack: 20 * 1024, maxED: 8 * 1024, concur: 4 };

const toU8 = d => d instanceof Uint8Array ? d : ArrayBuffer.isView(d) ? new Uint8Array(d.buffer, d.byteOffset, d.byteLength) : new Uint8Array(d);
const queue = cap => { const q = []; let bytes = 0; return {
  get empty() { return q.length === 0; }, get bytes() { return bytes; }, clear() { q.length = 0; bytes = 0; },
  sow(d) { const u = toU8(d); if (!u.length) return true; if (bytes + u.length > cap) return false; q.push(u); bytes += u.length; return true; },
  take() { const d = q.shift(); if (d) bytes -= d.length; return d || null; },
  bundle(first) { let d = first || this.take(); if (!d) return [null, false]; if (d.length >= cap || q.length === 0) return [d, false]; const out = new Uint8Array(Math.min(cap, d.length + bytes)); let o = 0; out.set(d, o); o += d.length; while (q.length && o + q[0].length <= cap) { const x = this.take(); out.set(x, o); o += x.length; } return [out.subarray(0, o), true]; }
}; };
const addr = (t, b) => t === 1 ? [...b].join('.') : t === 2 ? new TextDecoder().decode(b) : Array.from({ length: 8 }, (_, i) => ((b[i * 2] << 8) | b[i * 2 + 1]).toString(16)).join(':');
const vlessHead = d => { if (d.length < 18 || d[0] !== 1) return null; const commandAt = 18 + d[17]; if (commandAt >= d.length || d[commandAt] !== 1 || commandAt + 4 > d.length) return null; const p = (d[commandAt + 1] << 8) | d[commandAt + 2], t = d[commandAt + 3]; let l, o = commandAt + 4; if (t === 1) l = 4; else if (t === 2) { if (o >= d.length) return null; l = d[o++]; } else if (t === 3) l = 16; else return null; if (o + l > d.length) return null; return { host: addr(t, d.subarray(o, o + l)), port: p, rest: d.subarray(o + l) }; };

async function downlink(readable, server, tls) { const r = readable.getReader(); let buf = new Uint8Array(CONFIG.pack), fill = 0, timer = 0; const flush = () => { if (timer) { clearTimeout(timer); timer = 0; } if (fill) { server.send(buf.subarray(0, fill)); fill = 0; } }; try { for (;;) { const { done, value } = await r.read(); if (done) break; const v = toU8(value); tls.feed(v); if (v.length >= CONFIG.direct) { flush(); server.send(v); } else { if (fill + v.length > buf.length) flush(); buf.set(v, fill); fill += v.length; timer ||= setTimeout(flush, 0); } } } catch {} finally { flush(); try { r.releaseLock(); } catch {} } }

export async function ws(req, env, out = {}) {
  const [client, server] = Object.values(new WebSocketPair()); server.accept({ allowHalfOpen: true }); server.binaryType = 'arraybuffer';
  const fetcher = out.connect ? out : req.fetcher; const proxy = env.PROXYIP || ''; const q = queue(8 * 1024 * 1024); const tls = parseClientHello(); let socket, writer, busy = false, closed = false;
  const stop = () => { if (closed) return; closed = true; q.clear(); try { writer?.releaseLock(); } catch {} try { socket?.close(); } catch {} try { server.close(); } catch {} };
  const drain = async () => { if (busy || closed) return; busy = true; try { for (;;) { const [d] = q.bundle(); if (!d) break; if (!socket) { const h = vlessHead(d); if (!h) return stop(); server.send(Uint8Array.of(1, 0)); socket = await dial(fetcher, h.host, h.port, proxy, CONFIG.concur); writer = socket.writable.getWriter(); tls.up(h.rest); if (h.rest.length) await writer.write(h.rest); downlink(socket.readable, server, tls).finally(stop); } else await writer.write(d); } } catch { stop(); } finally { busy = false; if (!q.empty && !closed) drain(); } };
  const ed = req.headers.get('sec-websocket-protocol'); if (ed && ed.length <= CONFIG.maxED * 4 / 3 + 4) { try { q.sow(Uint8Array.fromBase64(ed, { alphabet: 'base64url' })); drain(); } catch { stop(); } }
  server.addEventListener('message', e => { if (!closed && q.sow(e.data)) drain(); else stop(); }); server.addEventListener('close', stop); server.addEventListener('error', stop);
  return wsResponse(client);
}
