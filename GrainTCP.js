const CFG = { id: '2523c510-9ff0-415b-9582-93949bfae7e3', chunk: 64 * 1024, dnPack: 32 * 1024, dnTail: 512, dnDirect: 8 * 1024, dnHigh: 2 * 1024 * 1024, dnLow: 512 * 1024, upPack: 20 * 1024, maxED: 8 * 1024, concur: 4, proxyIP: '', tls: 1 };
import { connect as sockConnect } from 'cloudflare:sockets';
// 免费计划下单个 Worker 调用的 CPU 预算会被大流量耗尽（exceededCpu → 断流）。绑定 RELAY 时把 WebSocket 交给按 colo 共享的
// Durable Object：DO 每条入站消息/请求都把 CPU 预算重置为 30s，Worker 只透传 101 响应，不再参与逐帧转发。
export class GrainRelay { constructor(state, env) { this.env = env; } fetch(req) { return ws(req, this.env, { connect: sockConnect }); } }
// 延迟/稳定平衡：默认 / 走 DO（大流量不断流）；只有 pathname 为 /lite 才直接在 Worker 内转发，省掉 Worker→DO 一跳，
// 但长时间大流量可能触发免费计划 CPU 上限。DO 不可用（免费 duration 额度耗尽/过载/异常）时退回直连，节点不至于整体断开。
// 注意：DO stub 绑定创建它的请求，不能跨请求缓存。
const viaDO = async (req, env) => { try { const res = await env.RELAY.get(env.RELAY.idFromName('colo:' + (req.cf?.colo || 'x'))).fetch(req); if (res?.status === 101) return res; } catch {} return ws(req, env); };
const route = (req, env = {}) => { if (req.headers.get('Upgrade')?.toLowerCase() !== 'websocket') return new Response('GrainTCP ready'); return env.RELAY && !/^\/lite\/?$/.test(new URL(req.url).pathname) ? viaDO(req, env) : ws(req, env); };
export default { fetch: route }; const hex = c => (c > 64 ? c + 9 : c) & 0xF;
const idB = new Uint8Array(16), dec = new TextDecoder(); for (let i = 0, p = 0, c, h; i < 16; i++) { c = CFG.id.charCodeAt(p++); c === 45 && (c = CFG.id.charCodeAt(p++)); h = hex(c); c = CFG.id.charCodeAt(p++); c === 45 && (c = CFG.id.charCodeAt(p++)); idB[i] = h << 4 | hex(c); }
const [I0, I1, I2, I3, I4, I5, I6, I7, I8, I9, I10, I11, I12, I13, I14, I15] = idB;
const matchID = c => c[1] === I0 && c[2] === I1 && c[3] === I2 && c[4] === I3 && c[5] === I4 && c[6] === I5 && c[7] === I6 && c[8] === I7 && c[9] === I8 && c[10] === I9 && c[11] === I10 && c[12] === I11 && c[13] === I12 && c[14] === I13 && c[15] === I14 && c[16] === I15;
const addr = (t, b) => t === 1 ? `${b[0]}.${b[1]}.${b[2]}.${b[3]}` : t === 3 ? dec.decode(b) : Array.from({ length: 8 }, (_, i) => ((b[i * 2] << 8) | b[i * 2 + 1]).toString(16)).join(':');
const sprout = (f, h, p, s = f.connect({ hostname: h, port: p })) => s.opened.then(() => s);
const raceSprout = (f, h, p) => { if (!f?.connect) return Promise.reject(new Error('connect unavailable')); if (CFG.concur <= 1) return sprout(f, h, p); const ts = Array(CFG.concur).fill().map(() => sprout(f, h, p)); return Promise.any(ts).then(w => { ts.forEach(t => t.then(s => s !== w && s.close(), () => {})); return w; }); };
const proxyList = raw => String(raw || '').split(',').map(s => s.trim()).filter(Boolean).map(v => { let h = v, p = 443; if (v.startsWith('[')) { const m = /^\[([^\]]+)\](?::(\d+))?$/.exec(v); if (!m) return null; h = m[1]; p = +(m[2] || 443); } else { const i = v.lastIndexOf(':'); if (i > -1 && /^\d+$/.test(v.slice(i + 1))) { h = v.slice(0, i); p = +v.slice(i + 1); } } return h && p > 0 && p < 65536 ? { h, p } : null; }).filter(Boolean);
const dial = async (f, h, p, rawProxy) => { try { return await raceSprout(f, h, p); } catch (e) { const ps = proxyList(rawProxy); if (!ps.length) throw e; let last = e; for (let i = 0; i < ps.length; i += CFG.concur) { try { const batch = ps.slice(i, i + CFG.concur), ts = batch.map(x => sprout(f, x.h, x.p)); const w = await Promise.any(ts); ts.forEach(t => t.then(s => s !== w && s.close(), () => {})); return w; } catch (x) { last = x; } } throw last; } };
const parseAddr = (b, o, t) => { const l = t === 3 ? b[o++] : t === 1 ? 4 : t === 4 ? 16 : null; if (l === null) return null; const n = o + l; return n > b.length ? null : { targetAddrBytes: b.subarray(o, n), dataOffset: n }; };
const relay = c => { if (c.length < 24 || !matchID(c)) return null; let o = 19 + c[17]; const p = (c[o] << 8) | c[o + 1]; let t = c[o + 2]; if (t !== 1) t += 1; const a = parseAddr(c, o + 3, t); return a ? { addrType: t, ...a, port: p } : null; };
const mkK = (cap, cpy = 0) => { let q = [], h = 0, b = 0, buf = null;
  const e = () => h >= q.length, trim = () => { h > 32 && h * 2 >= q.length && (q = q.slice(h), h = 0); }, clear = () => { q = []; h = 0; b = 0; };
  const take = () => { if (e()) return null; const d = q[h]; q[h++] = undefined; b -= d.byteLength; trim(); return d; };
  const sow = d => { const n = d?.byteLength || 0; return !n || (q.push(d), b += n, 1); };
  const pack = d => { d ||= take(); if (!d || e()) return [d, 0];
    let n = d.byteLength, j = h; while (j < q.length) { const x = q[j], nn = n + x.byteLength; if (nn > cap) break; n = nn; j++; }
    if (j === h) return [d, 0]; const out = buf ||= new Uint8Array(cap); out.set(d);
    for (let o = d.byteLength; h < j;) { const x = q[h]; q[h++] = undefined; b -= x.byteLength; out.set(x, o); o += x.byteLength; }
    trim(); const u = out.subarray(0, n); return [cpy ? u.slice() : u, 1]; };
  return { e, get b() { return b; }, clear, take, sow, pack }; };
const mkQ = cap => { const k = mkK(cap); return { get empty() { return k.e(); }, clear: k.clear, sow: k.sow, bundle: d => k.pack(d) }; };
// TLS 记录跟踪：只在客户端首包是 ClientHello、且服务端回的是合法 TLS 记录时启用；
// readAtLeast 只索要“当前记录剩余字节”，这些字节服务端必然会发，不会把小回包憋住。
const mkTls = () => { let st = CFG.tls ? 2 : 0, need = 0, hb = 0, h3 = 0;
  return { get on() { return st === 1; }, up(u) { st === 2 && u.byteLength && (st = u[0] === 22 && u[1] === 3 ? 1 : 0); },
    min() { return st !== 1 ? 1 : need || (hb ? 5 - hb : 1); },
    feed(v) { if (st === 2) st = 0; if (st !== 1) return; for (let i = 0, n = v.length; i < n;) { if (need) { const t = Math.min(need, n - i); need -= t; i += t; continue; }
      const c = v[i++]; if (hb === 0) { if (c < 20 || c > 24) return void (st = 0); hb = 1; } else if (hb === 1) { if (c !== 3) return void (st = 0); hb = 2; }
      else if (hb === 2) { if (c > 4) return void (st = 0); hb = 3; } else if (hb === 3) { h3 = c; hb = 4; } else { const l = h3 << 8 | c; if (l > 18432) return void (st = 0); need = l; hb = 0; } } } }; };
// 下行：读块直接拷进一个复用的聚合缓冲（一次拷贝），大块直接 send；WebSocket.send 在调用时同步拷贝，
// 所以聚合缓冲和读缓冲都可以立即复用，不再 slice / 新分配。
const mill = async (rd, w, tls) => { let r, byob = 1; try { r = rd.getReader({ mode: 'byob' }); } catch { r = rd.getReader(); byob = 0; }
  const ral = byob && typeof r.readAtLeast === 'function', cap = CFG.dnPack, tail = CFG.dnTail, big = CFG.dnDirect, acc = new Uint8Array(cap); let fill = 0, tp = 0, buf = new ArrayBuffer(CFG.chunk);
  const reap = () => { tp && (clearTimeout(tp), tp = 0); fill && (w.send(acc.subarray(0, fill)), fill = 0); };
  try { for (;;) { const min = tls.min(), view = byob ? new Uint8Array(buf, 0, CFG.chunk) : null;
      const { done, value: v } = !byob ? await r.read() : ral && min > 1 ? await r.readAtLeast(Math.min(min, CFG.chunk), view) : await r.read(view);
      const n = v?.byteLength || 0; if (n) { byob && (buf = v.buffer); tls.feed(v);
        if (n >= big) { reap(); w.send(v); } else { fill + n > cap && reap(); acc.set(v, fill); fill += n; cap - fill < tail ? reap() : tp ||= setTimeout(reap, 0); } }
      if (done) break;
      // 背压：WebSocket.send 没有回压信号，但 bufferedAmount 可用（线上实测会随 send 增长、随发送回落）。
      // 超过高水位就暂停读 socket，避免整条流把队列堆满后被 exceededMemory 杀掉，也不再为排队数据空耗 CPU。
      if (w.bufferedAmount > CFG.dnHigh) { reap(); while (w.bufferedAmount > CFG.dnLow && w.readyState === 1) await new Promise(res => setTimeout(res, 5)); } } } catch {} finally { try { reap(); } catch {} try { r.releaseLock(); } catch {} } };
const ws = async (req, env, out) => {
  const [client, server] = Object.values(new WebSocketPair()); server.accept({ allowHalfOpen: true }); server.binaryType = 'arraybuffer'; const fetcher = out || req.fetcher, rawProxy = env.PROXYIP || CFG.proxyIP;
  const edStr = req.headers.get('sec-websocket-protocol'); const ed = edStr && edStr.length <= CFG.maxED * 4 / 3 + 4 ? /** @type {*} */ (Uint8Array).fromBase64(edStr, { alphabet: 'base64url' }) : null; let curW = null, sock = null, closed = false, busy = false;
  const uq = mkQ(CFG.upPack), tls = mkTls();
  const wither = () => { if (closed) return; closed = true; uq.clear(); try { curW?.releaseLock(); } catch {} try { sock?.close(); } catch {} try { server.close(); } catch {} };
  const toU8 = d => d instanceof Uint8Array ? d : ArrayBuffer.isView(d) ? new Uint8Array(d.buffer, d.byteOffset, d.byteLength) : new Uint8Array(d);
  const sow = d => { const u = toU8(d), n = u.byteLength; if (!n) return 1; if (uq.sow(u)) return 1; wither(); return 0; };
  const thresh = async () => { if (busy || closed) return; busy = true; try { for (;;) {
    if (closed) break; if (!sock) { const [d] = uq.bundle(); if (!d) break; const r = relay(d); if (!r) throw wither(); server.send(new Uint8Array([d[0], 0])); const host = addr(r.addrType, r.targetAddrBytes), port = r.port, payload = d.subarray(r.dataOffset); sock = await dial(fetcher, host, port, rawProxy); if (!sock) throw wither(); curW = sock.writable.getWriter(); const [first] = uq.bundle(payload); first?.byteLength && (tls.up(first), await curW.write(first)); mill(sock.readable, server, tls).finally(() => wither()); continue; }
    const [d] = uq.bundle(); if (!d) break; tls.up(d); await curW.write(d);
  } } catch { wither(); } finally { busy = false; !uq.empty && !closed && thresh(); } };
  if (ed && sow(ed)) thresh();
  server.addEventListener('message', e => { closed || (sow(e.data) && thresh()); });
  server.addEventListener('close', () => wither()); server.addEventListener('error', () => wither());
  return new Response(null, { status: 101, webSocket: client, headers: { 'Sec-WebSocket-Extensions': '' } }); };
