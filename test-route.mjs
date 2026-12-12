// 路由回归：默认走 DO；只有 pathname 恰好为 /lite 才直连；DO 不可用（免费额度耗尽、过载、异常）时退回直连。
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const src = fs.readFileSync(new URL('./GrainTCP.js', import.meta.url), 'utf8')
  .replace(/^import .*$/m, '').replace(/^export class /m, 'class ').replace(/^export default[^;]+;/m, '');
class WebSocketPair {
  constructor() {
    const server = { accept() {}, addEventListener() {}, send() {}, close() {} };
    return [{ side: 'client' }, server];
  }
}
class Response {
  constructor(body, init = {}) { this.body = body; this.status = 200; Object.assign(this, init); }
}
const ctx = { TextDecoder, Uint8Array, ArrayBuffer, Promise, URL, AbortController, setTimeout, clearTimeout, WebSocketPair, Response };
vm.runInNewContext(src + '\nglobalThis.api = { route };', ctx);
const { route } = ctx.api;

const req = (path, colo = 'NRT') => ({ url: 'https://edge.invalid' + path, cf: { colo }, headers: { get: k => (k === 'Upgrade' ? 'websocket' : null) } });
const viaDO = { status: 101, via: 'DO' };
const relay = fetch => {
  const names = [];
  return { names, env: { RELAY: { idFromName: n => (names.push(n), n), get: () => ({ fetch }) } } };
};
const isDirect = res => res !== viaDO && res.status === 101 && res.webSocket?.side === 'client';

{ // 默认路径走 DO，并按入口 colo 选对象
  const r = relay(async () => viaDO);
  assert.equal(await route(req('/'), r.env), viaDO);
  assert.deepEqual(r.names, ['colo:NRT']);
}
for (const p of ['/?next=/lite', '/literature', '/x/lite']) { // 只是“包含 /lite”不算低延迟路径
  const r = relay(async () => viaDO);
  assert.equal(await route(req(p), r.env), viaDO, p);
}
for (const p of ['/lite', '/lite/', '/lite?ed=2048']) { // pathname 为 /lite（允许结尾斜杠）才直连，且不触碰 DO
  const r = relay(async () => viaDO);
  assert.ok(isDirect(await route(req(p), r.env)), p);
  assert.equal(r.names.length, 0, p);
}
{ // DO 调用失败（例如免费计划 duration 额度耗尽）时退回直连，而不是整条节点不可用
  const r = relay(async () => { throw new Error('Exceeded allowed duration in Durable Objects free tier'); });
  assert.ok(isDirect(await route(req('/'), r.env)));
}
{ // stub 创建阶段同步抛错也退回直连
  const env = { RELAY: { idFromName: n => n, get: () => { throw new Error('namespace unavailable'); } } };
  assert.ok(isDirect(await route(req('/'), env)));
}
{ // DO 没有完成 WebSocket 升级（非 101）同样退回直连
  const r = relay(async () => ({ status: 503 }));
  assert.ok(isDirect(await route(req('/'), r.env)));
}
{ // 普通 HTTP 请求返回伪装页，不触碰 DO
  const r = relay(async () => viaDO);
  const res = await route({ url: 'https://edge.invalid/', headers: { get: () => null } }, r.env);
  assert.equal(res.body, 'GrainTCP ready');
  assert.equal(r.names.length, 0);
}
console.log('ok route: DO default, exact /lite, direct fallback when DO fails');
