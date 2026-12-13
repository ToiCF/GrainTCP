import assert from 'node:assert/strict';
import test from 'node:test';
import { route } from '../src/route.mjs';

const req = (path, { upgrade = 'websocket', method = 'GET', type = '' } = {}) => ({ url: `https://edge.invalid${path}`, method, cf: { colo: 'NRT' }, headers: { get: k => k === 'Upgrade' ? upgrade : k === 'Content-Type' ? type : null } });
const viaDO = { status: 101, via: 'DO' };
const relay = fetch => {
  const names = [];
  return { names, env: { RELAY: { idFromName: n => (names.push(n), n), get: () => ({ fetch }) } } };
};
const direct = () => ({ status: 101, webSocket: { side: 'client' } });

test('route sends ordinary websocket paths to DO and exact lite paths direct', async () => {
  const r = relay(async () => viaDO);
  assert.equal(await route(req('/'), r.env, direct), viaDO);
  assert.deepEqual(r.names, ['colo:NRT']);
  assert.equal((await route(req('/?next=/lite'), r.env, direct)).via, 'DO');
  assert.equal((await route(req('/lite'), r.env, direct)).webSocket.side, 'client');
  assert.equal((await route(req('/lite/'), r.env, direct)).webSocket.side, 'client');
});

test('route falls back direct on DO failure and hides ordinary HTTP route', async () => {
  const r = relay(async () => { throw new Error('duration exhausted'); });
  assert.equal((await route(req('/'), r.env, direct)).webSocket.side, 'client');
  assert.equal(await (await route({ url: 'https://edge.invalid/', headers: { get: k => k === 'Upgrade' ? null : null } }, r.env, direct)).text(), 'GrainTCP ready');
});

test('route dispatches xhttp and grpc HTTP requests through the HTTP handler', async () => {
  const r = relay(async request => ({ status: 200, via: 'DO', path: new URL(request.url).pathname }));
  const http = request => ({ status: 200, via: 'HTTP', path: new URL(request.url).pathname });
  assert.deepEqual(await route(req('/xh', { upgrade: null, method: 'POST' }), r.env, direct, http), { status: 200, via: 'DO', path: '/xh' });
  assert.deepEqual(await route(req('/gun/Tun', { upgrade: null, method: 'POST', type: 'application/grpc' }), r.env, direct, http), { status: 200, via: 'DO', path: '/gun/Tun' });
});
