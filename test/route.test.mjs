import assert from 'node:assert/strict';
import test from 'node:test';
import { route } from '../src/route.mjs';

const req = (path, upgrade = 'websocket', colo = 'NRT') => ({ url: `https://edge.invalid${path}`, cf: { colo }, headers: { get: k => k === 'Upgrade' ? upgrade : null } });
const viaDO = { status: 101, via: 'DO' };
const relay = fetch => {
  const names = [];
  return { names, env: { RELAY: { idFromName: n => (names.push(n), n), get: () => ({ fetch }) } } };
};
const direct = () => ({ status: 101, webSocket: { side: 'client' } });

test('route sends ordinary paths to DO and exact lite paths direct', async () => {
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
