import assert from 'node:assert/strict';
import test from 'node:test';
import { decodeGostRequest, encodeGostRequest, encodeGostResponse } from '../src/frame/gost.mjs';

test('gost request and response round trip', () => {
  const b = encodeGostRequest({ username: 'u', password: 'p', host: 'example.com', port: 443 });
  assert.deepEqual(decodeGostRequest(b), { username: 'u', password: 'p', host: 'example.com', port: 443, udp: false, next: b.length });
  assert.deepEqual([...encodeGostResponse()], [1, 0, 0, 0]);
});

test('gost rejects truncated feature', () => {
  assert.equal(decodeGostRequest(Uint8Array.of(1, 1, 0, 3, 1)), null);
});
