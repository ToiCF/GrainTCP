import assert from 'node:assert/strict';
import test from 'node:test';
import { encodeSmux, SmuxDecoder } from '../src/frame/smux.mjs';

test('smux uses little-endian frame header', () => {
  const d = new SmuxDecoder(), b = encodeSmux(1, 2, 3, Uint8Array.of(8, 9));
  assert.deepEqual(d.push(b.subarray(0, 5)), []);
  assert.deepEqual(d.push(b.subarray(5)).map(x => ({ ...x, data: [...x.data] })), [{ version: 1, command: 2, sid: 3, data: [8, 9] }]);
});

test('smux waits for oversized declared payload', () => {
  const d = new SmuxDecoder(); assert.deepEqual(d.push(Uint8Array.of(1, 2, 4, 0, 1, 0, 0, 0)), []);
});
