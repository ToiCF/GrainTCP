import assert from 'node:assert/strict';
import test from 'node:test';
import { encodeGun, GunDecoder } from '../src/frame/gun.mjs';

test('gun codec round trips payload and handles split input', () => {
  const frame = encodeGun(Uint8Array.of(1, 2, 3));
  const d = new GunDecoder();
  assert.deepEqual(d.push(frame.subarray(0, 2)), []);
  assert.deepEqual(d.push(frame.subarray(2)).map(x => [...x]), [[1, 2, 3]]);
});

test('gun codec supports varint boundaries', () => {
  for (const n of [0, 127, 128, 16384]) {
    const frame = encodeGun(new Uint8Array(n).fill(7));
    assert.deepEqual(new GunDecoder().push(frame), [new Uint8Array(n).fill(7)]);
  }
});
