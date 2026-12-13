import assert from 'node:assert/strict';
import test from 'node:test';
import { GunDecoder, encodeGun } from '../src/frame/gun.mjs';

const bytes = value => [...value];

test('gun frame is 0x00 plus big-endian grpc length, 0x0a, uvarint length, payload', () => {
  assert.deepEqual(bytes(encodeGun(Uint8Array.of(1, 2, 3))), [
    0, 0, 0, 0, 5, 0x0a, 3, 1, 2, 3,
  ]);
});

test('gun decoder handles fragmented and concatenated frames', () => {
  const first = encodeGun(Uint8Array.of(1, 2, 3));
  const second = encodeGun(Uint8Array.of(4));
  const decoder = new GunDecoder();
  assert.deepEqual(decoder.push(first.subarray(0, 3)), []);
  assert.deepEqual(decoder.push(Uint8Array.from([...first.subarray(3), ...second])).map(bytes), [[1, 2, 3], [4]]);
});

test('gun supports uvarint boundaries and empty payloads', () => {
  for (const n of [0, 1, 127, 128, 16384]) {
    const payload = new Uint8Array(n).fill(7);
    assert.deepEqual(new GunDecoder().push(encodeGun(payload)), [payload], `payload length ${n}`);
  }
});

test('gun rejects bad flags, marker, length mismatch, overlong varints, and oversized frames', () => {
  const valid = encodeGun(Uint8Array.of(1));
  const badFlag = valid.slice(); badFlag[0] = 1;
  assert.throws(() => new GunDecoder().push(badFlag), /flag|frame/i);
  const badMarker = valid.slice(); badMarker[5] = 0x0b;
  assert.throws(() => new GunDecoder().push(badMarker), /marker|frame/i);
  const badLength = valid.slice(); badLength[4]--;
  assert.throws(() => new GunDecoder().push(badLength), /length/i);
  const badVarint = Uint8Array.of(0, 0, 0, 0, 11, 0x0a, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 1);
  assert.throws(() => new GunDecoder().push(badVarint), /varint|length/i);
  assert.throws(() => new GunDecoder({ maxFrameLength: 32 }).push(Uint8Array.of(0, 0, 1, 0, 0)), /large|length/i);
});
