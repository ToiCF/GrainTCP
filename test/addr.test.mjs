import assert from 'node:assert/strict';
import test from 'node:test';
import { readSocks, readVmess } from '../src/addr.mjs';

const enc = new TextEncoder();

test('readSocks parses IPv4, domain and IPv6 with port-last layout', () => {
  assert.deepEqual(readSocks(Uint8Array.from([1, 1, 2, 3, 4, 0x01, 0xbb]), 0), { host: '1.2.3.4', port: 443, next: 7 });
  assert.deepEqual(readSocks(Uint8Array.from([3, 3, ...enc.encode('abc'), 0, 53]), 0), { host: 'abc', port: 53, next: 7 });
  assert.deepEqual(readSocks(Uint8Array.from([4, ...Array.from({length: 16}, (_, i) => i), 0x01, 0xbb]), 0), { host: '1:203:405:607:809:a0b:c0d:e0f', port: 443, next: 19 });
});

test('readSocks returns null for truncated type and domain length', () => {
  assert.equal(readSocks(Uint8Array.of(3), 0), null);
  assert.equal(readSocks(Uint8Array.of(3, 5, 97), 0), null);
  assert.equal(readSocks(Uint8Array.of(1, 1, 2), 0), null);
});

test('readVmess parses port-first IPv4, domain and IPv6', () => {
  assert.deepEqual(readVmess(Uint8Array.from([1, 0, 1, 1, 2, 3, 4]), 0), { host: '1.2.3.4', port: 256, next: 7 });
  assert.deepEqual(readVmess(Uint8Array.from([0, 53, 2, 3, ...enc.encode('dns')]), 0), { host: 'dns', port: 53, next: 7 });
  assert.deepEqual(readVmess(Uint8Array.from([1, 187, 3, ...Array.from({length: 16}, (_, i) => i)]), 0), { host: '1:203:405:607:809:a0b:c0d:e0f', port: 443, next: 19 });
});

test('readVmess returns null for truncated fields', () => {
  assert.equal(readVmess(Uint8Array.of(0, 53, 2), 0), null);
  assert.equal(readVmess(Uint8Array.of(0, 53, 2, 4, 97), 0), null);
  assert.equal(readVmess(Uint8Array.of(0, 53, 1, 127, 0), 0), null);
});
