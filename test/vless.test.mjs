import { TextEncoder } from 'node:util';
import assert from 'node:assert/strict';
import test from 'node:test';
import { vless } from '../src/proto/vless.mjs';

const id = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
const enc = new TextEncoder();
const frame = Uint8Array.from([1, ...id, 0, 1, 0x01, 0xbb, 2, 11, ...enc.encode('example.com'), 4, 5, 6]);

test('vless parses a TCP request and returns response header', () => {
  const out = vless(id)(frame);
  assert.deepEqual({ ...out, rest: [...out.rest], reply: [...out.reply] }, { host: 'example.com', port: 443, rest: [4, 5, 6], reply: [1, 0] });
});

test('vless rejects wrong UUID and unsupported command', () => {
  assert.deepEqual(vless(id)(Uint8Array.from([1, ...id.map(x => x ^ 1), 0, 1])), { err: 'auth' });
  assert.deepEqual(vless(id)(Uint8Array.from([1, ...id, 0, 2])), { err: 'cmd' });
});

test('vless waits for incomplete addons and address', () => {
  const parse = vless(id);
  assert.equal(parse(frame.subarray(0, 18)), null);
  assert.equal(parse(frame.subarray(0, 25)), null);
});

assert.equal(enc.encode('x').length, 1);
