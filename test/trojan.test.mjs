import assert from 'node:assert/strict';
import test from 'node:test';
import { trojan, trojanKey } from '../src/proto/trojan.mjs';

const enc = new TextEncoder();
const addr = Uint8Array.from([3, 11, ...enc.encode('example.com'), 0x01, 0xbb]);
const packet = (key, command = 1, extra = Uint8Array.of(7, 8, 9)) => Uint8Array.from([...key, 13, 10, command, ...addr, 13, 10, ...extra]);

test('trojan parses TCP request and payload', () => {
  const key = trojanKey('test-trojan-pass');
  const out = trojan(key)(packet(key));
  assert.deepEqual({ ...out, rest: [...out.rest] }, { host: 'example.com', port: 443, rest: [7, 8, 9], udpDns: false });
});

test('trojan rejects wrong password and unsupported command', () => {
  const key = trojanKey('test-trojan-pass');
  assert.deepEqual(trojan(key)(packet(trojanKey('wrong'))), { err: 'auth' });
  assert.deepEqual(trojan(key)(packet(key, 7)), { err: 'cmd' });
});

test('trojan waits for complete address and CRLF', () => {
  const key = trojanKey('test-trojan-pass');
  assert.equal(trojan(key)(packet(key).subarray(0, 50)), null);
  assert.equal(trojan(key)(packet(key).subarray(0, 56 + 2 + 1 + 1 + 11 + 1)), null);
});

test('trojan marks UDP requests for DNS-only handling', () => {
  const key = trojanKey('test-trojan-pass');
  const out = trojan(key)(packet(key, 3));
  assert.equal(out.udpDns, true);
});

assert.equal(trojanKey('test-trojan-pass').byteLength, 56);
assert.equal(new TextDecoder().decode(trojanKey('test-trojan-pass')).length, 56);
void enc;
