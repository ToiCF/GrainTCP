import assert from 'node:assert/strict';
import test from 'node:test';
import { encodeXudp, XudpDecoder } from '../src/frame/xudp.mjs';

test('xudp encodes and decodes DNS UDP frame', () => {
  const b = encodeXudp('1.1.1.1', 53, Uint8Array.of(9, 8));
  const x = new XudpDecoder().push(b); assert.equal(x.status, 1); assert.equal(x.network, 2); assert.equal(x.host, '1.1.1.1'); assert.equal(x.port, 53); assert.deepEqual([...x.data], [9, 8]);
});

test('xudp waits for split frame', () => { const b = encodeXudp('dns.google', 53, Uint8Array.of(1)); const d = new XudpDecoder(); assert.equal(d.push(b.subarray(0, 4)), null); assert.equal(d.push(b.subarray(4)).host, 'dns.google'); });
