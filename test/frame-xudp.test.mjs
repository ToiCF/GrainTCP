import assert from 'node:assert/strict';
import test from 'node:test';
import { XudpDecoder, encodeXudp } from '../src/frame/xudp.mjs';

const bytes = value => [...value];

test('VMess XUDP first TCP frame counts status through payload length, not payload', () => {
  const frame = encodeXudp('1.1.1.1', 53, Uint8Array.of(9, 8));
  assert.deepEqual(bytes(frame), [
    0, 12, 0, 0, 1, 1, 2, 0, 53, 1, 1, 1, 1, 1, 0, 2, 9, 8,
  ]);
  assert.deepEqual(new XudpDecoder().push(frame), {
    status: 1, option: 1, network: 2, host: '1.1.1.1', port: 53, data: Uint8Array.of(9, 8),
  });
});

test('VMess XUDP supports global id, domain address, and destination-reuse keep frames', () => {
  const globalId = Uint8Array.from({ length: 8 }, (_, i) => i + 1);
  const first = encodeXudp('dns.google', 53, Uint8Array.of(1), { globalId });
  const decoded = new XudpDecoder().push(first);
  assert.equal(decoded.host, 'dns.google');
  assert.deepEqual(decoded.globalId, globalId);

  const keep = encodeXudp('ignored.example', 443, Uint8Array.of(2, 3), { first: false, includeAddress: false });
  assert.deepEqual(bytes(keep), [0, 4, 0, 0, 2, 1, 0, 2, 2, 3]);
  assert.deepEqual(new XudpDecoder({ destination: { host: 'dns.google', port: 53 } }).push(keep), {
    status: 2, option: 1, network: null, host: 'dns.google', port: 53, data: Uint8Array.of(2, 3),
  });
});

test('VMess XUDP address layout is port-first for domain and IPv6', () => {
  const domain = encodeXudp('dns.google', 53, Uint8Array.of(1));
  assert.deepEqual([...domain.slice(7, 17)], [0, 53, 2, 10, 100, 110, 115, 46, 103, 111]);
  const ipv6 = new XudpDecoder().push(encodeXudp('2001:db8::1', 443, Uint8Array.of(2)));
  assert.equal(ipv6.host, '2001:db8:0:0:0:0:0:1');
  assert.equal(ipv6.port, 443);
});

test('VMess XUDP decoder preserves fragmentation and frame boundaries', () => {
  const first = encodeXudp('example.com', 443, Uint8Array.of(7));
  const second = encodeXudp('example.com', 443, Uint8Array.of(8), { first: false });
  const decoder = new XudpDecoder();
  for (let i = 0; i < first.length - 1; i++) assert.equal(decoder.push(first.subarray(i, i + 1)), null, `prefix ${i}`);
  assert.deepEqual(decoder.push(Uint8Array.from([first.at(-1), ...second])), {
    status: 1, option: 1, network: 2, host: 'example.com', port: 443, data: Uint8Array.of(7),
  });
  assert.deepEqual(decoder.push(new Uint8Array()), {
    status: 2, option: 1, network: 2, host: 'example.com', port: 443, data: Uint8Array.of(8),
  });
});

test('VMess XUDP rejects truncation, inconsistent lengths, and configured oversized payloads', () => {
  const frame = encodeXudp('1.1.1.1', 53, Uint8Array.of(1, 2, 3));
  const truncated = new XudpDecoder();
  assert.equal(truncated.push(frame.slice(0, -1)), null);
  assert.throws(() => truncated.finish(), /truncated|length/i);
  const bad = frame.slice(); bad[1] = 0xff;
  const badDecoder = new XudpDecoder();
  assert.equal(badDecoder.push(bad), null);
  assert.throws(() => badDecoder.finish(), /truncated|length/i);
  assert.throws(() => new XudpDecoder({ maxPayloadLength: 2 }).push(frame), /payload|large|length/i);
  assert.throws(() => encodeXudp('1.1.1.1', 53, new Uint8Array(65536)), /large|length/i);
});
