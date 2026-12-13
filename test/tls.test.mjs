import assert from 'node:assert/strict';
import test from 'node:test';
import { parseClientHello, makeClientHello, tlsRecords } from '../src/tls.mjs';

test('TLS tracker recognizes complete records without crossing boundaries', () => {
  const t = parseClientHello();
  t.up(Uint8Array.of(22, 3, 1, 0, 5));
  assert.equal(t.enabled, true);
  const records = tlsRecords([22, 3, 1, 0, 3], [1, 2, 3], [23, 3, 3, 0, 2], [9, 8]);
  for (const record of records) t.feed(record);
  assert.equal(t.enabled, true);
  assert.equal(t.min(), 1);
});

test('TLS tracker disables itself for non-ClientHello and oversized record', () => {
  const a = parseClientHello(); a.up(Uint8Array.of(71, 69, 84)); assert.equal(a.enabled, false);
  const b = parseClientHello(); b.feed(Uint8Array.of(23, 3, 3, 0xff, 0xff)); assert.equal(b.enabled, false);
});

test('TLS helper creates a ClientHello-shaped prefix', () => {
  const h = makeClientHello();
  assert.deepEqual([...h], [22, 3, 1]);
});
