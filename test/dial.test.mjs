import assert from 'node:assert/strict';
import test from 'node:test';
import { proxyList, uuidBytes } from '../src/dial.mjs';

test('proxyList preserves domains, IPv4 and bracketed IPv6', () => {
  assert.deepEqual(proxyList('proxy.example:8443,1.2.3.4,[2606:4700::1]:443'), [
    { h: 'proxy.example', p: 8443 }, { h: '1.2.3.4', p: 443 }, { h: '2606:4700::1', p: 443 }
  ]);
});

test('uuidBytes decodes a UUID exactly and rejects malformed input', () => {
  assert.deepEqual([...uuidBytes('2523c510-9ff0-415b-9582-93949bfae7e3')].slice(0, 4), [0x25, 0x23, 0xc5, 0x10]);
  assert.throws(() => uuidBytes('not-a-uuid'), /invalid UUID/);
});
