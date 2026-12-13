import assert from 'node:assert/strict';
import test from 'node:test';
import { createProtocol, PROTOCOLS } from '../src/protocol-registry.mjs';

test('protocol registry exposes every implemented codec family', () => {
  assert.deepEqual(Object.keys(PROTOCOLS).sort(), ['gost', 'gun', 'singmux', 'smux', 'ss', 'ss2022', 'trojan', 'trojan-ss', 'v2mux', 'vless', 'vmess', 'xudp'].sort());
  assert.equal(typeof createProtocol('vmess').parse, 'function');
  assert.equal(typeof createProtocol('gun').push, 'function');
});

test('protocol registry rejects unknown carrier', () => { assert.throws(() => createProtocol('hysteria'), /unsupported protocol/); });
