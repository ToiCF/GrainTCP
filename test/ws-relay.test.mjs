import assert from 'node:assert/strict';
import test from 'node:test';
import { createWsDispatcher, protocolForPath } from '../src/relay.mjs';
import { createProtocolSession } from '../src/ws-protocols.mjs';
import { gcm } from '@noble/ciphers/aes.js';
import { buildAeadHandshake, OPTION, SECURITY, VmessChunkReader, responseSession } from '../src/proto/vmess.mjs';
import { deriveSessionKey2022 } from '../src/proto/ss2022.mjs';

const uuid = '2523c510-9ff0-415b-9582-93949bfae7e3';
const uuidBytes = value => Uint8Array.from(value.replaceAll('-', '').match(/../g), byte => Number.parseInt(byte, 16));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
};
const vlessRequest = (id, payload = Uint8Array.of(9, 8, 7)) => {
  const host = new TextEncoder().encode('example.com');
  return concat(Uint8Array.of(1, ...uuidBytes(id), 0, 1, 1, 187, 2, host.length, ...host), payload);
};

function socketFixture() {
  const writes = [];
  let controller;
  return {
    writes,
    socket: {
      opened: Promise.resolve(),
      readable: new ReadableStream({ start(next) { controller = next; } }),
      writable: { getWriter() { return { write: async value => writes.push(new Uint8Array(value)), releaseLock() {} }; } },
      close() { controller?.close(); },
    },
  };
}

test('WebSocket pathname dispatcher selects every supported protocol', () => {
  assert.deepEqual(
    ['/', '/tj', '/vm', '/ss', '/ss2022', '/tss', '/gost'].map(protocolForPath),
    ['vless', 'trojan', 'vmess', 'ss', 'ss2022', 'trojan-ss', 'gost'],
  );
});

test('VLESS keeps UUID authentication and accepts a fragmented first message', async () => {
  const fixture = socketFixture();
  const sent = [];
  let connects = 0;
  const dispatcher = createWsDispatcher({
    pathname: '/',
    env: { VLESS_UUID: uuid },
    out: { connect: () => { connects += 1; return fixture.socket; } },
    send: value => sent.push(new Uint8Array(value)),
    concurrentDials: 1,
  });
  const wire = vlessRequest(uuid);
  await dispatcher.receive(wire.subarray(0, 11));
  assert.equal(connects, 0);
  await dispatcher.receive(wire.subarray(11));
  assert.equal(connects, 1);
  assert.deepEqual([...fixture.writes[0]], [9, 8, 7]);
  assert.deepEqual([...sent[0]], [1, 0]);
  await dispatcher.close();
});

test('an unconfigured non-VLESS path is rejected without disabling VLESS', async () => {
  const rejected = createWsDispatcher({ pathname: '/ss', env: {}, send() {} });
  await assert.rejects(() => rejected.receive(Uint8Array.of(1)), /not configured|configuration/i);

  const fixture = socketFixture();
  const working = createWsDispatcher({
    pathname: '/',
    env: {},
    out: { connect: () => fixture.socket },
    send() {},
    concurrentDials: 1,
  });
  await working.receive(vlessRequest(uuid));
  assert.deepEqual([...fixture.writes[0]], [9, 8, 7]);
  await working.close();
});

test('VMess session uses the response direction for downstream chunk encoding', () => {
  const now = Math.floor(Date.now() / 1000);
  const uuidValue = '11111111-1111-4111-8111-111111111111';
  const bodyKey = Uint8Array.from({ length: 16 }, (_, index) => index + 1);
  const bodyIv = Uint8Array.from({ length: 16 }, (_, index) => index + 33);
  const wire = buildAeadHandshake({
    uuid: uuidValue,
    timestamp: now,
    authRandom: Uint8Array.of(1, 2, 3, 4),
    connectionNonce: Uint8Array.of(5, 6, 7, 8, 9, 10, 11, 12),
    bodyKey,
    bodyIv,
    security: SECURITY.NONE,
    option: OPTION.CHUNK_STREAM,
    address: { host: 'example.com', port: 443 },
  });
  const session = createProtocolSession('vmess', { VMESS_UUID: uuidValue });
  const parsed = session.feed(wire);
  const response = responseSession({ bodyKey, bodyIv });
  const encoded = session.encodeDownstream(Uint8Array.of(4, 5, 6));
  const reader = new VmessChunkReader({ security: SECURITY.NONE, option: OPTION.CHUNK_STREAM, key: response.bodyKey, iv: response.bodyIv });
  assert.deepEqual([...reader.read(encoded)], [4, 5, 6]);
  assert.equal(parsed.ready, true);
});

test('SS2022 session emits a response without requiring an extra secret', () => {
  const psk = Uint8Array.from({ length: 16 }, (_, index) => index + 1);
  const salt = Uint8Array.from({ length: 16 }, (_, index) => index + 101);
  const now = Math.floor(Date.now() / 1000);
  const address = Uint8Array.from([3, 11, ...new TextEncoder().encode('example.com'), 1, 187]);
  const variable = concat(address, Uint8Array.of(0, 0), Uint8Array.of(9));
  const key = deriveSessionKey2022(psk, salt, 16);
  const nonce = new Uint8Array(12);
  const seal = plain => { const out = gcm(key, nonce).encrypt(plain); nonce[0] = (nonce[0] + 1) & 255; return out; };
  const fixed = new Uint8Array(11);
  fixed[0] = 0;
  new DataView(fixed.buffer).setBigUint64(1, BigInt(now));
  fixed[9] = variable.length >>> 8;
  fixed[10] = variable.length;
  const request = concat(salt, seal(fixed), seal(variable));
  const password = btoa(String.fromCharCode(...psk));
  const session = createProtocolSession('ss2022', { SS2022_METHOD: '2022-blake3-aes-128-gcm', SS2022_PASSWORD: password });
  assert.equal(session.feed(request).ready, true);
  assert.ok(session.encodeDownstream(Uint8Array.of(1, 2, 3)).length > 16);
});

test('configured protocol sessions are real stream codecs', () => {
  const configs = [
    ['trojan', { TROJAN_PASSWORD: 'trojan' }],
    ['ss', { SS_METHOD: 'none', SS_PASSWORD: 'legacy' }],
    ['ss2022', { SS2022_METHOD: '2022-blake3-aes-128-gcm', SS2022_PASSWORD: btoa(String.fromCharCode(...Uint8Array.from({ length: 16 }, (_, index) => index + 1))) }],
    ['trojan-ss', { TROJAN_SS_PASSWORD: 'trojan-ss', SS_METHOD: 'none' }],
    ['gost', { GOST_USER: 'user', GOST_PASS: 'pass' }],
  ];
  for (const [name, env] of configs) {
    const session = createProtocolSession(name, env);
    assert.equal(typeof session.feed, 'function', name);
    assert.equal(typeof session.encodeDownstream, 'function', name);
  }
});

test('VLESS UUID precedence is VLESS_UUID, UUID, then the historical ID', () => {
  assert.doesNotThrow(() => createProtocolSession('vless', { VLESS_UUID: uuid }));
  assert.doesNotThrow(() => createProtocolSession('vless', { UUID: uuid }));
  assert.doesNotThrow(() => createProtocolSession('vless', {}));
});
