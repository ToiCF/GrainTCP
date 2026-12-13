import assert from 'node:assert/strict';
import test from 'node:test';
import { gcm } from '@noble/ciphers/aes.js';
import { chacha20poly1305, xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { md5, sha1 } from '@noble/hashes/legacy.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import {
  LegacySSServerCodec,
  ProtocolError,
  SaltReplayWindow,
  createLegacyServerCodec,
  deriveLegacyKey,
} from '../src/proto/ss.mjs';

const enc = new TextEncoder();
const bytes = hex => Uint8Array.from(hex.match(/../g) || [], x => parseInt(x, 16));
const cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const inc = nonce => {
  for (let i = 0; i < nonce.length; i++) {
    nonce[i] = (nonce[i] + 1) & 255;
    if (nonce[i]) break;
  }
};
const methodFactory = method => {
  if (method.endsWith('-gcm')) return gcm;
  return method === 'chacha20-ietf-poly1305' ? chacha20poly1305 : xchacha20poly1305;
};
const keyLength = method => method === 'aes-128-gcm' ? 16 : method === 'aes-192-gcm' ? 24 : 32;
const nonceLength = method => method === 'xchacha20-ietf-poly1305' ? 24 : 12;
function clientWire(method, password, salt, plaintextParts) {
  const key = deriveLegacyKey(password, keyLength(method));
  const sessionKey = hkdf(sha1, key, salt, new TextEncoder().encode('ss-subkey'), key.length);
  const nonce = new Uint8Array(nonceLength(method));
  const seal = plain => {
    const out = methodFactory(method)(sessionKey, nonce).encrypt(plain);
    inc(nonce);
    return out;
  };
  const wire = [salt];
  for (const plain of plaintextParts) {
    const length = Uint8Array.of(plain.length >>> 8, plain.length & 255);
    wire.push(seal(length), seal(plain));
  }
  return cat(...wire);
}

const addr = Uint8Array.from([3, 11, ...enc.encode('example.com'), 1, 187]);
const password = 'legacy-vector-password';
const salt = bytes('000102030405060708090a0b0c0d0e0f');
const firstPlain = cat(addr, enc.encode('hello'));

test('legacy SS parses a fixed AEAD vector and separates address from first payload', () => {
  const wire = clientWire('aes-128-gcm', password, salt, [firstPlain]);
  assert.deepEqual([...wire], [...bytes('000102030405060708090a0b0c0d0e0f3f661b388b8c5fe603ab65197599853cd3537981ffe1de1cb491476c120aaa2018688820d433100b6bd35dd5b7b2e534692aa46acc94')]);
  const codec = createLegacyServerCodec({ method: 'aes-128-gcm', password, nowMs: () => 1_700_000_000_000 });
  const out = codec.feed(wire);
  assert.equal(out.status, 'ok');
  assert.deepEqual(out.address, { host: 'example.com', port: 443, type: 3, next: 15 });
  assert.deepEqual([...out.handshake.firstPayload], [...enc.encode('hello')]);
  assert.deepEqual([...out.payload], [...enc.encode('hello')]);
});

test('legacy SS handles all requested methods over TCP segmentation', () => {
  for (const method of ['aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305']) {
    const saltForMethod = Uint8Array.from({ length: keyLength(method) }, (_, i) => i + 1);
    const wire = clientWire(method, password, saltForMethod, [cat(addr, enc.encode('first')), enc.encode('second')]);
    const codec = createLegacyServerCodec({ method, password, nowMs: () => 1_700_000_000_000 });
    const outputs = [];
    for (let i = 0; i < wire.length; i++) outputs.push(codec.feed(wire.subarray(i, i + 1)).payload);
    assert.deepEqual([...cat(...outputs)], [...enc.encode('firstsecond')], method);
    assert.equal(codec.finish().address.next, 15);
  }
});

test('legacy SS rejects a reused salt inside the replay window and accepts it after expiry', () => {
  let now = 10_000;
  const replay = new SaltReplayWindow({ windowMs: 60_000, nowMs: () => now });
  const wire = clientWire('aes-128-gcm', password, salt, [cat(addr, Uint8Array.of(1))]);
  const first = createLegacyServerCodec({ method: 'aes-128-gcm', password, replay, nowMs: () => now });
  first.feed(wire);
  const second = createLegacyServerCodec({ method: 'aes-128-gcm', password, replay, nowMs: () => now });
  assert.throws(() => second.feed(wire), error => error instanceof ProtocolError && error.code === 'SALT_REUSE');
  now += 60_001;
  const third = createLegacyServerCodec({ method: 'aes-128-gcm', password, replay, nowMs: () => now });
  assert.equal(third.feed(wire).status, 'ok');
});

test('legacy SS classifies tag tampering and truncated frames', () => {
  const wire = clientWire('chacha20-ietf-poly1305', password, Uint8Array.from({ length: 32 }, (_, i) => i), [cat(addr, enc.encode('x'))]);
  const tampered = wire.slice();
  tampered[tampered.length - 1] ^= 1;
  const codec = new LegacySSServerCodec({ method: 'chacha20-ietf-poly1305', password });
  assert.throws(() => codec.feed(tampered), error => error.code === 'AUTH_FAILED');
  const truncated = new LegacySSServerCodec({ method: 'chacha20-ietf-poly1305', password });
  truncated.feed(wire.subarray(0, wire.length - 1));
  assert.throws(() => truncated.finish(), error => error.code === 'TRUNCATED_PAYLOAD');
});

test('legacy SS frames downstream payloads and splits large writes at the protocol limit', () => {
  const codec = createLegacyServerCodec({ method: 'aes-256-gcm', password, responseSalt: Uint8Array.from({ length: 32 }, (_, i) => 255 - i) });
  // A request is needed before a real server session can emit a response.
  codec.feed(clientWire('aes-256-gcm', password, Uint8Array.from({ length: 32 }, (_, i) => i), [cat(addr, Uint8Array.of(9))]));
  const payload = Uint8Array.from({ length: 0x3fff * 2 + 17 }, (_, i) => i & 255);
  const framed = codec.encodeDownstream(payload);
  assert.deepEqual([...framed.subarray(0, 32)], [...Uint8Array.from({ length: 32 }, (_, i) => 255 - i)]);
  assert.equal(framed.length, 32 + (2 + 16 + 0x3fff + 16) * 2 + 2 + 17 + 16 + 16);
});

test('legacy none is a raw, incrementally parsed server stream', () => {
  const codec = createLegacyServerCodec({ method: 'none' });
  const wire = cat(addr, enc.encode('raw-payload'));
  const first = codec.feed(wire.subarray(0, 5));
  assert.equal(first.status, 'incomplete');
  const second = codec.feed(wire.subarray(5));
  assert.equal(second.status, 'ok');
  assert.deepEqual([...second.payload], [...enc.encode('raw-payload')]);
  assert.deepEqual([...codec.encodeDownstream(enc.encode('response'))], [...enc.encode('response')]);
});

assert.equal(md5(utf8ToBytes('')).length, 16);
