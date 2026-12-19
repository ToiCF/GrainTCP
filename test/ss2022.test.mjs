import assert from 'node:assert/strict';
import test from 'node:test';
import { gcm } from '@noble/ciphers/aes.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { blake3 } from '@noble/hashes/blake3.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import {
  ProtocolError,
  createSS2022ServerCodec,
  deriveSessionKey2022,
  SS2022ServerCodec,
} from '../src/proto/ss2022.mjs';

const enc = new TextEncoder();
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
const bytes = hex => Uint8Array.from(hex.match(/../g) || [], x => parseInt(x, 16));
const methodFactory = method => method.endsWith('gcm') ? gcm : chacha20poly1305;
const keyLength = method => method.endsWith('aes-128-gcm') ? 16 : 32;
const nonceLength = method => method.endsWith('aes-128-gcm') ? 12 : 12;
function sessionWire(method, psk, salt, chunks) {
  const key = deriveSessionKey2022(psk, salt, keyLength(method));
  const nonce = new Uint8Array(nonceLength(method));
  const seal = plain => {
    const out = methodFactory(method)(key, nonce).encrypt(plain);
    inc(nonce);
    return out;
  };
  const out = [salt];
  for (const chunk of chunks) out.push(seal(chunk));
  return cat(...out);
}
function requestWire(method, psk, salt, timestamp, variableHeader) {
  return sessionWire(method, psk, salt, [
    cat(Uint8Array.of(0), timestampBytes(timestamp), Uint8Array.of(variableHeader.length >>> 8, variableHeader.length & 255)),
    variableHeader,
  ]);
}
function timestampBytes(n) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n));
  return out;
}
function addr(host = 'example.com', port = 443) {
  const b = enc.encode(host);
  return Uint8Array.from([3, b.length, ...b, port >>> 8, port & 255]);
}
const psk128 = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
const salt128 = Uint8Array.from({ length: 16 }, (_, i) => 0xa0 + i);
const timestamp = 1_700_000_000;

test('SS2022 derives the pinned BLAKE3 session key and parses one request', () => {
  const key = deriveSessionKey2022(psk128, salt128, 16);
  assert.deepEqual([...key], [...bytes('090a5907c7e29fae9d08d807fd55b298')]);
  const variable = cat(addr(), Uint8Array.of(0, 0), enc.encode('hello'));
  const codec = createSS2022ServerCodec({ method: '2022-blake3-aes-128-gcm', psk: psk128, nowSec: () => timestamp });
  const out = codec.feed(requestWire('2022-blake3-aes-128-gcm', psk128, salt128, timestamp, variable));
  assert.equal(out.status, 'ok');
  assert.deepEqual(out.address, { host: 'example.com', port: 443, type: 3, next: 15 });
  assert.deepEqual([...out.payload], [...enc.encode('hello')]);
});

test('SS2022 supports AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 TCP streams', () => {
  for (const method of ['2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305']) {
    const psk = Uint8Array.from({ length: keyLength(method) }, (_, i) => i + 7);
    const salt = Uint8Array.from({ length: keyLength(method) }, (_, i) => 0x40 + i);
    const variable = cat(addr(), Uint8Array.of(0, 0), enc.encode('payload'));
    const codec = createSS2022ServerCodec({ method, psk, nowSec: () => timestamp });
    const wire = requestWire(method, psk, salt, timestamp, variable);
    const results = [];
    for (let i = 0; i < wire.length; i += 3) results.push(codec.feed(wire.subarray(i, i + 3)).payload);
    assert.deepEqual([...cat(...results)], [...enc.encode('payload')], method);
    assert.equal(codec.finish().address.next, 15);
  }
});

test('SS2022 enforces timestamp and request-salt replay windows', () => {
  let now = timestamp;
  const replay = new Set();
  const variable = cat(addr(), Uint8Array.of(0, 1, 0xaa));
  const wire = requestWire('2022-blake3-aes-128-gcm', psk128, salt128, timestamp, variable);
  const opts = { method: '2022-blake3-aes-128-gcm', psk: psk128, replay, nowSec: () => now };
  assert.equal(createSS2022ServerCodec(opts).feed(wire).status, 'ok');
  assert.throws(() => createSS2022ServerCodec(opts).feed(wire), error => error.code === 'SALT_REUSE');
  assert.throws(() => createSS2022ServerCodec({ ...opts, nowSec: () => timestamp + 31 }).feed(requestWire(opts.method, psk128, Uint8Array.from(salt128, x => x ^ 1), timestamp, variable)), error => error.code === 'TIMESTAMP');
});

test('SS2022 reports authentication failure and truncation distinctly', () => {
  const variable = cat(addr(), Uint8Array.of(0, 1, 9));
  const wire = requestWire('2022-blake3-aes-128-gcm', psk128, salt128, timestamp, variable);
  const tampered = wire.slice(); tampered[tampered.length - 1] ^= 1;
  assert.throws(() => createSS2022ServerCodec({ method: '2022-blake3-aes-128-gcm', psk: psk128, nowSec: () => timestamp }).feed(tampered), error => error.code === 'AUTH_FAILED');
  const truncated = createSS2022ServerCodec({ method: '2022-blake3-aes-128-gcm', psk: psk128, nowSec: () => timestamp });
  truncated.feed(wire.subarray(0, wire.length - 1));
  assert.throws(() => truncated.finish(), error => ['TRUNCATED_PAYLOAD', 'TRUNCATED_LENGTH', 'TRUNCATED_VARIABLE'].includes(error.code));
});

test('SS2022 emits a server response with request salt and chunks large writes', () => {
  const variable = cat(addr(), Uint8Array.of(0, 0), Uint8Array.of(1));
  const codec = createSS2022ServerCodec({ method: '2022-blake3-aes-128-gcm', psk: psk128, nowSec: () => timestamp, responseSalt: bytes('101112131415161718191a1b1c1d1e1f') });
  codec.feed(requestWire('2022-blake3-aes-128-gcm', psk128, salt128, timestamp, variable));
  const payload = Uint8Array.from({ length: 0xffff + 3 }, (_, i) => i & 255);
  const wire = codec.encodeDownstream(payload);
  assert.deepEqual([...wire.subarray(0, 16)], [...bytes('101112131415161718191a1b1c1d1e1f')]);
  assert.equal(wire.length, 16 + (1 + 8 + 16 + 2 + 16) + (0xffff + 16) + (2 + 16 + 3 + 16));
});

test('SS2022 second write starts with a fresh encrypted length', () => {
  const method='2022-blake3-aes-128-gcm';
  const codec=createSS2022ServerCodec({method,psk:psk128,nowSec:()=>timestamp});
  codec.feed(requestWire(method,psk128,salt128,timestamp,cat(addr(),Uint8Array.of(0,0,1))));
  codec.encodeDownstream(Uint8Array.of(1));
  const frame=codec.encodeDownstream(Uint8Array.of(3,4));
  assert.equal(frame.length,18+2+16);
  const key=deriveSessionKey2022(psk128,codec.responseSalt);
  const nonce=new Uint8Array(12);nonce[0]=2;
  assert.deepEqual(gcm(key,nonce).decrypt(frame.subarray(0,18)),Uint8Array.of(0,2));
});
assert.equal(blake3(utf8ToBytes('ss2022')).length, 32);
void ProtocolError;
void SS2022ServerCodec;
