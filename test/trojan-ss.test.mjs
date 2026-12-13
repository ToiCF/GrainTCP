import assert from 'node:assert/strict';
import test from 'node:test';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { gcm } from '@noble/ciphers/aes.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha1 } from '@noble/hashes/legacy.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { trojanSS } from '../src/proto/trojan-ss.mjs';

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
const addr = Uint8Array.from([3, 11, ...enc.encode('example.com'), 1, 187]);
const key = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
function ssFrames(method, masterKey, chunks) {
  const salt = Uint8Array.from({ length: masterKey.length }, (_, i) => 0x80 + i);
  const nonce = new Uint8Array(method === 'xchacha20-ietf-poly1305' ? 24 : 12);
  const sessionKey = hkdf(sha1, masterKey, salt, utf8ToBytes('ss-subkey'), masterKey.length);
  const factory = method === 'chacha20-ietf-poly1305' ? chacha20poly1305 : gcm;
  const out = [];
  for (const plain of chunks) {
    out.push(factory(sessionKey, nonce).encrypt(Uint8Array.of(plain.length >>> 8, plain.length & 255)));
    inc(nonce);
    out.push(factory(sessionKey, nonce).encrypt(plain));
    inc(nonce);
  }
  return cat(salt, ...out);
}

test('Trojan SS opts composes a Trojan request parser with legacy SS framing', () => {
  const codec = trojanSS({ method: 'chacha20-ietf-poly1305', ssKey: key, trojanPassword: 'trojan-password' });
  const trojanHeader = cat(key.subarray(0, 0), Uint8Array.of());
  const header = cat(
    Uint8Array.from({ length: 56 }, (_, i) => i),
    Uint8Array.of(13, 10, 1),
    addr,
    Uint8Array.of(13, 10),
  );
  const expectedPasswordKey = codec.trojanKey;
  const validHeader = cat(expectedPasswordKey, Uint8Array.of(13, 10, 1), addr, Uint8Array.of(13, 10));
  const wire = ssFrames('chacha20-ietf-poly1305', key, [validHeader]);
  const out = codec.feed(wire);
  assert.equal(out.status, 'ok');
  assert.equal(out.address.next, 15);
  assert.deepEqual([...out.payload], []);
  void trojanHeader; void header; void expectedPasswordKey;
});

test('Trojan SS opts preserves command and separates the first payload', () => {
  const codec = trojanSS({ trojanPassword: 'trojan-password', method: 'aes-128-gcm', ssKey: Uint8Array.from({ length: 16 }, (_, i) => i + 9) });
  const header = cat(codec.trojanKey, Uint8Array.of(13, 10, 3), addr, Uint8Array.of(13, 10));
  const out = codec.feed(ssFrames('aes-128-gcm', Uint8Array.from({ length: 16 }, (_, i) => i + 9), [cat(header, Uint8Array.of(1, 2, 3))]));
  assert.equal(out.status, 'ok');
  assert.equal(out.udpDns, true);
  assert.deepEqual([...out.payload], [1, 2, 3]);
});

test('Trojan SS opts rejects malformed Trojan auth and unsupported SS method', () => {
  const codec = trojanSS({ trojanPassword: 'trojan-password', method: 'aes-128-gcm', ssKey: Uint8Array.from({ length: 16 }, (_, i) => i) });
  assert.equal(codec.feed(Uint8Array.of(1, 2, 3)).status, 'incomplete');
  assert.throws(() => codec.finish(), error => error.code === 'TRUNCATED_HANDSHAKE');
  assert.throws(() => trojanSS({ trojanPassword: 'x', method: 'bad', ssKey: new Uint8Array(16) }), error => error.code === 'METHOD');
});

test('Trojan SS opts defaults the method to AES-128-GCM', () => {
  const codec = trojanSS({ trojanPassword: 'trojan-password', ssKey: Uint8Array.from({ length: 16 }, (_, i) => i) });
  assert.equal(codec.ss.method, 'aes-128-gcm');
});

test('Trojan SS opts encodes downstream through the selected legacy SS codec', () => {
  const codec = trojanSS({ trojanPassword: 'trojan-password', method: 'aes-128-gcm', ssKey: Uint8Array.from({ length: 16 }, (_, i) => i) });
  const header = cat(codec.trojanKey, Uint8Array.of(13, 10, 1), addr, Uint8Array.of(13, 10));
  codec.feed(ssFrames('aes-128-gcm', Uint8Array.from({ length: 16 }, (_, i) => i), [cat(header, Uint8Array.of(1))]));
  const wire = codec.encodeDownstream(enc.encode('reply'));
  assert.ok(wire.length > 16);
});
