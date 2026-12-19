import assert from 'node:assert/strict';
import test from 'node:test';
import {
  COMMAND,
  OPTION,
  SECURITY,
  VmessChunkReader,
  VmessChunkWriter,
  buildAeadHandshake,
  createResponseHeader,
  deriveKdf,
  parseAeadHandshake,
  parseResponseHeader,
  responseSession,
  sessionDirections,
} from '../src/proto/vmess.mjs';

const bytes = (n, start = 0) => Uint8Array.from({ length: n }, (_, i) => (start + i) & 0xff);
const hex = u8 => Array.from(u8, b => b.toString(16).padStart(2, '0')).join('');
const key = bytes(16, 0x10);
const iv = bytes(16, 0x30);
const bodyKey = bytes(16, 0x50);
const connectionNonce = bytes(8, 0x70);
const authRandom = bytes(4, 0xa0);
const now = 1_700_000_000;
const zeroRandom = n => new Uint8Array(n);

const handshakeOptions = {
  cmdKey: key,
  timestamp: now,
  authRandom,
  connectionNonce,
  bodyIv: iv,
  bodyKey,
  responseHeader: 0x5a,
  option: OPTION.CHUNK_STREAM | OPTION.CHUNK_MASKING,
  security: SECURITY.NONE,
  command: COMMAND.TCP,
  address: { host: 'example.com', port: 443 },
  payload: Uint8Array.of(1, 2, 3),
};

function makeChunkPair(security, option = OPTION.CHUNK_STREAM, extra = {}) {
  const writer = new VmessChunkWriter({ security, option, key: bodyKey, iv, randomBytes: zeroRandom, ...extra });
  const reader = new VmessChunkReader({ security, option, key: bodyKey, iv, ...extra });
  return { writer, reader };
}

test('KDF matches the pinned sing-vmess golden vectors', () => {
  assert.equal(hex(deriveKdf(new TextEncoder().encode('0123456789abcdef'), 'AES Auth ID Encryption')), 'ebde3a0b17bf94c86fa140917ec6a0c9773a777693a18a40bb09b38fb9b0b816');
  assert.equal(hex(deriveKdf(new TextEncoder().encode('0123456789abcdef'), 'VMess Header AEAD Key_Length', new TextEncoder().encode('authid-16-bytes!'), new TextEncoder().encode('nonce-8b'))), '2ed15962e01b366e750a041b363b989fe0339d2c66814d5d22a1f4a32212f971');
  assert.equal(hex(deriveKdf(new TextEncoder().encode('0123456789abcdef'), 'auth_len')), '0281757ee745b6d628dc302bcdbeea42cb4e6c880049ef3d113174f2361a632a');
});

test('AEAD handshake round-trips address, command, body keys, and payload', () => {
  const parsed = parseAeadHandshake(buildAeadHandshake(handshakeOptions), { cmdKey: key, now });
  assert.deepEqual({ timestamp: parsed.timestamp, bodyIv: [...parsed.bodyIv], bodyKey: [...parsed.bodyKey], responseHeader: parsed.responseHeader, option: parsed.option, security: parsed.security, command: parsed.command, address: { type: parsed.address.type, host: parsed.address.host, port: parsed.address.port }, payload: [...parsed.payload] }, { timestamp: now, bodyIv: [...iv], bodyKey: [...bodyKey], responseHeader: 0x5a, option: OPTION.CHUNK_STREAM | OPTION.CHUNK_MASKING, security: SECURITY.NONE, command: COMMAND.TCP, address: { type: 2, host: 'example.com', port: 443 }, payload: [1, 2, 3] });
});

test('response header round-trips with the server direction keys', () => {
  const parsed = parseAeadHandshake(buildAeadHandshake(handshakeOptions), { cmdKey: key, now });
  const response = createResponseHeader(parsed);
  assert.equal(response.length, 38);
  const out = parseResponseHeader(response, parsed);
  assert.deepEqual({ responseHeader: out.responseHeader, option: out.option, command: out.command }, { responseHeader: 0x5a, option: OPTION.CHUNK_STREAM | OPTION.CHUNK_MASKING, command: COMMAND.TCP });
});

test('request and response chunk directions use independent body and length material', () => {
  const parsed = parseAeadHandshake(buildAeadHandshake({ ...handshakeOptions, security: SECURITY.AES_128_GCM }), { cmdKey: key, now });
  const response = responseSession(parsed);
  const options = { security: SECURITY.AES_128_GCM, option: OPTION.CHUNK_STREAM | OPTION.AUTHENTICATED_LENGTH, key: response.bodyKey, iv: response.bodyIv, lengthKey: response.lengthKey, lengthIv: response.lengthIv, randomBytes: zeroRandom };
  const payload = bytes(97, 0x11);
  assert.deepEqual([...new VmessChunkReader(options).read(new VmessChunkWriter(options).write(payload))], [...payload]);
});

test('sessionDirections exposes request length material separately from response body material', () => {
  const parsed = parseAeadHandshake(buildAeadHandshake({ ...handshakeOptions, security: SECURITY.AES_128_GCM }), { cmdKey: key, now });
  const directions = sessionDirections(parsed);
  assert.deepEqual([...directions.request.key], [...bodyKey]);
  assert.deepEqual([...directions.request.iv], [...iv]);
  assert.deepEqual([...directions.response.lengthKey], [...bodyKey]);
  assert.notDeepEqual([...directions.response.key], [...bodyKey]);
});

test('encrypted body chunks carry a single length, as in sing-vmess AEADWriter', () => {
  for (const security of [SECURITY.AES_128_GCM, SECURITY.CHACHA20_POLY1305]) {
    const { writer } = makeChunkPair(security);
    const wire = writer.write(bytes(7, 0x44));
    assert.equal(wire.length, 2 + 7 + 16, `security=${security}`);
  }
});

test('request header checksum is FNV-1a', () => {
  const parsed = parseAeadHandshake(buildAeadHandshake(handshakeOptions), { cmdKey: key, now });
  let hash = 0x811c9dc5;
  for (let i = 0; i < parsed.header.length - 4; i++) hash = Math.imul(hash ^ parsed.header[i], 0x01000193) >>> 0;
  const checksum = new DataView(parsed.header.buffer, parsed.header.byteOffset, parsed.header.byteLength).getUint32(parsed.header.length - 4);
  assert.equal(checksum, hash >>> 0);
});

test('AES-128-GCM, ChaCha20-Poly1305, and none chunk layers round-trip', () => {
  for (const security of [SECURITY.NONE, SECURITY.AES_128_GCM, SECURITY.CHACHA20_POLY1305]) {
    const { writer, reader } = makeChunkPair(security);
    const payload = new TextEncoder().encode(`payload-${security}`);
    assert.deepEqual([...reader.read(writer.write(payload))], [...payload], `security=${security}`);
  }
});

test('chunk masking and global padding are authenticated-length compatible', () => {
  const option = OPTION.CHUNK_STREAM | OPTION.CHUNK_MASKING | OPTION.GLOBAL_PADDING | OPTION.AUTHENTICATED_LENGTH;
  const { writer, reader } = makeChunkPair(SECURITY.AES_128_GCM, option);
  const payload = bytes(31, 0xc0);
  const wire = writer.write(payload);
  assert.ok(wire.length > payload.length + 32);
  assert.deepEqual([...reader.read(wire)], [...payload]);
});

test('tampering with an AEAD tag is rejected', () => {
  const { writer, reader } = makeChunkPair(SECURITY.AES_128_GCM, OPTION.CHUNK_STREAM | OPTION.AUTHENTICATED_LENGTH);
  const wire = writer.write(bytes(19));
  wire[17] ^= 0x80;
  assert.throws(() => reader.read(wire), /tag|authentication|decrypt/i);
});

test('auth ID time window is enforced and the boundary is accepted', () => {
  const wire = buildAeadHandshake({ ...handshakeOptions, timestamp: now - 120 });
  assert.equal(parseAeadHandshake(wire, { cmdKey: key, now }).timestamp, now - 120);
  assert.throws(() => parseAeadHandshake(wire, { cmdKey: key, now: now + 121 }), /timestamp|time/i);
});

test('truncated handshake and chunk inputs fail closed', () => {
  const wire = buildAeadHandshake(handshakeOptions);
  assert.throws(() => parseAeadHandshake(wire.subarray(0, 41), { cmdKey: key, now }), /truncated|short/i);
  const { writer, reader } = makeChunkPair(SECURITY.NONE);
  const chunk = writer.write(bytes(4));
  assert.throws(() => reader.read(chunk.subarray(0, chunk.length - 1)), /truncated|short/i);
});

test('alterId legacy users are rejected instead of falling back to legacy parsing', () => {
  const wire = buildAeadHandshake(handshakeOptions);
  assert.throws(() => parseAeadHandshake(wire, { users: [{ cmdKey: key, alterId: 1 }], now }), /alterId|legacy/i);
});
