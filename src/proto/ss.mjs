import { gcm } from '@noble/ciphers/aes.js';
import { chacha20poly1305, xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { randomBytes } from '@noble/ciphers/utils.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { md5, sha1 } from '@noble/hashes/legacy.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';

export const LEGACY_METHODS = Object.freeze([
  'aes-128-gcm',
  'aes-192-gcm',
  'aes-256-gcm',
  'chacha20-ietf-poly1305',
  'xchacha20-ietf-poly1305',
  'none',
]);
export const LEGACY_MAX_CHUNK = 0x3fff;
export const AEAD_TAG_LENGTH = 16;
export const SALT_WINDOW_MS = 60_000;
export const LEGACY_NONCE_LENGTHS = Object.freeze({
  'aes-128-gcm': 12,
  'aes-192-gcm': 12,
  'aes-256-gcm': 12,
  'chacha20-ietf-poly1305': 12,
  'xchacha20-ietf-poly1305': 24,
});

const text = typeof TextEncoder === 'undefined' ? null : new TextEncoder();
const bytes = value => {
  if (value instanceof Uint8Array) return value;
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (typeof value === 'string') return text ? text.encode(value) : utf8ToBytes(value);
  throw new TypeError('expected bytes or string');
};
const copy = value => new Uint8Array(bytes(value));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
const u16be = value => Uint8Array.of((value >>> 8) & 255, value & 255);
const readU16be = value => (value[0] << 8) | value[1];

export class ProtocolError extends Error {
  constructor(code, message = code, details = undefined) {
    super(message);
    this.name = 'ProtocolError';
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}

export function normalizeLegacyMethod(method = 'none') {
  const normalized = String(method).toLowerCase().replaceAll('_', '-');
  if (normalized === 'chacha20-poly1305') return 'chacha20-ietf-poly1305';
  if (normalized === 'xchacha20-poly1305') return 'xchacha20-ietf-poly1305';
  if (!LEGACY_METHODS.includes(normalized)) {
    throw new ProtocolError('METHOD', `unsupported Shadowsocks method: ${method}`);
  }
  return normalized;
}

export function legacyKeyLength(method) {
  switch (normalizeLegacyMethod(method)) {
    case 'aes-128-gcm': return 16;
    case 'aes-192-gcm': return 24;
    case 'aes-256-gcm':
    case 'chacha20-ietf-poly1305':
    case 'xchacha20-ietf-poly1305': return 32;
    case 'none': return 0;
  }
}

/** EVP_BytesToKey-compatible master key derivation used by legacy Shadowsocks. */
export function deriveLegacyKey(password, length) {
  if (!Number.isInteger(length) || length < 0) throw new TypeError('invalid legacy key length');
  const pass = bytes(password);
  const out = new Uint8Array(length);
  let previous = new Uint8Array(0);
  let offset = 0;
  while (offset < length) {
    previous = md5(concat(previous, pass));
    const take = Math.min(previous.length, length - offset);
    out.set(previous.subarray(0, take), offset);
    offset += take;
  }
  return out;
}

export function deriveLegacySessionKey(masterKey, salt) {
  const key = copy(masterKey);
  const iv = copy(salt);
  return hkdf(sha1, key, iv, utf8ToBytes('ss-subkey'), key.length);
}

function resolveLegacyKey(options, method) {
  const length = legacyKeyLength(method);
  if (length === 0) return new Uint8Array(0);
  if (options.key !== undefined) {
    const key = copy(options.key);
    if (key.length !== length) throw new ProtocolError('KEY', `legacy key must be ${length} bytes`);
    return key;
  }
  if (options.password === undefined || options.password === '') throw new ProtocolError('KEY', 'legacy password or key is required');
  return deriveLegacyKey(options.password, length);
}

function cipherFactory(method, key, nonce) {
  switch (method) {
    case 'aes-128-gcm':
    case 'aes-192-gcm':
    case 'aes-256-gcm': return gcm(key, nonce);
    case 'chacha20-ietf-poly1305': return chacha20poly1305(key, nonce);
    case 'xchacha20-ietf-poly1305': return xchacha20poly1305(key, nonce);
    default: throw new ProtocolError('METHOD', `method has no AEAD: ${method}`);
  }
}

function incrementNonce(nonce) {
  for (let i = 0; i < nonce.length; i++) {
    nonce[i] = (nonce[i] + 1) & 255;
    if (nonce[i] !== 0) return;
  }
}

function decrypt(cipher, ciphertext, nonce, code = 'AUTH_FAILED') {
  try {
    const plain = cipherFactory(cipher.method, cipher.key, nonce).decrypt(ciphertext);
    incrementNonce(nonce);
    return plain;
  } catch (error) {
    throw new ProtocolError(code, 'Shadowsocks AEAD authentication failed', { cause: error });
  }
}

function encrypt(cipher, plaintext, nonce) {
  const out = cipherFactory(cipher.method, cipher.key, nonce).encrypt(plaintext);
  incrementNonce(nonce);
  return out;
}

function newCipher(method, masterKey, salt) {
  return {
    method,
    salt: copy(salt),
    key: deriveLegacySessionKey(masterKey, salt),
    nonce: new Uint8Array(LEGACY_NONCE_LENGTHS[method]),
  };
}

function appendBytes(target, value) {
  if (!value.length) return target;
  return target.length ? concat(target, value) : copy(value);
}

function takeBytes(state, count) {
  const out = state.buffer.subarray(0, count);
  state.buffer = state.buffer.subarray(count);
  return out;
}

export function parseSocksAddress(buffer) {
  if (!buffer.length) return { incomplete: true };
  const type = buffer[0];
  let offset = 1;
  let host;
  if (type === 1) {
    if (buffer.length < offset + 4 + 2) return { incomplete: true };
    host = `${buffer[offset]}.${buffer[offset + 1]}.${buffer[offset + 2]}.${buffer[offset + 3]}`;
    offset += 4;
  } else if (type === 3) {
    if (buffer.length < offset + 1) return { incomplete: true };
    const length = buffer[offset++];
    if (buffer.length < offset + length + 2) return { incomplete: true };
    host = new TextDecoder().decode(buffer.subarray(offset, offset + length));
    offset += length;
  } else if (type === 4) {
    if (buffer.length < offset + 16 + 2) return { incomplete: true };
    const words = [];
    for (let i = 0; i < 8; i++) words.push(((buffer[offset + i * 2] << 8) | buffer[offset + i * 2 + 1]).toString(16));
    host = words.join(':');
    offset += 16;
  } else {
    throw new ProtocolError('FORMAT', `unsupported SOCKS address type: ${type}`);
  }
  return { address: { host, port: readU16be(buffer.subarray(offset, offset + 2)), type, next: offset + 2 }, next: offset + 2 };
}

export class SaltReplayWindow {
  constructor({ windowMs = SALT_WINDOW_MS, nowMs = () => Date.now() } = {}) {
    this.windowMs = windowMs;
    this.nowMs = nowMs;
    this.salts = new Map();
  }

  prune(now = this.nowMs()) {
    for (const [key, seenAt] of this.salts) if (now - seenAt >= this.windowMs) this.salts.delete(key);
  }

  checkAndAdd(salt, now = this.nowMs()) {
    const value = copy(salt);
    this.prune(now);
    const key = bytesToHex(value);
    if (this.salts.has(key)) throw new ProtocolError('SALT_REUSE', 'Shadowsocks salt was reused inside the replay window');
    this.salts.set(key, now);
    return true;
  }

  has(salt, now = this.nowMs()) {
    this.prune(now);
    return this.salts.has(bytesToHex(bytes(salt)));
  }
}

export class LegacySSServerCodec {
  constructor(options = {}) {
    this.method = normalizeLegacyMethod(options.method || 'none');
    this.masterKey = resolveLegacyKey(options, this.method);
    this.parseAddress = options.parseAddress !== false && options.decodeOnly !== true;
    this.nowMs = options.nowMs || (() => Date.now());
    this.replay = options.replay || new SaltReplayWindow({ nowMs: this.nowMs });
    this.maxChunk = options.maxChunk || LEGACY_MAX_CHUNK;
    this.buffer = new Uint8Array(0);
    this.pending = new Uint8Array(0);
    this.state = this.method === 'none' ? 'address' : 'salt';
    this.cipher = null;
    this.address = null;
    this.headerBytes = new Uint8Array(0);
    this.handshake = null;
    this.responseSalt = options.responseSalt === undefined ? null : copy(options.responseSalt);
    if (this.method !== 'none' && this.responseSalt && this.responseSalt.length !== this.masterKey.length) {
      throw new ProtocolError('SALT', `response salt must be ${this.masterKey.length} bytes`);
    }
    this.responseCipher = null;
    this.responseStarted = false;
  }

  get saltLength() {
    return this.masterKey.length;
  }

  get sessionKey() {
    return this.cipher?.key ? copy(this.cipher.key) : null;
  }

  feed(input) {
    const incoming = bytes(input);
    if (incoming.length) this.buffer = appendBytes(this.buffer, incoming);
    try {
      this.#process();
    } catch (error) {
      if (error instanceof ProtocolError) throw error;
      throw new ProtocolError('FORMAT', error.message, { cause: error });
    }
    const payload = this.pending;
    this.pending = new Uint8Array(0);
    return this.#result(payload);
  }

  _feedPlain(input) {
    const incoming = bytes(input);
    if (incoming.length) this.buffer = appendBytes(this.buffer, incoming);
    this.#processPlain();
    const payload = this.pending;
    this.pending = new Uint8Array(0);
    return this.#result(payload);
  }

  finish() {
    if (this.method === 'none') {
      if (this.address) return { status: 'ok', address: this.address, handshake: this.handshake };
      if (this.headerBytes.length) throw new ProtocolError('TRUNCATED_ADDRESS', 'truncated Shadowsocks address');
      throw new ProtocolError('TRUNCATED_HANDSHAKE', 'missing Shadowsocks address');

    }
    if (this.state === 'salt') throw new ProtocolError('TRUNCATED_SALT', 'truncated Shadowsocks salt');
    if (this.state === 'length' && this.buffer.length) throw new ProtocolError('TRUNCATED_LENGTH', 'truncated Shadowsocks length frame');
    if (this.state === 'payload') throw new ProtocolError('TRUNCATED_PAYLOAD', 'truncated Shadowsocks payload frame');
    if (this.state === 'length' && !this.address && this.parseAddress) throw new ProtocolError('TRUNCATED_ADDRESS', 'missing Shadowsocks address');
    return { status: 'ok', address: this.address, handshake: this.handshake };
  }

  encodeDownstream(input) {
    const payload = bytes(input);
    if (!payload.length) return new Uint8Array(0);
    if (this.method === 'none') return copy(payload);
    if (!this.responseStarted) {
      if (!this.responseSalt) this.responseSalt = randomBytes(this.saltLength);
      this.responseCipher = newCipher(this.method, this.masterKey, this.responseSalt);
      this.responseStarted = true;
      const frames = [copy(this.responseSalt)];
      this.#encodeFrames(frames, payload);
      return concat(...frames);
    }
    const frames = [];
    this.#encodeFrames(frames, payload);
    return concat(...frames);
  }

  #encodeFrames(frames, payload) {
    for (let offset = 0; offset < payload.length; offset += this.maxChunk) {
      const chunk = payload.subarray(offset, Math.min(payload.length, offset + this.maxChunk));
      frames.push(encrypt(this.responseCipher, u16be(chunk.length), this.responseCipher.nonce));
      frames.push(encrypt(this.responseCipher, chunk, this.responseCipher.nonce));
    }
  }

  #process() {
    if (this.method === 'none') {
      this.#processPlain();
      return;
    }
    if (this.state === 'salt') {
      if (this.buffer.length < this.saltLength) return;
      const salt = takeBytes(this, this.saltLength);
      this.replay.checkAndAdd(salt, this.nowMs());
      this.cipher = newCipher(this.method, this.masterKey, salt);
      this.state = 'length';
    }
    while (true) {
      if (this.state === 'length') {
        if (this.buffer.length < 2 + AEAD_TAG_LENGTH) return;
        const encryptedLength = takeBytes(this, 2 + AEAD_TAG_LENGTH);
        const plainLength = decrypt(this.cipher, encryptedLength, this.cipher.nonce);
        if (plainLength.length !== 2) throw new ProtocolError('FORMAT', 'invalid Shadowsocks length frame');
        const length = readU16be(plainLength);
        if (length > this.maxChunk) throw new ProtocolError('FORMAT', `Shadowsocks chunk exceeds ${this.maxChunk} bytes`);
        this.nextLength = length;
        this.state = 'payload';
      }
      if (this.state === 'payload') {
        const needed = this.nextLength + AEAD_TAG_LENGTH;
        if (this.buffer.length < needed) return;
        const encryptedPayload = takeBytes(this, needed);
        const plaintext = decrypt(this.cipher, encryptedPayload, this.cipher.nonce);
        if (plaintext.length !== this.nextLength) throw new ProtocolError('FORMAT', 'invalid Shadowsocks payload frame');
        this.#acceptPlaintext(plaintext);
        this.state = 'length';
      }
    }
  }

  #processPlain() {
    if (!this.buffer.length) return;
    const plain = takeBytes(this, this.buffer.length);
    this.#acceptPlaintext(plain);
  }

  #acceptPlaintext(plaintext) {
    if (!this.parseAddress || this.address) {
      this.pending = appendBytes(this.pending, plaintext);
      return;
    }
    this.headerBytes = appendBytes(this.headerBytes, plaintext);
    const parsed = parseSocksAddress(this.headerBytes);
    if (parsed.incomplete) return;
    this.address = parsed.address;
    const firstPayload = this.headerBytes.subarray(parsed.next);
    this.handshake = {
      salt: this.cipher ? copy(this.cipher.salt || new Uint8Array(0)) : undefined,
      address: this.address,
      firstPayload: copy(firstPayload),
    };
    if (firstPayload.length) this.pending = appendBytes(this.pending, firstPayload);
    this.headerBytes = new Uint8Array(0);
  }

  #result(payload) {
    const result = {
      status: this.#isComplete() ? 'ok' : 'incomplete',
      payload: copy(payload),
    };
    if (this.address) result.address = this.address;
    if (this.handshake) result.handshake = this.handshake;
    return result;
  }

  #isComplete() {
    if (this.method === 'none') return Boolean(this.address);
    return this.state === 'length' && (!this.parseAddress || Boolean(this.address));
  }
}

export function createLegacyServerCodec(options) {
  return new LegacySSServerCodec(options);
}

export const legacySS = createLegacyServerCodec;
export const createLegacySSServerCodec = createLegacyServerCodec;
