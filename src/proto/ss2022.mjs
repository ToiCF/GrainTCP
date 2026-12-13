import { gcm } from '@noble/ciphers/aes.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { randomBytes } from '@noble/ciphers/utils.js';
import { blake3 } from '@noble/hashes/blake3.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { parseSocksAddress, ProtocolError, SaltReplayWindow } from './ss.mjs';

export const SS2022_METHODS = Object.freeze([
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
]);
export const SS2022_MAX_CHUNK = 0xffff;
export const SS2022_TAG_LENGTH = 16;
export const SS2022_TIMESTAMP_WINDOW_SEC = 30;
export const SS2022_SALT_WINDOW_MS = 60_000;
export const SS2022_NONCE_LENGTH = 12;

const bytes = value => {
  if (value instanceof Uint8Array) return value;
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (typeof value === 'string') return utf8ToBytes(value);
  throw new TypeError('expected bytes or string');
};
const copy = value => new Uint8Array(bytes(value));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
};
const readU16be = value => (value[0] << 8) | value[1];
const u16be = value => Uint8Array.of((value >>> 8) & 255, value & 255);
const readU64be = value => Number(new DataView(value.buffer, value.byteOffset, 8).getBigUint64(0));
const writeU64be = value => {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value));
  return out;
};
const take = (state, count) => {
  const out = state.buffer.subarray(0, count);
  state.buffer = state.buffer.subarray(count);
  return out;
};
const append = (state, value) => {
  if (!value.length) return;
  state.pending = state.pending.length ? concat(state.pending, value) : copy(value);
};

function methodInfo(method) {
  const normalized = String(method || '').toLowerCase();
  switch (normalized) {
    case '2022-blake3-aes-128-gcm': return { method: normalized, keyLength: 16, nonceLength: SS2022_NONCE_LENGTH, factory: gcm };
    case '2022-blake3-aes-256-gcm': return { method: normalized, keyLength: 32, nonceLength: SS2022_NONCE_LENGTH, factory: gcm };
    case '2022-blake3-chacha20-poly1305': return { method: normalized, keyLength: 32, nonceLength: SS2022_NONCE_LENGTH, factory: chacha20poly1305 };
    default: throw new ProtocolError('METHOD', `unsupported Shadowsocks 2022 method: ${method}`);
  }
}

export function ss2022KeyLength(method) {
  return methodInfo(method).keyLength;
}

export function deriveSessionKey2022(psk, salt, length = bytes(psk).length) {
  const key = copy(psk);
  const iv = copy(salt);
  if (key.length !== length || iv.length !== length) throw new ProtocolError('KEY', `SS2022 PSK and salt must be ${length} bytes`);
  return blake3(concat(key, iv), { context: utf8ToBytes('shadowsocks 2022 session subkey'), dkLen: length });
}

function resolvePsk(options, info) {
  if (options.psk !== undefined) {
    const psk = copy(options.psk);
    if (psk.length !== info.keyLength) throw new ProtocolError('KEY', `SS2022 PSK must be ${info.keyLength} bytes`);
    return psk;
  }
  if (options.password !== undefined && options.password !== '') {
    const raw = typeof options.password === 'string' ? Uint8Array.from(atob(options.password), c => c.charCodeAt(0)) : copy(options.password);
    if (raw.length !== info.keyLength) throw new ProtocolError('KEY', `SS2022 password must decode to ${info.keyLength} bytes`);
    return raw;
  }
  throw new ProtocolError('KEY', 'SS2022 PSK is required');
}

function incrementNonce(nonce) {
  for (let i = 0; i < nonce.length; i++) {
    nonce[i] = (nonce[i] + 1) & 255;
    if (nonce[i]) return;
  }
}

function newCipher(info, key) {
  return { info, key, nonce: new Uint8Array(info.nonceLength) };
}
function seal(cipher, plain) {
  const out = cipher.info.factory(cipher.key, cipher.nonce).encrypt(plain);
  incrementNonce(cipher.nonce);
  return out;
}
function open(cipher, encrypted) {
  try {
    const out = cipher.info.factory(cipher.key, cipher.nonce).decrypt(encrypted);
    incrementNonce(cipher.nonce);
    return out;
  } catch (error) {
    throw new ProtocolError('AUTH_FAILED', 'Shadowsocks 2022 AEAD authentication failed', { cause: error });
  }
}

function parseRequestHeader(plaintext) {
  if (plaintext.length < 11) throw new ProtocolError('FORMAT', 'SS2022 request fixed header is too short');
  if (plaintext[0] !== 0) throw new ProtocolError('HEADER_TYPE', `expected client header type 0, got ${plaintext[0]}`);
  return { timestamp: readU64be(plaintext.subarray(1, 9)), length: readU16be(plaintext.subarray(9, 11)) };
}

export class SS2022ServerCodec {
  constructor(options = {}) {
    this.info = methodInfo(options.method || '2022-blake3-aes-128-gcm');
    this.psk = resolvePsk(options, this.info);
    this.nowSec = options.nowSec || (() => Math.floor(Date.now() / 1000));
    this.replay = options.replay || new SaltReplayWindow({ windowMs: SS2022_SALT_WINDOW_MS, nowMs: () => this.nowSec() * 1000 });
    this.maxChunk = options.maxChunk || SS2022_MAX_CHUNK;
    this.buffer = new Uint8Array(0);
    this.pending = new Uint8Array(0);
    this.state = 'salt';
    this.cipher = null;
    this.requestSalt = null;
    this.address = null;
    this.headerBytes = new Uint8Array(0);
    this.handshake = null;
    this.nextLength = 0;
    this.responseSalt = options.responseSalt === undefined ? null : copy(options.responseSalt);
    if (this.responseSalt && this.responseSalt.length !== this.info.keyLength) throw new ProtocolError('SALT', `response salt must be ${this.info.keyLength} bytes`);
    this.responseCipher = null;
    this.responseStarted = false;
  }

  feed(input) {
    const incoming = bytes(input);
    if (incoming.length) this.buffer = this.buffer.length ? concat(this.buffer, incoming) : copy(incoming);
    this.#process();
    const payload = this.pending;
    this.pending = new Uint8Array(0);
    return this.#result(payload);
  }

  finish() {
    if (this.state === 'salt') throw new ProtocolError('TRUNCATED_SALT', 'truncated SS2022 salt');
    if (this.state === 'fixed') throw new ProtocolError('TRUNCATED_FIXED', 'truncated SS2022 fixed header');
    if (this.state === 'variable') throw new ProtocolError('TRUNCATED_VARIABLE', 'truncated SS2022 variable header');
    if (this.state === 'payload') throw new ProtocolError('TRUNCATED_PAYLOAD', 'truncated SS2022 payload chunk');
    if (this.state === 'length' && this.buffer.length) throw new ProtocolError('TRUNCATED_LENGTH', 'truncated SS2022 length chunk');
    if (!this.address) throw new ProtocolError('TRUNCATED_ADDRESS', 'missing SS2022 destination address');
    return { status: 'ok', address: this.address, handshake: this.handshake };
  }

  encodeDownstream(input) {
    const payload = bytes(input);
    if (!payload.length) return new Uint8Array(0);
    if (!this.responseStarted) {
      if (!this.requestSalt) throw new ProtocolError('STATE', 'SS2022 request must be parsed before response');
      if (!this.responseSalt) this.responseSalt = randomBytes(this.info.keyLength);
      this.responseCipher = newCipher(this.info, deriveSessionKey2022(this.psk, this.responseSalt, this.info.keyLength));
      this.responseStarted = true;
      const firstLength = Math.min(payload.length, this.maxChunk);
      const header = concat(Uint8Array.of(1), writeU64be(this.nowSec()), this.requestSalt, u16be(firstLength));
      const frames = [this.responseSalt, seal(this.responseCipher, header)];
      this.#encodeResponseFrames(frames, payload, firstLength);
      return concat(...frames);
    }
    const frames = [];
    this.#encodeResponseFrames(frames, payload, payload.length);
    return concat(...frames);
  }

  #encodeResponseFrames(frames, payload, firstLength = 0) {
    let offset = 0;
    if (firstLength) {
      frames.push(seal(this.responseCipher, payload.subarray(0, firstLength)));
      offset = firstLength;
    }
    for (; offset < payload.length; offset += this.maxChunk) {
      const chunk = payload.subarray(offset, Math.min(offset + this.maxChunk, payload.length));
      frames.push(seal(this.responseCipher, u16be(chunk.length)));
      frames.push(seal(this.responseCipher, chunk));
    }
  }

  #process() {
    if (this.state === 'salt') {
      if (this.buffer.length < this.info.keyLength) return;
      this.requestSalt = copy(take(this, this.info.keyLength));
      if (typeof this.replay.checkAndAdd === 'function') this.replay.checkAndAdd(this.requestSalt, this.nowSec() * 1000);
      else {
        const key = Array.from(this.requestSalt).join(',');
        const seen = this.replay;
        if (seen.has(key)) throw new ProtocolError('SALT_REUSE', 'Shadowsocks 2022 salt was reused inside the replay window');
        seen.add(key);
      }
      this.cipher = newCipher(this.info, deriveSessionKey2022(this.psk, this.requestSalt, this.info.keyLength));
      this.state = 'fixed';
    }
    while (true) {
      if (this.state === 'fixed') {
        const fixedLength = 11 + SS2022_TAG_LENGTH;
        if (this.buffer.length < fixedLength) return;
        const fixed = open(this.cipher, take(this, fixedLength));
        const parsed = parseRequestHeader(fixed);
        const age = Math.abs(this.nowSec() - parsed.timestamp);
        if (age > SS2022_TIMESTAMP_WINDOW_SEC) throw new ProtocolError('TIMESTAMP', `SS2022 timestamp differs by ${age}s`);
        this.nextLength = parsed.length;
        if (this.nextLength > this.maxChunk) throw new ProtocolError('FORMAT', 'SS2022 header length exceeds maximum');
        this.state = 'variable';
      }
      if (this.state === 'variable') {
        if (this.buffer.length < this.nextLength + SS2022_TAG_LENGTH) return;
        const variable = open(this.cipher, take(this, this.nextLength + SS2022_TAG_LENGTH));
        this.#acceptVariable(variable);
        this.state = 'length';
      }
      if (this.state === 'length') {
        if (this.buffer.length < 2 + SS2022_TAG_LENGTH) return;
        const plainLength = open(this.cipher, take(this, 2 + SS2022_TAG_LENGTH));
        this.nextLength = readU16be(plainLength);
        if (this.nextLength > this.maxChunk) throw new ProtocolError('FORMAT', 'SS2022 chunk length exceeds maximum');
        this.state = 'payload';
      }
      if (this.state === 'payload') {
        if (this.buffer.length < this.nextLength + SS2022_TAG_LENGTH) return;
        const payload = open(this.cipher, take(this, this.nextLength + SS2022_TAG_LENGTH));
        append(this, payload);
        this.state = 'length';
      }
    }
  }

  #acceptVariable(variable) {
    const parsed = parseSocksAddress(variable);
    if (parsed.incomplete) throw new ProtocolError('FORMAT', 'SS2022 variable header has no complete address');
    if (variable.length < parsed.next + 2) throw new ProtocolError('FORMAT', 'SS2022 variable header has no padding length');
    const paddingLength = readU16be(variable.subarray(parsed.next, parsed.next + 2));
    const payloadOffset = parsed.next + 2 + paddingLength;
    if (payloadOffset > variable.length) throw new ProtocolError('PADDING', 'SS2022 padding exceeds variable header');
    this.address = parsed.address;
    this.headerBytes = copy(variable);
    const firstPayload = variable.subarray(payloadOffset);
    if (paddingLength === 0 && firstPayload.length === 0) throw new ProtocolError('NO_PAYLOAD', 'SS2022 request has neither padding nor payload');
    this.handshake = { salt: copy(this.requestSalt), address: this.address, paddingLength, firstPayload: copy(firstPayload) };
    append(this, firstPayload);
  }

  #result(payload) {
    const result = { status: this.state === 'length' && Boolean(this.address) ? 'ok' : 'incomplete', payload: copy(payload) };
    if (this.address) result.address = this.address;
    if (this.handshake) result.handshake = this.handshake;
    return result;
  }
}

export function createSS2022ServerCodec(options) {
  return new SS2022ServerCodec(options);
}

export const ss2022 = createSS2022ServerCodec;
export { ProtocolError, SaltReplayWindow };
