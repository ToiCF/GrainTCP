import { gcm } from '@noble/ciphers/aes.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { md5 } from '@noble/hashes/legacy.js';
import { shake128 } from '@noble/hashes/sha3.js';
import { decodeGostRequest, encodeGostResponse } from './frame/gost.mjs';
import { uuidBytes } from './dial.mjs';
import { createMuxRelay } from './mux-relay.mjs';
import {
  COMMAND,
  KDF_SALT,
  OPTION,
  SECURITY,
  VmessChunkReader,
  VmessChunkWriter,
  createResponseHeader,
  deriveKdf,
  parseAeadHandshake,
  responseSession,
} from './proto/vmess.mjs';
import { createLegacyServerCodec } from './proto/ss.mjs';
import { createSS2022ServerCodec } from './proto/ss2022.mjs';
import { trojan, trojanKey } from './proto/trojan.mjs';
import { trojanSS } from './proto/trojan-ss.mjs';
import { vless } from './proto/vless.mjs';

export const DEFAULT_VLESS_UUID = '2523c510-9ff0-415b-9582-93949bfae7e3';

const PATH_PROTOCOLS = Object.freeze({
  '/': 'vless',
  '/lite': 'vless',
  '/tj': 'trojan',
  '/vm': 'vmess',
  '/ss': 'ss',
  '/ss2022': 'ss2022',
  '/tss': 'trojan-ss',
  '/gost': 'gost',
  '/smux': 'smux',
  '/singmux': 'sing-mux',
  '/gost-mux': 'gost-mux',
  '/v2mux': 'legacy-v2mux',
  '/xudp': 'xudp-dns',
});

const EMPTY = new Uint8Array(0);
const encoder = new TextEncoder();

const bytes = value => {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  throw new TypeError('WebSocket data must be binary');
};
const copy = value => new Uint8Array(bytes(value));
const concat = (...parts) => {
  const filtered = parts.filter(part => part && part.length);
  if (!filtered.length) return new Uint8Array(0);
  const out = new Uint8Array(filtered.reduce((size, part) => size + part.length, 0));
  let offset = 0;
  for (const part of filtered) { out.set(part, offset); offset += part.length; }
  return out;
};

export function protocolForPath(pathname) {
  return PATH_PROTOCOLS[pathname] || null;
}

function required(env, name, label = name) {
  const value = env?.[name];
  if (value === undefined || value === null || value === '') throw new Error(`${label} is not configured`);
  return value;
}

function addressFrom(parsed) {
  if (!parsed) return undefined;
  return { host: parsed.host, port: parsed.port };
}

function protocolError(result, name) {
  if (!result?.err) return;
  throw new Error(`${name} authentication or header error: ${result.err}`);
}

function streamParser(parser, name) {
  let pending = EMPTY;
  let ready = null;
  return {
    feed(inputValue) {
      const input = bytes(inputValue);
      if (ready) return { ready: true, address: ready.address, payload: copy(input) };
      if (input.length) pending = concat(pending, input);
      const result = parser(pending);
      if (!result) return { ready: false, payload: EMPTY };
      protocolError(result, name);
      ready = { address: addressFrom(result) };
      const payload = result.rest ? copy(result.rest) : EMPTY;
      pending = EMPTY;
      return { ready: true, address: ready.address, payload, response: result.reply ? copy(result.reply) : undefined };
    },
    encodeDownstream(input) { return copy(input); },
  };
}

function codecStream(codec) {
  let ready = null;
  return {
    feed(inputValue) {
      const result = codec.feed(bytes(inputValue));
      if (!ready && result.status === 'ok') ready = { address: addressFrom(result.address) };
      return {
        ready: Boolean(ready),
        address: ready?.address,
        payload: result.payload ? copy(result.payload) : EMPTY,
      };
    },
    encodeDownstream(input) { return copy(codec.encodeDownstream(bytes(input))); },
  };
}

function makeShake(seed) {
  const source = copy(seed);
  let data = EMPTY;
  let offset = 0;
  return {
    next() {
      if (offset + 2 > data.length) data = shake128(source, { dkLen: Math.max(offset + 2, data.length ? data.length * 2 : 64) });
      const value = (data[offset] << 8) | data[offset + 1];
      offset += 2;
      return value;
    },
  };
}

function nonce12(base, counter) {
  const source = bytes(base);
  const out = new Uint8Array(12);
  out[0] = (counter >>> 8) & 255;
  out[1] = counter & 255;
  out.set(source.subarray(2, 12), 2);
  return out;
}

function chachaKey(key) {
  const first = md5(bytes(key));
  return concat(first, md5(first));
}

function openAuthenticatedLength(config, counter, encrypted) {
  const baseKey = config.lengthKey ?? config.key;
  const baseIv = config.lengthIv ?? config.iv;
  const key = deriveKdf(baseKey, KDF_SALT.AUTHENTICATED_LENGTH).subarray(0, 16);
  const nonce = nonce12(baseIv, counter);
  const plaintext = config.security === SECURITY.CHACHA20_POLY1305
    ? chacha20poly1305(chachaKey(key), nonce).decrypt(encrypted)
    : gcm(key, nonce).decrypt(encrypted);
  if (plaintext.length !== 2) throw new Error('VMess authenticated length is invalid');
  return (plaintext[0] << 8) | plaintext[1];
}

/**
 * VmessChunkReader is deliberately a chunk codec, while WebSocket messages may
 * split a VMess frame at any byte. This adapter only hands complete wire frames
 * to the real codec and keeps its framing counters in step with it.
 */
export class VmessStreamDecoder {
  constructor(options = {}) {
    this.security = options.security ?? SECURITY.NONE;
    this.option = options.option ?? OPTION.CHUNK_STREAM;
    this.key = copy(options.key);
    this.iv = copy(options.iv);
    this.lengthKey = options.lengthKey === undefined ? undefined : copy(options.lengthKey);
    this.lengthIv = options.lengthIv === undefined ? undefined : copy(options.lengthIv);
    this.reader = new VmessChunkReader({
      security: this.security,
      option: this.option,
      key: this.key,
      iv: this.iv,
      lengthKey: this.lengthKey,
      lengthIv: this.lengthIv,
    });
    this.buffer = EMPTY;
    this.lengthCounter = 0;
    this.global = this.option & OPTION.GLOBAL_PADDING ? makeShake(this.iv) : null;
    this.masking = this.option & OPTION.CHUNK_MASKING ? (this.global || makeShake(this.iv)) : null;
    this.pendingFrame = null;
    this.framed = this.security !== SECURITY.NONE || Boolean(this.option & OPTION.CHUNK_STREAM);
  }

  push(inputValue) {
    const input = bytes(inputValue);
    if (!input.length) return EMPTY;
    if (!this.framed) return copy(this.reader.read(input));
    this.buffer = concat(this.buffer, input);
    const parts = [];
    for (;;) {
      let frameLength;
      if (this.pendingFrame) {
        frameLength = this.pendingFrame;
      } else if (this.option & OPTION.AUTHENTICATED_LENGTH) {
        if (this.buffer.length < 18) break;
        const dataLength = openAuthenticatedLength(this, this.lengthCounter, this.buffer.subarray(0, 18));
        this.lengthCounter += 1;
        const padding = this.global ? this.global.next() % 64 : 0;
        if (dataLength < 0 || dataLength > 0xffff) throw new Error('VMess frame length is invalid');
        frameLength = 18 + dataLength + 16;
        this.pendingFrame = frameLength;
      } else {
        if (this.buffer.length < 2) break;
        const padding = this.global ? this.global.next() % 64 : 0;
        let dataLength = (this.buffer[0] << 8) | this.buffer[1];
        if (this.masking) dataLength ^= this.masking.next();
        if (dataLength < padding) throw new Error('VMess padding exceeds frame length');
        frameLength = 2 + dataLength;
        this.pendingFrame = frameLength;
      }
      if (this.buffer.length < frameLength) break;
      const frame = this.buffer.subarray(0, frameLength);
      this.buffer = this.buffer.subarray(frameLength);
      this.pendingFrame = null;
      const payload = this.reader.read(frame);
      if (payload.length) parts.push(payload);
    }
    return concat(...parts);
  }

  finish() {
    if (this.buffer.length || this.pendingFrame) throw new Error('truncated VMess frame');
    return EMPTY;
  }
}

function vmessStream(env) {
  const uuid = uuidBytes(required(env, 'VMESS_UUID', 'VMess UUID'));
  let handshake = EMPTY;
  let parsed = null;
  let reader = null;
  let writer = null;
  return {
    feed(inputValue) {
      const input = bytes(inputValue);
      if (parsed) return { ready: true, address: addressFrom(parsed.address), payload: reader.push(input) };
      if (input.length) handshake = concat(handshake, input);
      try {
        parsed = parseAeadHandshake(handshake, { uuid });
      } catch (error) {
        if (error?.code === 'truncated' || /truncated|short/i.test(error?.message || '')) return { ready: false, payload: EMPTY };
        throw error;
      }
      const response = responseSession(parsed);
      reader = new VmessStreamDecoder({
        security: parsed.security,
        option: parsed.option,
        key: parsed.bodyKey,
        iv: parsed.bodyIv,
        lengthKey: parsed.bodyKey,
        lengthIv: parsed.bodyIv,
      });
      writer = new VmessChunkWriter({
        security: parsed.security,
        option: parsed.option,
        key: response.bodyKey,
        iv: response.bodyIv,
        lengthKey: response.lengthKey,
        lengthIv: response.lengthIv,
      });
      const payload = reader.push(parsed.payload);
      handshake = EMPTY;
      return {
        ready: true,
        address: addressFrom(parsed.address),
        payload,
        response: createResponseHeader(parsed),
      };
    },
    encodeDownstream(input) {
      if (!writer) throw new Error('VMess handshake is not complete');
      return writer.write(bytes(input));
    },
  };
}

function gostStream(env) {
  const username = required(env, 'GOST_USER', 'GOST username');
  const password = required(env, 'GOST_PASS', 'GOST password');
  let pending = EMPTY;
  let request = null;
  return {
    feed(inputValue) {
      const input = bytes(inputValue);
      if (request) return { ready: true, address: { host: request.host, port: request.port }, payload: copy(input) };
      if (input.length) pending = concat(pending, input);
      const decoded = decodeGostRequest(pending);
      if (!decoded) return { ready: false, payload: EMPTY };
      if (decoded.username !== username || decoded.password !== password) throw new Error('GOST authentication failed');
      request = decoded;
      const rest = pending.subarray(decoded.next);
      pending = EMPTY;
      return {
        ready: true,
        address: { host: decoded.host, port: decoded.port },
        payload: copy(rest),
        response: encodeGostResponse(0),
      };
    },
    encodeDownstream(input) { return copy(input); },
  };
}

function muxStream(kind, env) {
  const dial = env.__dial;
  if (typeof dial !== 'function') throw new Error(`${kind} dial is not configured`);
  const options = { uuid: env.VLESS_UUID || env.UUID || DEFAULT_VLESS_UUID, dial, username: env.GOST_USER, password: env.GOST_PASS, onOutput: env.__onOutput };
  if (kind === 'legacy-v2mux') options.ss = { method: env.SS_METHOD, password: env.SS_PASSWORD };
  if (kind === 'xudp-dns') options.dnsConnector = env.__dnsConnector;
  const adapter = createMuxRelay(kind, options);
  return {
    mux: true,
    feed(input) { return adapter.feed(input); },
    async close() { return adapter.close(); },
    async finish() { return adapter.finish(); },
    encodeDownstream() { return EMPTY; },
  };
}

export function createProtocolSession(name, env = {}) {
  switch (name) {
    case 'vless': {
      const id = uuidBytes(env.VLESS_UUID || env.UUID || DEFAULT_VLESS_UUID);
      return streamParser(vless(id), 'VLESS');
    }
    case 'trojan': {
      const password = required(env, 'TROJAN_PASSWORD', 'Trojan password');
      return streamParser(trojan(trojanKey(password)), 'Trojan');
    }
    case 'vmess':
      return vmessStream(env);
    case 'ss': {
      const method = required(env, 'SS_METHOD', 'Shadowsocks method');
      const password = required(env, 'SS_PASSWORD', 'Shadowsocks password');
      return codecStream(createLegacyServerCodec({ method, password }));
    }
    case 'ss2022': {
      const method = required(env, 'SS2022_METHOD', 'Shadowsocks 2022 method');
      const password = required(env, 'SS2022_PASSWORD', 'Shadowsocks 2022 password');
      return codecStream(createSS2022ServerCodec({ method, password }));
    }
    case 'trojan-ss': {
      const password = required(env, 'TROJAN_SS_PASSWORD', 'Trojan+SS password');
      const method = env.SS_METHOD || 'aes-128-gcm';
      return codecStream(trojanSS({ method, trojanPassword: password, ssPassword: password }));
    }
    case 'gost':
      return gostStream(env);
    case 'smux':
    case 'sing-mux':
    case 'gost-mux':
    case 'legacy-v2mux':
    case 'xudp-dns':
      return muxStream(name, env);
    default:
      throw new Error(`unsupported WebSocket protocol: ${name}`);
  }
}

export function validateProtocolConfig(name, env = {}) {
  createProtocolSession(name, env);
  return true;
}

export { bytes as toBytes, concat };
void COMMAND;
