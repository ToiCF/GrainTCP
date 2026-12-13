import { ecb, gcm } from '@noble/ciphers/aes.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { md5 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { shake128 } from '@noble/hashes/sha3.js';

export const VERSION = 1;
export const CIPHER_OVERHEAD = 16;
export const MAX_PADDING_SIZE = 64;
export const AUTH_ID_TIME_WINDOW = 120;
export const CHUNK_SIZE = 15000;

export const SECURITY = Object.freeze({
  LEGACY: 1, AUTO: 2, AES_128_GCM: 3, CHACHA20_POLY1305: 4, NONE: 5, ZERO: 6,
});
export const COMMAND = Object.freeze({ TCP: 1, UDP: 2, MUX: 3 });
export const OPTION = Object.freeze({
  CHUNK_STREAM: 1, CONNECTION_REUSE: 2, CHUNK_MASKING: 4,
  GLOBAL_PADDING: 8, AUTHENTICATED_LENGTH: 16,
});
export const KDF_SALT = Object.freeze({
  AUTH_ID_ENCRYPTION_KEY: 'AES Auth ID Encryption',
  RESPONSE_HEADER_LENGTH_KEY: 'AEAD Resp Header Len Key',
  RESPONSE_HEADER_LENGTH_IV: 'AEAD Resp Header Len IV',
  RESPONSE_HEADER_PAYLOAD_KEY: 'AEAD Resp Header Key',
  RESPONSE_HEADER_PAYLOAD_IV: 'AEAD Resp Header IV',
  VMESS_AEAD_KDF: 'VMess AEAD KDF',
  HEADER_PAYLOAD_KEY: 'VMess Header AEAD Key',
  HEADER_PAYLOAD_IV: 'VMess Header AEAD Nonce',
  HEADER_LENGTH_KEY: 'VMess Header AEAD Key_Length',
  HEADER_LENGTH_IV: 'VMess Header AEAD Nonce_Length',
  AUTHENTICATED_LENGTH: 'auth_len',
});

const enc = new TextEncoder();
const dec = new TextDecoder();
const EMPTY = new Uint8Array(0);

export class VmessProtocolError extends Error {
  constructor(message, code = 'invalid') {
    super(`vmess: ${message}`);
    this.name = 'VmessProtocolError';
    this.code = code;
  }
}

const view = (value, name = 'bytes') => {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  throw new TypeError(`${name} must be bytes`);
};
const copy = value => new Uint8Array(view(value));
const text = value => typeof value === 'string' ? enc.encode(value) : view(value);
const cat = (...parts) => {
  const xs = parts.filter(x => x && x.length);
  const out = new Uint8Array(xs.reduce((n, x) => n + x.length, 0));
  let o = 0;
  for (const x of xs) { out.set(x, o); o += x.length; }
  return out;
};
const fail = (message, code = 'invalid') => { throw new VmessProtocolError(message, code); };
const need = (input, offset, length, what) => {
  if (offset < 0 || length < 0 || offset + length > input.length) fail(`truncated ${what}`, 'truncated');
};
const put16 = (out, o, n) => { out[o] = n >>> 8; out[o + 1] = n & 255; };
const get16 = (input, o) => (input[o] << 8) | input[o + 1];
const put32 = (out, o, n) => { out[o] = n >>> 24; out[o + 1] = n >>> 16; out[o + 2] = n >>> 8; out[o + 3] = n; };
const get32 = (input, o) => ((input[o] * 0x1000000) + (input[o + 1] << 16) + (input[o + 2] << 8) + input[o + 3]) >>> 0;
const uint16 = n => {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) fail('uint16 out of range', 'range');
  return n;
};
const equal = (a, b) => {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
};

function timestamp(value) {
  if (value instanceof Date) return Math.trunc(value.getTime() / 1000);
  if (value === undefined) return Math.trunc(Date.now() / 1000);
  const n = Number(value);
  if (!Number.isFinite(n)) fail('invalid timestamp', 'timestamp');
  return Math.trunc(n);
}

function randomBytes(source, length) {
  if (length === 0) return EMPTY;
  const value = source === undefined
    ? (globalThis.crypto?.getRandomValues ? globalThis.crypto.getRandomValues(new Uint8Array(length)) : fail('secure random source unavailable', 'random'))
    : typeof source === 'function' ? source(length) : source;
  const out = view(value, 'randomBytes');
  if (out.length !== length) fail(`randomBytes returned ${out.length}, wanted ${length}`, 'random');
  return copy(out);
}

function crc32(input) {
  let crc = 0xffffffff;
  for (const byte of input) {
    crc ^= byte;
    for (let i = 0; i < 8; i++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return (crc ^ 0xffffffff) >>> 0;
}
function fnv1a(input) {
  let hash = 0x811c9dc5;
  for (const byte of input) hash = Math.imul(hash ^ byte, 0x01000193) >>> 0;
  return hash >>> 0;
}

function nestedHmac(parent, key, message) {
  let k = view(key);
  if (k.length > 64) k = parent(k);
  const pad = new Uint8Array(64); pad.set(k);
  const inner = new Uint8Array(64); const outer = new Uint8Array(64);
  for (let i = 0; i < 64; i++) { inner[i] = pad[i] ^ 0x36; outer[i] = pad[i] ^ 0x5c; }
  return parent(cat(outer, parent(cat(inner, message))));
}

/** sing-vmess's recursive HMAC-SHA256 KDF. */
export function deriveKdf(key, salt, ...path) {
  let h = message => sha256(message);
  for (const part of [KDF_SALT.VMESS_AEAD_KDF, salt, ...path]) {
    const parent = h;
    const keyBytes = text(part);
    h = message => nestedHmac(parent, keyBytes, message);
  }
  return h(view(key));
}
export const kdf = deriveKdf;

function uuidBytes(uuid) {
  if (typeof uuid !== 'string') return view(uuid, 'UUID');
  const hex = uuid.replaceAll('-', '');
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) fail('invalid UUID', 'uuid');
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
export function commandKeyFromUuid(uuid) {
  return md5(cat(uuidBytes(uuid), enc.encode('c48619fe-8f02-49e0-b9e9-edf763e17e21')));
}
function commandKey(value) {
  if (value?.uuid !== undefined) return commandKeyFromUuid(value.uuid);
  const out = view(value, 'command key');
  if (out.length !== 16) fail('command key must be 16 bytes', 'key');
  return copy(out);
}

function aesEcb(key, data, decrypt = false) {
  return (decrypt ? ecb : ecb)(view(key), { disablePadding: true })[decrypt ? 'decrypt' : 'encrypt'](view(data));
}
function authKey(cmdKey) { return deriveKdf(cmdKey, KDF_SALT.AUTH_ID_ENCRYPTION_KEY).subarray(0, 16); }

export function createAuthId(cmdKeyInput, timeOrOptions, random) {
  const cmdKey = commandKey(cmdKeyInput);
  const options = timeOrOptions && typeof timeOrOptions === 'object'
    ? timeOrOptions : { timestamp: timeOrOptions, randomBytes: random };
  const plain = new Uint8Array(16);
  new DataView(plain.buffer).setBigInt64(0, BigInt(timestamp(options.timestamp)), false);
  const randomView = view(options.random ?? randomBytes(options.randomBytes, 4), 'auth random');
  if (randomView.length !== 4) fail('Auth ID random part must be 4 bytes', 'auth');
  plain.set(randomView, 8);
  put32(plain, 12, crc32(plain.subarray(0, 12)));
  return aesEcb(authKey(cmdKey), plain);
}

function decodeAuthId(authId, cmdKey, now, window) {
  need(authId, 0, 16, 'Auth ID');
  let plain;
  try { plain = aesEcb(authKey(cmdKey), authId, true); } catch { return null; }
  if (crc32(plain.subarray(0, 12)) !== get32(plain, 12)) return null;
  const t = Number(new DataView(plain.buffer, plain.byteOffset, plain.byteLength).getBigInt64(0, false));
  if (!Number.isSafeInteger(t)) return null;
  if (Math.abs(Math.abs(t) - timestamp(now)) > window) fail('Auth ID timestamp outside time window', 'timestamp');
  return { timestamp: t, plain: copy(plain) };
}

function legacyConfigured(options) {
  return Boolean(options?.alterId || options?.alterID || options?.user?.alterId || options?.user?.alterID
    || options?.users?.some?.(u => u?.alterId || u?.alterID));
}
function keyCandidates(options) {
  const out = [];
  if (options?.cmdKey !== undefined) out.push(commandKey(options.cmdKey));
  if (options?.uuid !== undefined) out.push(commandKeyFromUuid(options.uuid));
  if (options?.user?.cmdKey !== undefined) out.push(commandKey(options.user.cmdKey));
  for (const user of options?.users || []) out.push(user?.cmdKey !== undefined ? commandKey(user.cmdKey) : commandKeyFromUuid(user.uuid));
  if (!out.length) fail('command key is required', 'key');
  return out;
}
function seal(key, nonce, plain, aad) {
  return gcm(view(key), view(nonce), aad === undefined ? undefined : view(aad)).encrypt(view(plain));
}
function open(key, nonce, cipher, aad) {
  try { return gcm(view(key), view(nonce), aad === undefined ? undefined : view(aad)).decrypt(view(cipher)); }
  catch (error) { fail(`AEAD authentication failed: ${error?.message || 'bad tag'}`, 'tag'); }
}
function chachaKey(key) { const x = md5(view(key)); return cat(x, md5(x)); }

function addressBytes(address) {
  if (!address || typeof address.host !== 'string') fail('address is required', 'address');
  const port = uint16(address.port);
  let type = address.type;
  if (type === undefined) type = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(address.host) ? 1 : address.host.includes(':') ? 3 : 2;
  let value;
  if (type === 1) {
    value = Uint8Array.from(address.host.split('.').map(Number));
    if (value.length !== 4 || value.some(n => n > 255)) fail('invalid IPv4 address', 'address');
  } else if (type === 2) {
    value = enc.encode(address.host);
    if (!value.length || value.length > 255) fail('invalid domain length', 'address');
  } else if (type === 3) {
    const halves = address.host.toLowerCase().split('::');
    if (halves.length > 2) fail('invalid IPv6 address', 'address');
    const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
    const words = halves.length === 2 ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right] : left;
    if (words.length !== 8 || words.some(x => !/^[0-9a-f]{1,4}$/.test(x))) fail('invalid IPv6 address', 'address');
    value = new Uint8Array(16);
    words.forEach((x, i) => { const n = Number.parseInt(x, 16); value[i * 2] = n >>> 8; value[i * 2 + 1] = n; });
  } else fail(`unsupported address type ${type}`, 'address');
  const out = new Uint8Array(3 + (type === 2 ? 1 : 0) + value.length);
  put16(out, 0, port); out[2] = type; let o = 3;
  if (type === 2) out[o++] = value.length;
  out.set(value, o); return out;
}
function parseAddress(input, offset, end) {
  need(input, offset, 3, 'address');
  const port = get16(input, offset); const type = input[offset + 2]; let o = offset + 3;
  let length;
  if (type === 1) length = 4;
  else if (type === 2) { need(input, o, 1, 'domain length'); length = input[o++]; if (!length) fail('empty domain', 'address'); }
  else if (type === 3) length = 16;
  else fail(`unsupported address type ${type}`, 'address');
  need(input, o, length, 'address'); if (o + length > end) fail('address overlaps padding', 'address');
  const raw = input.subarray(o, o + length);
  const host = type === 1 ? Array.from(raw).join('.') : type === 2 ? dec.decode(raw)
    : Array.from({ length: 8 }, (_, i) => ((raw[i * 2] << 8) | raw[i * 2 + 1]).toString(16)).join(':');
  return { type, host, port, next: o + length };
}
function nonce12(base, counter) {
  const source = view(base); if (source.length < 12) fail('nonce must be 12+ bytes', 'nonce');
  const out = new Uint8Array(12); put16(out, 0, counter & 0xffff); out.set(source.subarray(2, 12), 2); return out;
}
function headerNonce(key, salt, authId, connectionNonce) {
  return deriveKdf(key, salt, authId, connectionNonce).subarray(0, 12);
}

function headerPlain(options) {
  const security = options.security ?? SECURITY.AES_128_GCM;
  const option = options.option ?? OPTION.CHUNK_STREAM;
  const command = options.command ?? COMMAND.TCP;
  if (![SECURITY.AES_128_GCM, SECURITY.CHACHA20_POLY1305, SECURITY.NONE].includes(security)) fail(`unsupported or legacy security ${security}`, 'security');
  if (![COMMAND.TCP, COMMAND.UDP, COMMAND.MUX].includes(command)) fail('unsupported command', 'command');
  if (command === COMMAND.UDP && option === 0) fail('UDP command requires options', 'command');
  const iv = view(options.bodyIv); const key = view(options.bodyKey);
  if (iv.length !== 16 || key.length !== 16) fail('body IV/key must be 16 bytes', 'body');
  const padding = options.paddingBytes !== undefined ? view(options.paddingBytes) : randomBytes(options.randomBytes, options.paddingLength ?? 0);
  if (padding.length > 15) fail('header padding too long', 'padding');
  const address = command === COMMAND.MUX ? EMPTY : addressBytes(options.address);
  const base = new Uint8Array(38 + address.length + padding.length);
  base[0] = VERSION; base.set(iv, 1); base.set(key, 17); base[33] = options.responseHeader ?? 0;
  base[34] = option; base[35] = (padding.length << 4) | security; base[36] = options.reserved ?? 0; base[37] = command;
  base.set(address, 38); base.set(padding, 38 + address.length);
  const out = new Uint8Array(base.length + 4); out.set(base); put32(out, base.length, fnv1a(base)); return out;
}

export function buildAeadHandshake(options = {}) {
  const cmdKey = commandKey(options.cmdKey ?? (options.uuid !== undefined ? { uuid: options.uuid } : undefined));
  const t = timestamp(options.timestamp);
  const authId = options.authId ? view(options.authId) : createAuthId(cmdKey, { timestamp: t, randomBytes: options.authRandom ?? options.randomBytes });
  if (authId.length !== 16) fail('Auth ID must be 16 bytes', 'auth');
  const connectionNonce = options.connectionNonce ? view(options.connectionNonce) : randomBytes(options.randomBytes, 8);
  if (connectionNonce.length !== 8) fail('connection nonce must be 8 bytes', 'nonce');
  const plain = headerPlain({ ...options, bodyIv: options.bodyIv ?? randomBytes(options.randomBytes, 16), bodyKey: options.bodyKey ?? randomBytes(options.randomBytes, 16) });
  const lengthPlain = new Uint8Array(2); put16(lengthPlain, 0, plain.length);
  const lengthKey = deriveKdf(cmdKey, KDF_SALT.HEADER_LENGTH_KEY, authId, connectionNonce).subarray(0, 16);
  const lengthCipher = seal(lengthKey, headerNonce(cmdKey, KDF_SALT.HEADER_LENGTH_IV, authId, connectionNonce), lengthPlain, authId);
  const headerKey = deriveKdf(cmdKey, KDF_SALT.HEADER_PAYLOAD_KEY, authId, connectionNonce).subarray(0, 16);
  const headerCipher = seal(headerKey, headerNonce(cmdKey, KDF_SALT.HEADER_PAYLOAD_IV, authId, connectionNonce), plain, authId);
  return cat(authId, lengthCipher, connectionNonce, headerCipher, options.payload ? view(options.payload) : EMPTY);
}
export const buildHandshake = buildAeadHandshake;
export const buildVmessAeadHandshake = buildAeadHandshake;

export function parseAeadHandshake(inputValue, options = {}) {
  const input = view(inputValue, 'handshake');
  if (legacyConfigured(options)) fail('alterId legacy protocol is unsupported', 'legacy');
  need(input, 0, 42, 'AEAD handshake');
  let selected;
  for (const candidate of keyCandidates(options)) {
    const decoded = decodeAuthId(input.subarray(0, 16), candidate, options.now, options.timeWindow ?? AUTH_ID_TIME_WINDOW);
    if (decoded) { selected = { cmdKey: candidate, ...decoded }; break; }
  }
  if (!selected) fail('invalid Auth ID', 'auth');
  const authId = input.subarray(0, 16); const nonce = input.subarray(34, 42);
  const lengthKey = deriveKdf(selected.cmdKey, KDF_SALT.HEADER_LENGTH_KEY, authId, nonce).subarray(0, 16);
  const lengthPlain = open(lengthKey, headerNonce(selected.cmdKey, KDF_SALT.HEADER_LENGTH_IV, authId, nonce), input.subarray(16, 34), authId);
  if (lengthPlain.length !== 2) fail('invalid header length', 'header');
  const length = get16(lengthPlain, 0); if (length < 42) fail('header length too short', 'header');
  need(input, 42, length + 16, 'encrypted header');
  const headerKey = deriveKdf(selected.cmdKey, KDF_SALT.HEADER_PAYLOAD_KEY, authId, nonce).subarray(0, 16);
  const plain = open(headerKey, headerNonce(selected.cmdKey, KDF_SALT.HEADER_PAYLOAD_IV, authId, nonce), input.subarray(42, 42 + length + 16), authId);
  if (plain.length < 42) fail('decrypted header too short', 'header');
  const checksumOffset = plain.length - 4;
  if (get32(plain, checksumOffset) !== fnv1a(plain.subarray(0, checksumOffset))) fail('invalid header checksum', 'checksum');
  if (plain[0] !== VERSION) fail(`unsupported VMess version ${plain[0]}`, 'version');
  const security = plain[35] & 15; const command = plain[37]; const paddingLength = plain[35] >>> 4;
  if (![SECURITY.AES_128_GCM, SECURITY.CHACHA20_POLY1305, SECURITY.NONE].includes(security)) fail(`unsupported or legacy security ${security}`, 'security');
  if (![COMMAND.TCP, COMMAND.UDP, COMMAND.MUX].includes(command)) fail(`unsupported command ${command}`, 'command');
  if (command === COMMAND.UDP && plain[34] === 0) fail('UDP command requires options', 'command');
  const address = command === COMMAND.MUX ? null : parseAddress(plain, 38, checksumOffset);
  const end = address ? address.next : 38;
  if (end + paddingLength !== checksumOffset) fail('header padding mismatch', 'padding');
  const handshakeLength = 42 + length + 16;
  return {
    authId: copy(authId), cmdKey: copy(selected.cmdKey), timestamp: selected.timestamp, connectionNonce: copy(nonce),
    bodyIv: copy(plain.subarray(1, 17)), bodyKey: copy(plain.subarray(17, 33)), responseHeader: plain[33],
    option: plain[34], reserved: plain[36], security, command, address, paddingLength, header: copy(plain),
    handshakeLength, payload: copy(input.subarray(handshakeLength)),
  };
}
export const parseHandshake = parseAeadHandshake;
export const parseVmessAeadHandshake = parseAeadHandshake;

function responseMaterial(session) {
  const key = view(session.bodyKey ?? session.requestKey, 'request body key');
  const iv = view(session.bodyIv ?? session.requestIv, 'request body IV');
  if (key.length !== 16 || iv.length !== 16) fail('request body key/IV must be 16 bytes', 'body');
  return { key: sha256(key).subarray(0, 16), iv: sha256(iv).subarray(0, 16) };
}
function responseDirection(key, iv) { return { key: sha256(view(key)).subarray(0, 16), iv: sha256(view(iv)).subarray(0, 16) }; }
export function createResponseHeader(session = {}) {
  const { key, iv } = responseMaterial(session); const length = new Uint8Array(2); put16(length, 0, 4);
  const a = seal(deriveKdf(key, KDF_SALT.RESPONSE_HEADER_LENGTH_KEY).subarray(0, 16), deriveKdf(iv, KDF_SALT.RESPONSE_HEADER_LENGTH_IV).subarray(0, 12), length);
  const payload = Uint8Array.of(session.responseHeader ?? 0, session.option ?? 0, 0, 0);
  const b = seal(deriveKdf(key, KDF_SALT.RESPONSE_HEADER_PAYLOAD_KEY).subarray(0, 16), deriveKdf(iv, KDF_SALT.RESPONSE_HEADER_PAYLOAD_IV).subarray(0, 12), payload);
  return cat(a, b);
}
export const makeResponseHeader = createResponseHeader;
export function parseResponseHeader(inputValue, session = {}) {
  const input = view(inputValue); need(input, 0, 38, 'response header'); const { key, iv } = responseMaterial(session);
  const len = open(deriveKdf(key, KDF_SALT.RESPONSE_HEADER_LENGTH_KEY).subarray(0, 16), deriveKdf(iv, KDF_SALT.RESPONSE_HEADER_LENGTH_IV).subarray(0, 12), input.subarray(0, 18));
  if (len.length !== 2 || get16(len, 0) !== 4) fail('invalid response header length', 'header');
  const p = open(deriveKdf(key, KDF_SALT.RESPONSE_HEADER_PAYLOAD_KEY).subarray(0, 16), deriveKdf(iv, KDF_SALT.RESPONSE_HEADER_PAYLOAD_IV).subarray(0, 12), input.subarray(18, 38));
  if (p.length !== 4) fail('invalid response header payload', 'header');
  return { responseHeader: p[0], option: p[1], reserved: (p[2] << 8) | p[3], command: session.command, payload: copy(p) };
}

function shake(seed) {
  const source = copy(seed); let data = EMPTY; let offset = 0;
  return { next() { if (offset + 2 > data.length) data = shake128(source, { dkLen: Math.max(offset + 2, data.length ? data.length * 2 : 64) }); const n = get16(data, offset); offset += 2; return n; } };
}
function frameConfig(option, security) { return { authenticatedLength: (option & OPTION.AUTHENTICATED_LENGTH) !== 0, framed: security !== SECURITY.NONE || (option & OPTION.CHUNK_STREAM) !== 0 }; }
function chunkConfig(options) {
  const security = options.security ?? SECURITY.NONE; const option = options.option ?? OPTION.CHUNK_STREAM;
  if (![SECURITY.NONE, SECURITY.AES_128_GCM, SECURITY.CHACHA20_POLY1305].includes(security)) fail(`unsupported or legacy security ${security}`, 'security');
  const key = view(options.key ?? options.bodyKey, 'chunk key'); const iv = view(options.iv ?? options.bodyIv, 'chunk IV');
  const lengthKey = options.lengthKey === undefined ? undefined : view(options.lengthKey, 'length key');
  const lengthIv = options.lengthIv === undefined ? undefined : view(options.lengthIv, 'length IV');
  if (key.length !== 16 || iv.length !== 16) fail('chunk key/IV must be 16 bytes', 'chunk');
  if (lengthKey && lengthKey.length !== 16) fail('length key must be 16 bytes', 'chunk');
  if (lengthIv && lengthIv.length !== 16) fail('length IV must be 16 bytes', 'chunk');
  return { security, option, key: copy(key), iv: copy(iv), lengthKey: lengthKey && copy(lengthKey), lengthIv: lengthIv && copy(lengthIv) };
}
function state(config) {
  const global = config.option & OPTION.GLOBAL_PADDING ? shake(config.iv) : null;
  const masking = config.option & OPTION.CHUNK_MASKING ? (global || shake(config.iv)) : null;
  return { global, masking, lengthCounter: 0, bodyCounter: 0 };
}
function bodySeal(config, st, plain) {
  if (config.security === SECURITY.NONE) return copy(plain);
  const n = nonce12(config.iv, st.bodyCounter++); const c = config.security === SECURITY.AES_128_GCM
    ? seal(config.key, n, plain) : chacha20poly1305(chachaKey(config.key), n).encrypt(plain);
  const length = new Uint8Array(2); put16(length, 0, c.length); return cat(length, c);
}
function bodyOpen(config, st, data) {
  if (config.security === SECURITY.NONE) return copy(data);
  need(data, 0, 2, 'body length'); const length = get16(data, 0);
  if (length < 16 || length + 2 !== data.length) fail('invalid body length', 'length');
  const nonce = nonce12(config.iv, st.bodyCounter++); const cipherText = data.subarray(2);
  try { return config.security === SECURITY.AES_128_GCM ? open(config.key, nonce, cipherText) : chacha20poly1305(chachaKey(config.key), nonce).decrypt(cipherText); }
  catch (error) { fail(`AEAD authentication failed: ${error?.message || 'bad tag'}`, 'tag'); }
}
function lengthSeal(config, st, plain) {
  const baseKey = config.lengthKey ?? config.key; const baseIv = config.lengthIv ?? config.iv;
  const key = deriveKdf(baseKey, KDF_SALT.AUTHENTICATED_LENGTH).subarray(0, 16); const nonce = nonce12(baseIv, st.lengthCounter++);
  return config.security === SECURITY.CHACHA20_POLY1305 ? chacha20poly1305(chachaKey(key), nonce).encrypt(plain) : seal(key, nonce, plain);
}
function lengthOpen(config, st, data) {
  const baseKey = config.lengthKey ?? config.key; const baseIv = config.lengthIv ?? config.iv;
  const key = deriveKdf(baseKey, KDF_SALT.AUTHENTICATED_LENGTH).subarray(0, 16); const nonce = nonce12(baseIv, st.lengthCounter++);
  try { return config.security === SECURITY.CHACHA20_POLY1305 ? chacha20poly1305(chachaKey(key), nonce).decrypt(data) : open(key, nonce, data); }
  catch (error) { fail(`authenticated length tag failed: ${error?.message || 'bad tag'}`, 'tag'); }
}
function frameEncode(config, st, input, random) {
  const { authenticatedLength } = frameConfig(config.option, config.security); let pad = st.global ? st.global.next() % 64 : 0;
  const data = cat(input, pad ? randomBytes(random, pad) : EMPTY);
  if (authenticatedLength) {
    if (data.length < 16) fail('authenticated-length chunk is shorter than tag overhead', 'length');
    const p = new Uint8Array(2); put16(p, 0, data.length - 16); return cat(lengthSeal(config, st, p), data);
  }
  let length = data.length; if (st.masking) length ^= st.masking.next(); if (length > 0xffff) fail('chunk length out of range', 'length');
  const h = new Uint8Array(2); put16(h, 0, length); return cat(h, data);
}
function frameDecode(config, st, input, offset) {
  const { authenticatedLength } = frameConfig(config.option, config.security); let pad = 0; let dataLength; let o = offset;
  if (authenticatedLength) {
    need(input, o, 18, 'authenticated length'); const p = lengthOpen(config, st, input.subarray(o, o + 18)); o += 18; if (p.length !== 2) fail('invalid authenticated length', 'length');
    dataLength = get16(p, 0) + 16; pad = st.global ? st.global.next() % 64 : 0; dataLength -= pad;
  } else {
    need(input, o, 2, 'chunk length'); let length = get16(input, o); o += 2; pad = st.global ? st.global.next() % 64 : 0; if (st.masking) length ^= st.masking.next(); dataLength = length - pad;
  }
  if (dataLength < 0) fail('chunk padding exceeds length', 'length'); need(input, o, dataLength + pad, 'chunk payload');
  const payload = copy(input.subarray(o, o + dataLength)); const next = o + dataLength + pad;
  return { payload, next, terminal: dataLength === 0 };
}

export class VmessChunkWriter {
  constructor(options = {}) { this.config = chunkConfig(options); this.randomBytes = options.randomBytes; this.st = state(this.config); }
  write(payloadValue) {
    const payload = view(payloadValue); const { framed } = frameConfig(this.config.option, this.config.security); if (!framed) return copy(payload);
    const parts = []; for (let o = 0; o < payload.length; o += CHUNK_SIZE) parts.push(frameEncode(this.config, this.st, bodySeal(this.config, this.st, payload.subarray(o, Math.min(o + CHUNK_SIZE, payload.length))), this.randomBytes));
    return cat(...parts);
  }
  end() { return EMPTY; }
}
export class VmessChunkReader {
  constructor(options = {}) { this.config = chunkConfig(options); this.st = state(this.config); }
  read(inputValue) {
    const input = view(inputValue); const { framed } = frameConfig(this.config.option, this.config.security); if (!framed) return copy(input);
    const parts = []; let o = 0;
    while (o < input.length) { const f = frameDecode(this.config, this.st, input, o); o = f.next; if (f.terminal) break; parts.push(bodyOpen(this.config, this.st, f.payload)); }
    if (o !== input.length) fail('trailing truncated chunk', 'truncated'); return cat(...parts);
  }
}
export const createChunkWriter = options => new VmessChunkWriter(options);
export const createChunkReader = options => new VmessChunkReader(options);
export const newChunkWriter = createChunkWriter;
export const newChunkReader = createChunkReader;
export const writeChunks = (payload, options) => new VmessChunkWriter(options).write(payload);
export const readChunks = (wire, options) => new VmessChunkReader(options).read(wire);

export function responseSession(request) {
  const requestKey = view(request.bodyKey ?? request.requestKey); const requestIv = view(request.bodyIv ?? request.requestIv); const response = responseDirection(requestKey, requestIv);
  return { ...request, key: response.key, iv: response.iv, bodyKey: response.key, bodyIv: response.iv, lengthKey: copy(requestKey), lengthIv: copy(requestIv) };
}
export const makeResponseSession = responseSession;
export function sessionDirections(request) {
  const key = view(request.bodyKey ?? request.requestKey); const iv = view(request.bodyIv ?? request.requestIv); const response = responseDirection(key, iv);
  return { request: { key: copy(key), iv: copy(iv), lengthKey: copy(key), lengthIv: copy(iv) }, response: { key: response.key, iv: response.iv, lengthKey: copy(key), lengthIv: copy(iv) } };
}
export function authIdTimestamp(authId, cmdKey, options = {}) {
  const x = decodeAuthId(view(authId), commandKey(cmdKey), options.now, options.timeWindow ?? AUTH_ID_TIME_WINDOW); if (!x) fail('invalid Auth ID', 'auth'); return x.timestamp;
}
