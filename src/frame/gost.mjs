const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const MAX_FRAME_LENGTH = 0xffff;
const MAX_HOST_LENGTH = 0xff;

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};

const readU16BE = (bytes, offset) => (bytes[offset] << 8) | bytes[offset + 1];
const writeU16BE = value => Uint8Array.of((value >>> 8) & 0xff, value & 0xff);
const readU32BE = (bytes, offset) => ((bytes[offset] * 0x1000000) + (bytes[offset + 1] << 16) + (bytes[offset + 2] << 8) + bytes[offset + 3]) >>> 0;
const writeU32BE = value => Uint8Array.of((value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff);

function assertPort(port) {
  if (!Number.isInteger(port) || port < 0 || port > 0xffff) throw new RangeError('invalid port');
}

function encodeAddress(host, port) {
  assertPort(port);
  if (typeof host !== 'string' || host.length === 0) throw new TypeError('host is required');
  const ipv4 = host.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (ipv4 && ipv4.slice(1).every(part => Number(part) <= 255)) {
    return concat(Uint8Array.of(1, ...ipv4.slice(1).map(Number)), writeU16BE(port));
  }
  if (host.includes(':')) {
    const groups = host.split('::');
    if (groups.length > 2) throw new TypeError('invalid IPv6 address');
    const left = groups[0] ? groups[0].split(':') : [];
    const right = groups.length === 2 && groups[1] ? groups[1].split(':') : [];
    if (left.some(group => !/^[0-9a-fA-F]{1,4}$/.test(group)) || right.some(group => !/^[0-9a-fA-F]{1,4}$/.test(group))) throw new TypeError('invalid IPv6 address');
    const missing = 8 - left.length - right.length;
    if ((groups.length === 1 && missing !== 0) || (groups.length === 2 && missing < 1)) throw new TypeError('invalid IPv6 address');
    const words = [...left, ...Array.from({ length: missing }, () => '0'), ...right].map(group => Number.parseInt(group || '0', 16));
    const address = new Uint8Array(16);
    words.forEach((word, index) => { address[index * 2] = word >>> 8; address[index * 2 + 1] = word; });
    return concat(Uint8Array.of(4), address, writeU16BE(port));
  }
  const domain = textEncoder.encode(host);
  if (domain.length > MAX_HOST_LENGTH) throw new RangeError('host length exceeds 255 bytes');
  return concat(Uint8Array.of(3, domain.length), domain, writeU16BE(port));
}

function decodeAddress(bytes, start, end) {
  if (start >= end) throw new Error('truncated address');
  const type = bytes[start++];
  let host;
  if (type === 1) {
    if (start + 4 + 2 > end) throw new Error('truncated IPv4 address');
    host = [...bytes.subarray(start, start + 4)].join('.');
    start += 4;
  } else if (type === 3) {
    if (start >= end) throw new Error('truncated domain length');
    const length = bytes[start++];
    if (start + length + 2 > end) throw new Error('truncated domain address');
    host = textDecoder.decode(bytes.subarray(start, start + length));
    start += length;
  } else if (type === 4) {
    if (start + 16 + 2 > end) throw new Error('truncated IPv6 address');
    const groups = [];
    for (let index = 0; index < 8; index++) groups.push(((bytes[start + index * 2] << 8) | bytes[start + index * 2 + 1]).toString(16));
    host = groups.join(':');
    start += 16;
  } else {
    throw new Error('unsupported address type');
  }
  if (start + 2 > end) throw new Error('truncated port');
  return { host, port: readU16BE(bytes, start), next: start + 2 };
}

const feature = (type, payload) => {
  if (payload.length > MAX_FRAME_LENGTH) throw new RangeError('feature length exceeds 65535');
  return concat(Uint8Array.of(type), writeU16BE(payload.length), payload);
};

function encodeUserAuth(username, password) {
  const user = textEncoder.encode(username ?? '');
  const pass = textEncoder.encode(password ?? '');
  if (user.length > 255 || pass.length > 255) throw new RangeError('credential length exceeds 255');
  return concat(Uint8Array.of(user.length), user, Uint8Array.of(pass.length), pass);
}

function decodeUserAuth(payload) {
  if (payload.length < 2) throw new Error('truncated user auth feature');
  const userLength = payload[0];
  if (1 + userLength + 1 > payload.length) throw new Error('truncated username');
  const passwordLengthOffset = 1 + userLength;
  const passwordLength = payload[passwordLengthOffset];
  if (passwordLengthOffset + 1 + passwordLength !== payload.length) throw new Error('invalid user auth length');
  return {
    username: textDecoder.decode(payload.subarray(1, passwordLengthOffset)),
    password: textDecoder.decode(payload.subarray(passwordLengthOffset + 1)),
  };
}

export function encodeGostRequest({ username = '', password = '', host, port, udp = false }) {
  const features = [];
  if (username !== '' || password !== '') features.push(feature(1, encodeUserAuth(username, password)));
  features.push(feature(2, encodeAddress(host, port)));
  features.push(feature(4, Uint8Array.of(0, udp ? 1 : 0)));
  const body = concat(...features);
  if (body.length > MAX_FRAME_LENGTH) throw new RangeError('GOST request length exceeds 65535');
  return concat(Uint8Array.of(1, udp ? 0x81 : 1), writeU16BE(body.length), body);
}

export function encodeGostResponse(status = 0, features = new Uint8Array()) {
  if (!Number.isInteger(status) || status < 0 || status > 255) throw new RangeError('invalid status');
  if (features.length > MAX_FRAME_LENGTH) throw new RangeError('GOST response length exceeds 65535');
  return concat(Uint8Array.of(1, status), writeU16BE(features.length), features);
}

export function decodeGostRequest(bytes, { maxFrameLength = MAX_FRAME_LENGTH } = {}) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('bytes must be Uint8Array');
  if (bytes.length < 4) return null;
  if (bytes[0] !== 1) throw new Error('unsupported GOST version');
  if ((bytes[1] & 0x7f) !== 1) throw new Error('unsupported GOST command');
  const length = readU16BE(bytes, 2);
  if (length > maxFrameLength) throw new RangeError('GOST request too large');
  if (bytes.length < 4 + length) return null;
  const end = 4 + length;
  let offset = 4;
  let username = '';
  let password = '';
  let host;
  let port;
  const commandUdp = (bytes[1] & 0x80) !== 0;
  let udp = commandUdp;
  let network;
  while (offset < end) {
    if (offset + 3 > end) throw new Error('truncated GOST feature header');
    const type = bytes[offset++];
    const featureLength = readU16BE(bytes, offset); offset += 2;
    if (offset + featureLength > end) throw new Error('truncated GOST feature');
    const payload = bytes.subarray(offset, offset + featureLength); offset += featureLength;
      if (type === 1) ({ username, password } = decodeUserAuth(payload));
    else if (type === 2) {
      const address = decodeAddress(payload, 0, payload.length);
      if (address.next !== payload.length) throw new Error('trailing GOST address bytes');
      ({ host, port } = address);
    }
    else if (type === 4) {
      if (payload.length !== 2) throw new Error('invalid network feature');
      network = readU16BE(payload, 0);
      if (network !== 0 && network !== 1) throw new Error('unsupported network');
      udp = network === 1;
    }
  }
  if (offset !== end || host === undefined || port === undefined) throw new Error('GOST request missing address');
  if (network !== undefined && ((network === 1) !== commandUdp)) throw new Error('GOST command/network mismatch');
  return { username, password, host, port, udp, next: end };
}

export function decodeGostResponse(bytes, { maxFrameLength = MAX_FRAME_LENGTH } = {}) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('bytes must be Uint8Array');
  if (bytes.length < 4) return null;
  if (bytes[0] !== 1) throw new Error('unsupported GOST version');
  const length = readU16BE(bytes, 2);
  if (length > maxFrameLength) throw new RangeError('GOST response too large');
  if (bytes.length < 4 + length) return null;
  return { status: bytes[1], features: bytes.slice(4, 4 + length), next: 4 + length };
}

export class GostDecoder {
  #buffer = new Uint8Array();
  #options;
  constructor(options = {}) { this.#options = options; }
  push(input) {
    if (!(input instanceof Uint8Array)) throw new TypeError('input must be Uint8Array');
    this.#buffer = concat(this.#buffer, input);
    const frames = [];
    while (this.#buffer.length > 0) {
      const decoded = this.#options.kind === 'response'
        ? decodeGostResponse(this.#buffer, this.#options)
        : decodeGostRequest(this.#buffer, this.#options);
      if (decoded === null) break;
      const next = decoded.next;
      frames.push(decoded);
      this.#buffer = this.#buffer.slice(next);
    }
    return frames;
  }
  finish() {
    if (this.#buffer.length !== 0) throw new Error('truncated GOST frame');
    return [];
  }
}
