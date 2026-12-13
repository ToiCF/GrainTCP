const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const MAX_PADDING_LENGTH = 0xffff;
const MAX_UVARINT = Number.MAX_SAFE_INTEGER;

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

function assertVersion(version) {
  if (version !== 0 && version !== 1) throw new RangeError('unsupported sing-mux version');
}

function assertProtocol(protocol) {
  if (!Number.isInteger(protocol) || protocol < 0 || protocol > 2) throw new RangeError('invalid sing-mux protocol');
}

function encodeVarint(value) {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError('invalid varint value');
  const bytes = [];
  do {
    let next = value % 128;
    value = Math.floor(value / 128);
    if (value !== 0) next |= 0x80;
    bytes.push(next);
  } while (value !== 0);
  return Uint8Array.from(bytes);
}

function decodeVarint(bytes, offset, end) {
  let value = 0;
  let multiplier = 1;
  for (let count = 0; count < 8; count++) {
    if (offset >= end) return null;
    const current = bytes[offset++];
    value += (current & 0x7f) * multiplier;
    if (value > MAX_UVARINT) throw new RangeError('varint exceeds safe integer range');
    if ((current & 0x80) === 0) return { value, next: offset };
    multiplier *= 128;
  }
  throw new Error('overlong varint');
}

function encodeAddress(host, port) {
  if (typeof host !== 'string' || host.length === 0) throw new TypeError('host is required');
  if (!Number.isInteger(port) || port < 0 || port > 0xffff) throw new RangeError('invalid port');
  const ipv4 = host.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (ipv4 && ipv4.slice(1).every(part => Number(part) <= 255)) return concat(Uint8Array.of(1, ...ipv4.slice(1).map(Number)), writeU16BE(port));
  if (host.includes(':')) {
    const halves = host.split('::');
    if (halves.length > 2) throw new TypeError('invalid IPv6 address');
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    if (left.some(group => !/^[0-9a-fA-F]{1,4}$/.test(group)) || right.some(group => !/^[0-9a-fA-F]{1,4}$/.test(group))) throw new TypeError('invalid IPv6 address');
    const missing = 8 - left.length - right.length;
    if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) throw new TypeError('invalid IPv6 address');
    const words = [...left, ...Array.from({ length: missing }, () => '0'), ...right].map(group => Number.parseInt(group, 16));
    const address = new Uint8Array(16);
    words.forEach((word, index) => { address[index * 2] = word >>> 8; address[index * 2 + 1] = word; });
    return concat(Uint8Array.of(4), address, writeU16BE(port));
  }
  const domain = textEncoder.encode(host);
  if (domain.length > 255) throw new RangeError('host length exceeds 255 bytes');
  return concat(Uint8Array.of(3, domain.length), domain, writeU16BE(port));
}

function decodeAddress(bytes, offset, end) {
  if (offset >= end) return null;
  const type = bytes[offset++];
  let host;
  if (type === 1) {
    if (offset + 4 + 2 > end) return null;
    host = [...bytes.subarray(offset, offset + 4)].join('.');
    offset += 4;
  } else if (type === 3) {
    if (offset >= end) return null;
    const length = bytes[offset++];
    if (offset + length + 2 > end) return null;
    host = textDecoder.decode(bytes.subarray(offset, offset + length));
    offset += length;
  } else if (type === 4) {
    if (offset + 16 + 2 > end) return null;
    const groups = [];
    for (let index = 0; index < 8; index++) groups.push(((bytes[offset + index * 2] << 8) | bytes[offset + index * 2 + 1]).toString(16));
    host = groups.join(':');
    offset += 16;
  } else {
    throw new Error('unsupported sing-mux address type');
  }
  return { host, port: readU16BE(bytes, offset), next: offset + 2 };
}

export function encodeSingMux({ version = 1, protocol = 0, padding = false, paddingBytes, payload = new Uint8Array() } = {}) {
  assertVersion(version);
  assertProtocol(protocol);
  if (!(payload instanceof Uint8Array)) throw new TypeError('payload must be Uint8Array');
  if (version === 0 && (padding || paddingBytes?.length)) throw new Error('padding is only supported by sing-mux version 1');
  const paddingData = paddingBytes ?? (padding ? new Uint8Array(256) : new Uint8Array());
  if (paddingData.length > MAX_PADDING_LENGTH) throw new RangeError('padding length exceeds 65535');
  const header = version === 0
    ? Uint8Array.of(0, protocol)
    : concat(Uint8Array.of(1, protocol, paddingData.length > 0 ? 1 : 0), paddingData.length > 0 ? writeU16BE(paddingData.length) : new Uint8Array(), paddingData);
  return concat(header, payload);
}

export function encodeSingMuxStreamRequest({ network = 'tcp', packetAddr = false, host, port }) {
  const flags = (network === 'udp' ? 1 : network === 'tcp' ? 0 : -1) | (packetAddr ? 2 : 0);
  if (flags < 0) throw new Error('network must be tcp or udp');
  return concat(writeU16BE(flags), encodeAddress(host, port));
}

export function encodeSingMuxStreamResponse(status = 0, message = '') {
  if (!Number.isInteger(status) || status < 0 || status > 255) throw new RangeError('invalid sing-mux response status');
  if (status !== 0 && status !== 1) throw new RangeError('unsupported sing-mux response status');
  if (status === 0 && message !== '') throw new Error('success response cannot carry a message');
  const encoded = textEncoder.encode(message);
  return concat(Uint8Array.of(status), status === 1 ? encodeVarint(encoded.length) : new Uint8Array(), status === 1 ? encoded : new Uint8Array());
}

export function decodeSingMuxStreamRequest(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('bytes must be Uint8Array');
  if (bytes.length < 2) return null;
  const flags = readU16BE(bytes, 0);
  const address = decodeAddress(bytes, 2, bytes.length);
  if (address === null) return null;
  return {
    flags,
    network: (flags & 1) === 0 ? 'tcp' : 'udp',
    packetAddr: (flags & 2) !== 0,
    host: address.host,
    port: address.port,
    next: address.next,
  };
}

export function decodeSingMuxStreamResponse(bytes, { maxMessageLength = 0xffff } = {}) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('bytes must be Uint8Array');
  if (bytes.length < 1) return null;
  const status = bytes[0];
  if (status === 0) return { status, message: '', next: 1 };
  if (status !== 1) throw new Error('unsupported sing-mux response status');
  const length = decodeVarint(bytes, 1, bytes.length);
  if (length === null) return null;
  if (length.value > maxMessageLength) throw new RangeError('sing-mux response message too large');
  if (bytes.length < length.next + length.value) return null;
  return { status, message: textDecoder.decode(bytes.subarray(length.next, length.next + length.value)), next: length.next + length.value };
}

export class SingMuxDecoder {
  #buffer = new Uint8Array();
  #options;
  #header;
  #ready = false;
  constructor(options = {}) {
    this.#options = { maxPaddingLength: MAX_PADDING_LENGTH, ...options };
  }
  push(input) {
    if (!(input instanceof Uint8Array)) throw new TypeError('input must be Uint8Array');
    if (this.#ready) return { ...this.#header, payload: input.slice() };
    this.#buffer = concat(this.#buffer, input);
    if (this.#buffer.length < 2) return null;
    const version = this.#buffer[0];
    const protocol = this.#buffer[1];
    assertVersion(version);
    assertProtocol(protocol);
    let offset = 2;
    let padding = false;
    if (version === 1) {
      if (this.#buffer.length < offset + 1) return null;
      const hasPadding = this.#buffer[offset++];
      if (hasPadding !== 0 && hasPadding !== 1) throw new Error('invalid sing-mux padding flag');
      padding = hasPadding === 1;
      if (padding) {
        if (this.#buffer.length < offset + 2) return null;
        const paddingLength = readU16BE(this.#buffer, offset);
        if (paddingLength > this.#options.maxPaddingLength) throw new RangeError('sing-mux padding too large');
        offset += 2;
        if (this.#buffer.length < offset + paddingLength) return null;
        offset += paddingLength;
      }
    }
    this.#header = { version, protocol, padding };
    const result = { ...this.#header, payload: this.#buffer.slice(offset) };
    this.#buffer = new Uint8Array();
    this.#ready = true;
    return result;
  }
  finish() {
    if (!this.#ready && (this.#header !== undefined || this.#buffer.length !== 0)) throw new Error('truncated sing-mux frame');
    return null;
  }
}
