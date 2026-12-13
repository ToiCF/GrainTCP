const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const MAX_FRAME_LENGTH = 0xffff;
const DEFAULT_MAX_METADATA_LENGTH = 512;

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

function assertId(id) {
  if (!Number.isInteger(id) || id < 0 || id > 0xffff) throw new RangeError('mux id must fit uint16');
}

function assertPort(port) {
  if (!Number.isInteger(port) || port < 0 || port > 0xffff) throw new RangeError('invalid port');
}

function encodeIPv6(host) {
  const halves = host.split('::');
  if (halves.length > 2) throw new TypeError('invalid IPv6 address');
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (left.some(group => !/^[0-9a-fA-F]{1,4}$/.test(group)) || right.some(group => !/^[0-9a-fA-F]{1,4}$/.test(group))) throw new TypeError('invalid IPv6 address');
  const missing = 8 - left.length - right.length;
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) throw new TypeError('invalid IPv6 address');
  const words = [...left, ...Array.from({ length: missing }, () => '0'), ...right].map(group => Number.parseInt(group, 16));
  const bytes = new Uint8Array(16);
  words.forEach((word, index) => { bytes[index * 2] = word >>> 8; bytes[index * 2 + 1] = word; });
  return bytes;
}

function encodeMuxAddress(host) {
  if (typeof host !== 'string' || host.length === 0) throw new TypeError('host is required');
  const ipv4 = host.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (ipv4 && ipv4.slice(1).every(part => Number(part) <= 255)) return Uint8Array.of(1, ...ipv4.slice(1).map(Number));
  if (host.includes(':')) {
    return concat(Uint8Array.of(3), encodeIPv6(host));
  }
  const domain = textEncoder.encode(host);
  if (domain.length > 255) throw new RangeError('host length exceeds 255 bytes');
  // mux.cool's domain address is a type byte followed by raw domain bytes.
  return concat(Uint8Array.of(2), domain);
}

function encodePacketAddress(host, port) {
  assertPort(port);
  const ipv4 = host.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (ipv4 && ipv4.slice(1).every(part => Number(part) <= 255)) return concat(writeU16BE(port), Uint8Array.of(1, ...ipv4.slice(1).map(Number)));
  if (host.includes(':')) return concat(writeU16BE(port), Uint8Array.of(3), encodeIPv6(host));
  const domain = textEncoder.encode(host);
  if (domain.length > 255) throw new RangeError('host length exceeds 255 bytes');
  return concat(writeU16BE(port), Uint8Array.of(2, domain.length), domain);
}

function decodeMuxAddress(bytes, start, end) {
  if (start >= end) throw new Error('truncated mux address');
  const type = bytes[start++];
  if (type === 1) {
    if (start + 4 > end) throw new Error('truncated mux IPv4 address');
    const host = [...bytes.subarray(start, start + 4)].join('.');
    return { host, next: start + 4 };
  }
  if (type === 2) {
    // The v2ray-plugin mux implementation writes the domain without a length byte;
    // the enclosing metadata length delimits it after the port has been consumed.
    if (end - start < 1) throw new Error('truncated mux domain address');
    return { host: textDecoder.decode(bytes.subarray(start, end)), next: end };
  }
  if (type === 3) {
    if (start + 16 > end) throw new Error('truncated mux IPv6 address');
    const groups = [];
    for (let index = 0; index < 8; index++) groups.push(((bytes[start + index * 2] << 8) | bytes[start + index * 2 + 1]).toString(16));
    return { host: groups.join(':'), next: start + 16 };
  }
  throw new Error('unsupported mux address type');
}

function frameHeader(id, status, option, metadata = new Uint8Array()) {
  assertId(id);
  const length = 4 + metadata.length;
  if (length > MAX_FRAME_LENGTH) throw new RangeError('mux metadata length exceeds 65535');
  return concat(writeU16BE(length), writeU16BE(id), Uint8Array.of(status, option), metadata);
}

export function encodeMuxNew(id = 0, host = '127.0.0.1', port = 0, udp = false) {
  assertPort(port);
  const metadata = concat(Uint8Array.of(udp ? 2 : 1), writeU16BE(port), encodeMuxAddress(host));
  return frameHeader(id, 1, 0, metadata);
}

export function encodeMuxData(id, data) {
  if (!(data instanceof Uint8Array)) throw new TypeError('data must be Uint8Array');
  if (data.length > MAX_FRAME_LENGTH) throw new RangeError('mux payload length exceeds 65535');
  return concat(frameHeader(id, 2, 1), writeU16BE(data.length), data);
}

export function encodeMuxPacket(id, host, port, data) {
  assertPort(port);
  if (!(data instanceof Uint8Array)) throw new TypeError('data must be Uint8Array');
  if (data.length > MAX_FRAME_LENGTH) throw new RangeError('mux payload length exceeds 65535');
  const metadata = concat(Uint8Array.of(2), encodePacketAddress(host, port));
  return concat(frameHeader(id, 2, 1, metadata), writeU16BE(data.length), data);
}

export function encodeMuxEnd(id, error = false) {
  return frameHeader(id, 3, error ? 2 : 0);
}

export function encodeMuxKeepAlive(id = 0) {
  return frameHeader(id, 4, 0);
}

function decodeNewMetadata(bytes) {
  if (bytes.length < 3) throw new Error('truncated mux new metadata');
  const networkByte = bytes[0];
  if (networkByte !== 1 && networkByte !== 2) throw new Error('unsupported mux network');
  const port = readU16BE(bytes, 1);
  const address = decodeMuxAddress(bytes, 3, bytes.length);
  if (address.next !== bytes.length) throw new Error('trailing mux address bytes');
  return { network: networkByte === 1 ? 'tcp' : 'udp', host: address.host, port };
}

function decodePacketAddress(bytes, start, end) {
  if (start + 3 > end) throw new Error('truncated mux packet address');
  const port = readU16BE(bytes, start);
  let offset = start + 2;
  const type = bytes[offset++];
  let host;
  if (type === 1) {
    if (offset + 4 > end) throw new Error('truncated mux packet IPv4');
    host = [...bytes.subarray(offset, offset + 4)].join('.');
    offset += 4;
  } else if (type === 2) {
    if (offset >= end) throw new Error('truncated mux packet domain length');
    const length = bytes[offset++];
    if (offset + length > end) throw new Error('truncated mux packet domain');
    host = textDecoder.decode(bytes.subarray(offset, offset + length));
    offset += length;
  } else if (type === 3) {
    if (offset + 16 > end) throw new Error('truncated mux packet IPv6');
    const groups = [];
    for (let index = 0; index < 8; index++) groups.push(((bytes[offset + index * 2] << 8) | bytes[offset + index * 2 + 1]).toString(16));
    host = groups.join(':');
    offset += 16;
  } else throw new Error('unsupported mux packet address type');
  return { host, port, next: offset };
}

function decodePacketMetadata(bytes) {
  if (bytes.length < 4 || bytes[0] !== 2) throw new Error('invalid mux packet metadata');
  const address = decodePacketAddress(bytes, 1, bytes.length);
  if (address.next !== bytes.length) throw new Error('trailing mux packet address bytes');
  return { host: address.host, port: address.port, network: 'udp' };
}

export class MuxDecoder {
  #buffer = new Uint8Array();
  #options;
  constructor(options = {}) {
    this.#options = {
      maxMetadataLength: DEFAULT_MAX_METADATA_LENGTH,
      maxPayloadLength: MAX_FRAME_LENGTH,
      ...options,
    };
  }
  push(input) {
    if (!(input instanceof Uint8Array)) throw new TypeError('input must be Uint8Array');
    this.#buffer = concat(this.#buffer, input);
    const frames = [];
    while (this.#buffer.length >= 2) {
      const metadataLength = readU16BE(this.#buffer, 0);
      if (metadataLength > this.#options.maxMetadataLength) throw new RangeError('mux metadata too large');
      if (metadataLength < 4) throw new Error('mux metadata length is too short');
      if (this.#buffer.length < 2 + metadataLength) break;
      const metadata = this.#buffer.subarray(2, 2 + metadataLength);
      const id = readU16BE(metadata, 0);
      const status = metadata[2];
      const option = metadata[3];
      let frameLength = 2 + metadataLength;
      if (status === 1) {
        if (option !== 0) throw new Error('invalid mux new options');
        frames.push({ id, status, option, ...decodeNewMetadata(metadata.subarray(4)) });
      } else if (status === 2) {
        if (option & 0x02) throw new Error('mux stream reported an error');
        if (option & 0x01) {
          if (this.#buffer.length < frameLength + 2) break;
          const payloadLength = readU16BE(this.#buffer, frameLength);
          if (payloadLength > this.#options.maxPayloadLength) throw new RangeError('mux payload too large');
          if (this.#buffer.length < frameLength + 2 + payloadLength) break;
          const payload = this.#buffer.slice(frameLength + 2, frameLength + 2 + payloadLength);
          const address = metadataLength > 4 ? decodePacketMetadata(metadata.subarray(4)) : {};
          frames.push({ id, status, option, ...address, data: payload });
          frameLength += 2 + payloadLength;
        } else if (metadataLength !== 4) {
          throw new Error('mux data metadata has unexpected address');
        } else {
          frames.push({ id, status, option });
        }
      } else if (status === 3) {
        if (option & 0x01) throw new Error('invalid mux end options');
        frames.push({ id, status, option });
      } else if (status === 4) {
        if (option !== 0) throw new Error('invalid mux keepalive options');
        // Keepalive is a transport event, not application data.
      } else {
        throw new Error('unsupported mux session status');
      }
      this.#buffer = this.#buffer.slice(frameLength);
    }
    return frames;
  }
  finish() {
    if (this.#buffer.length !== 0) throw new Error('truncated mux frame');
    return [];
  }
}
