const MAX_FRAME_LENGTH = 0xffff;
const MAX_PAYLOAD_LENGTH = 0xffff;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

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

function encodeAddress(host, port) {
  if (typeof host !== 'string' || host.length === 0) throw new TypeError('host is required');
  if (!Number.isInteger(port) || port < 0 || port > 0xffff) throw new RangeError('invalid port');
  const ipv4 = host.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (ipv4 && ipv4.slice(1).every(part => Number(part) <= 255)) return concat(writeU16BE(port), Uint8Array.of(1, ...ipv4.slice(1).map(Number)));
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
    return concat(writeU16BE(port), Uint8Array.of(3), address);
  }
  const domain = textEncoder.encode(host);
  if (domain.length > 255) throw new RangeError('host length exceeds 255 bytes');
  return concat(writeU16BE(port), Uint8Array.of(2, domain.length), domain);
}

function decodeAddress(bytes, offset, end) {
  if (offset + 3 > end) throw new Error('truncated XUDP address');
  const port = readU16BE(bytes, offset);
  offset += 2;
  const type = bytes[offset++];
  let host;
  if (type === 1) {
    if (offset + 4 > end) throw new Error('truncated XUDP IPv4 address');
    host = [...bytes.subarray(offset, offset + 4)].join('.');
    offset += 4;
  } else if (type === 2) {
    if (offset >= end) throw new Error('truncated XUDP domain length');
    const length = bytes[offset++];
    if (offset + length > end) throw new Error('truncated XUDP domain address');
    host = textDecoder.decode(bytes.subarray(offset, offset + length));
    offset += length;
  } else if (type === 3) {
    if (offset + 16 > end) throw new Error('truncated XUDP IPv6 address');
    const groups = [];
    for (let index = 0; index < 8; index++) groups.push(((bytes[offset + index * 2] << 8) | bytes[offset + index * 2 + 1]).toString(16));
    host = groups.join(':');
    offset += 16;
  } else {
    throw new Error('unsupported XUDP address type');
  }
  return { host, port, next: offset };
}

function assertGlobalId(globalId) {
  if (!(globalId instanceof Uint8Array) || (globalId.length !== 0 && globalId.length !== 8)) throw new RangeError('global id must be empty or eight bytes');
}

export function encodeXudp(host, port, data, { first = true, globalId = new Uint8Array(), includeAddress = true } = {}) {
  if (!(data instanceof Uint8Array)) throw new TypeError('data must be Uint8Array');
  if (data.length > MAX_PAYLOAD_LENGTH) throw new RangeError('XUDP payload length exceeds 65535');
  assertGlobalId(globalId);
  if (first && !includeAddress) throw new Error('XUDP new frame requires an address');
  const address = includeAddress ? encodeAddress(host, port) : new Uint8Array();
  if (!first && globalId.length !== 0) throw new Error('global id is only sent on XUDP new frame');
  const status = first ? 1 : 2;
  const metadata = first ? concat(Uint8Array.of(0, 0, status, 1, 2), address, globalId) : includeAddress ? concat(Uint8Array.of(0, 0, status, 1, 2), address) : Uint8Array.of(0, 0, status, 1);
  const frameLength = first || includeAddress ? 5 + address.length + globalId.length : 4;
  if (frameLength > MAX_FRAME_LENGTH) throw new RangeError('XUDP frame metadata exceeds 65535');
  return concat(writeU16BE(frameLength), metadata, writeU16BE(data.length), data);
}

export class XudpDecoder {
  #buffer = new Uint8Array();
  #options;
  #destination;
  constructor(options = {}) {
    this.#options = { maxFrameLength: MAX_FRAME_LENGTH, maxPayloadLength: MAX_PAYLOAD_LENGTH, destination: undefined, ...options };
    this.#destination = this.#options.destination;
  }
  push(input) {
    if (!(input instanceof Uint8Array)) throw new TypeError('input must be Uint8Array');
    this.#buffer = concat(this.#buffer, input);
    while (true) {
      if (this.#buffer.length < 2) return null;
      const frameLength = readU16BE(this.#buffer, 0);
      if (frameLength < 4) throw new Error('XUDP frame length is too short');
      if (frameLength > this.#options.maxFrameLength) throw new RangeError('XUDP frame metadata too large');
      if (this.#buffer.length < 2 + frameLength) return null;
      const status = this.#buffer[4];
      const option = this.#buffer[5];
      if (![1, 2, 3, 4].includes(status)) throw new Error('unsupported XUDP status');
      if (option & 2) throw new Error('XUDP remote closed with error');
      const hasData = (option & 1) !== 0;
      const metadataEnd = 2 + frameLength;
      let network = null;
      let host;
      let port;
      let globalId;
      if (status === 1) {
        if (!hasData || frameLength < 5 || this.#buffer[6] !== 2) throw new Error('invalid XUDP new frame');
        network = 2;
        const address = decodeAddress(this.#buffer, 7, metadataEnd);
        host = address.host;
        port = address.port;
        const remaining = metadataEnd - address.next;
        if (remaining !== 0 && remaining !== 8) throw new Error('invalid XUDP global id length');
        if (remaining === 8) globalId = this.#buffer.slice(address.next, metadataEnd);
      } else if (status === 2) {
        if (frameLength === 4) {
          if (!this.#destination) throw new Error('XUDP destination reuse without destination');
          ({ host, port } = this.#destination);
        } else {
          if (frameLength < 5 || this.#buffer[6] !== 2) throw new Error('invalid XUDP keep frame');
          network = 2;
          const address = decodeAddress(this.#buffer, 7, metadataEnd);
          host = address.host;
          port = address.port;
          if (address.next !== metadataEnd) throw new Error('trailing XUDP keep metadata');
        }
      } else if (frameLength !== 4) {
        throw new Error('invalid XUDP control frame');
      } else if (this.#destination) {
        ({ host, port } = this.#destination);
      }
      let data = new Uint8Array();
      let total = metadataEnd;
      if (hasData) {
        if (this.#buffer.length < total + 2) return null;
        const payloadLength = readU16BE(this.#buffer, total);
        if (payloadLength > this.#options.maxPayloadLength) throw new RangeError('XUDP payload too large');
        if (this.#buffer.length < total + 2 + payloadLength) return null;
        data = this.#buffer.slice(total + 2, total + 2 + payloadLength);
        total += 2 + payloadLength;
      }
      this.#buffer = this.#buffer.slice(total);
      if (host !== undefined && port !== undefined) this.#destination = { host, port };
      if (status === 4 && !hasData) continue;
      return { status, option, network, host, port, ...(globalId ? { globalId } : {}), data };
    }
  }
  finish() {
    if (this.#buffer.length !== 0) throw new Error('truncated XUDP frame');
    return null;
  }
}
