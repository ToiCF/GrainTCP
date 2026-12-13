const MAX_FRAME_LENGTH = 16 * 1024 * 1024;
const DEFAULT_MAX_PAYLOAD_LENGTH = MAX_FRAME_LENGTH;
const textEncoder = new TextEncoder();

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};

const writeU32BE = value => Uint8Array.of((value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff);
const readU32BE = (bytes, offset) => ((bytes[offset] * 0x1000000) + (bytes[offset + 1] << 16) + (bytes[offset + 2] << 8) + bytes[offset + 3]) >>> 0;

function encodeUvarint(value) {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError('invalid gun payload length');
  const out = [];
  do {
    let byte = value % 128;
    value = Math.floor(value / 128);
    if (value !== 0) byte |= 0x80;
    out.push(byte);
  } while (value !== 0);
  return Uint8Array.from(out);
}

function decodeUvarint(bytes, offset, end) {
  let value = 0;
  let multiplier = 1;
  for (let count = 0; count < 8; count++) {
    if (offset >= end) return null;
    const byte = bytes[offset++];
    value += (byte & 0x7f) * multiplier;
    if (!Number.isSafeInteger(value)) throw new RangeError('gun varint exceeds safe integer range');
    if ((byte & 0x80) === 0) return { value, next: offset };
    multiplier *= 128;
  }
  throw new Error('invalid gun varint');
}

export function encodeGun(data) {
  if (!(data instanceof Uint8Array)) throw new TypeError('data must be Uint8Array');
  const payloadLength = encodeUvarint(data.length);
  const grpcLength = 1 + payloadLength.length + data.length;
  if (grpcLength > 0xffffffff) throw new RangeError('gun frame length exceeds uint32');
  return concat(Uint8Array.of(0), writeU32BE(grpcLength), Uint8Array.of(0x0a), payloadLength, data);
}

export class GunDecoder {
  #buffer = new Uint8Array();
  #options;
  constructor(options = {}) {
    this.#options = { maxFrameLength: MAX_FRAME_LENGTH, maxPayloadLength: DEFAULT_MAX_PAYLOAD_LENGTH, ...options };
  }
  push(input) {
    if (!(input instanceof Uint8Array)) throw new TypeError('input must be Uint8Array');
    this.#buffer = concat(this.#buffer, input);
    const frames = [];
    while (this.#buffer.length >= 5) {
      if (this.#buffer[0] !== 0) throw new Error('invalid gun compressed flag');
      const grpcLength = readU32BE(this.#buffer, 1);
      if (grpcLength > this.#options.maxFrameLength) throw new RangeError('gun frame too large');
      const frameEnd = 5 + grpcLength;
      if (grpcLength < 2) throw new Error('invalid gun grpc length');
      if (this.#buffer.length < frameEnd) break;
      if (this.#buffer[5] !== 0x0a) throw new Error('invalid gun protobuf marker');
      const varint = decodeUvarint(this.#buffer, 6, frameEnd);
      if (varint === null) throw new Error('truncated gun varint');
      if (varint.value > this.#options.maxPayloadLength) throw new RangeError('gun payload too large');
      if (varint.next + varint.value !== frameEnd) throw new Error('gun frame length mismatch');
      frames.push(this.#buffer.slice(varint.next, frameEnd));
      this.#buffer = this.#buffer.slice(frameEnd);
    }
    return frames;
  }
  finish() {
    if (this.#buffer.length !== 0) throw new Error('truncated gun frame');
    return [];
  }
}
