const MAX_PAYLOAD_LENGTH = 0xffff;
const HEADER_LENGTH = 8;

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};

const readU16LE = (bytes, offset) => bytes[offset] | (bytes[offset + 1] << 8);
const readU32LE = (bytes, offset) => ((bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24)) >>> 0);
const writeU16LE = value => Uint8Array.of(value & 0xff, (value >>> 8) & 0xff);
const writeU32LE = value => Uint8Array.of(value & 0xff, (value >>> 8) & 0xff, (value >>> 16) & 0xff, (value >>> 24) & 0xff);

function assertVersion(version) {
  if (version !== 1 && version !== 2) throw new RangeError('unsupported smux version');
}

function assertCommand(command) {
  if (![0, 1, 2, 3, 4].includes(command)) throw new RangeError('unsupported smux command');
}

function assertSid(sid) {
  if (!Number.isInteger(sid) || sid < 0 || sid > 0xffffffff) throw new RangeError('stream id must fit uint32');
}

export function encodeSmux(version, command, sid, data = new Uint8Array()) {
  assertVersion(version);
  assertCommand(command);
  assertSid(sid);
  if (!(data instanceof Uint8Array)) throw new TypeError('data must be Uint8Array');
  if ((command === 0 || command === 1 || command === 3) && data.length !== 0) throw new Error('control smux frame has payload');
  if (command === 4 && (version !== 2 || data.length !== 8)) throw new Error('invalid smux update frame');
  if (data.length > MAX_PAYLOAD_LENGTH) throw new RangeError('smux payload length exceeds 65535');
  return concat(Uint8Array.of(version, command), writeU16LE(data.length), writeU32LE(sid), data);
}

export const encodeSmuxOpen = (sid, version = 1) => encodeSmux(version, 0, sid);
export const encodeSmuxFin = (sid, version = 1) => encodeSmux(version, 1, sid);
export const encodeSmuxData = (sid, data, version = 1) => encodeSmux(version, 2, sid, data);
export const encodeSmuxNop = (version = 1) => encodeSmux(version, 3, 0);
export const encodeSmuxUpdate = (sid, consumed, window, version = 2) => {
  if (!Number.isInteger(consumed) || consumed < 0 || consumed > 0xffffffff || !Number.isInteger(window) || window < 0 || window > 0xffffffff) throw new RangeError('smux update values must fit uint32');
  return encodeSmux(version, 4, sid, concat(writeU32LE(consumed), writeU32LE(window)));
};

export function encodeSmuxDataFrames(sid, data, version = 1, frameSize = MAX_PAYLOAD_LENGTH) {
  if (!(data instanceof Uint8Array)) throw new TypeError('data must be Uint8Array');
  if (!Number.isInteger(frameSize) || frameSize < 1 || frameSize > MAX_PAYLOAD_LENGTH) throw new RangeError('invalid smux frame size');
  const frames = [];
  for (let offset = 0; offset < data.length; offset += frameSize) frames.push(encodeSmuxData(sid, data.subarray(offset, offset + frameSize), version));
  return frames;
}

export class SmuxDecoder {
  #buffer = new Uint8Array();
  #options;
  constructor(options = {}) {
    this.#options = {
      version: 1,
      maxFrameLength: MAX_PAYLOAD_LENGTH,
      ...options,
    };
  }
  push(input) {
    if (!(input instanceof Uint8Array)) throw new TypeError('input must be Uint8Array');
    this.#buffer = concat(this.#buffer, input);
    const frames = [];
    while (this.#buffer.length >= HEADER_LENGTH) {
      const version = this.#buffer[0];
      const command = this.#buffer[1];
      const length = readU16LE(this.#buffer, 2);
      const sid = readU32LE(this.#buffer, 4);
      assertVersion(version);
      if (this.#options.version !== undefined && version !== this.#options.version) throw new Error('smux version mismatch');
      assertCommand(command);
      if (length > this.#options.maxFrameLength) throw new RangeError('smux frame too large');
      if (this.#buffer.length < HEADER_LENGTH + length) break;
      const data = this.#buffer.slice(HEADER_LENGTH, HEADER_LENGTH + length);
      if (command === 4) {
        if (version !== 2 || length !== 8) throw new Error('invalid smux update frame');
        frames.push({ version, command, sid, consumed: readU32LE(data, 0), window: readU32LE(data, 4), data });
      } else if ((command === 0 || command === 1 || command === 3) && length !== 0) {
        throw new Error('control smux frame has payload');
      } else {
        frames.push({ version, command, sid, data });
      }
      this.#buffer = this.#buffer.slice(HEADER_LENGTH + length);
    }
    return frames;
  }
  finish() {
    if (this.#buffer.length !== 0) throw new Error('truncated smux frame');
    return [];
  }
}
