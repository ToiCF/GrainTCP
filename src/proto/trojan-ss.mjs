import { sha224 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { createLegacyServerCodec, parseSocksAddress, ProtocolError } from './ss.mjs';

const bytes = value => {
  if (value instanceof Uint8Array) return value;
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (typeof value === 'string') return new TextEncoder().encode(value);
  throw new TypeError('expected bytes or string');
};
const copy = value => new Uint8Array(bytes(value));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
};
const equal = (a, b) => a.length === b.length && a.every((value, index) => value === b[index]);
const CRLF = Uint8Array.of(13, 10);
const deriveTrojanKey = password => utf8ToBytes(bytesToHex(sha224(utf8ToBytes(password))));

function append(target, value) {
  if (!value.length) return target;
  return target.length ? concat(target, value) : copy(value);
}

/**
 * Trojan with mihomo's ss-opts ordering: the legacy SS stream wraps the
 * Trojan request header, so the wire order is SS salt/frames -> Trojan header.
 */
export class TrojanSSCodec {
  constructor(options = {}) {
    const ssOpts = options.ssOpts ?? options.ss ?? {};
    const trojanPassword = options.trojanPassword ?? options.trojan?.password ?? options.password;
    if (options.trojanKey !== undefined) this.trojanKey = copy(options.trojanKey);
    else if (trojanPassword !== undefined) this.trojanKey = deriveTrojanKey(trojanPassword);
    else throw new ProtocolError('KEY', 'Trojan password or trojanKey is required');

    const ssOptions = {
      method: options.method ?? ssOpts.method ?? 'aes-128-gcm',
      key: options.ssKey ?? ssOpts.key,
      password: options.ssPassword ?? ssOpts.password,
      responseSalt: options.responseSalt,
      replay: options.replay,
      nowMs: options.nowMs,
      maxChunk: options.maxChunk,
      parseAddress: false,
    };

    this.ss = createLegacyServerCodec(ssOptions);
    this.header = new Uint8Array(0);
    this.address = null;
    this.udpDns = false;
    this.handshake = null;
  }

  feed(input) {
    const ssResult = this.ss.feed(input);
    const plaintext = ssResult.payload;
    let payload = new Uint8Array(0);
    if (this.address) {
      payload = copy(plaintext);
    } else if (plaintext.length) {
      this.header = append(this.header, plaintext);
      payload = this.#parseHeader();
    }
    const result = { status: this.address ? 'ok' : 'incomplete', payload };
    if (this.address) {
      result.address = this.address;
      result.udpDns = this.udpDns;
      result.handshake = this.handshake;
    }
    return result;
  }

  finish() {
    if (!this.address) {
      try {
        this.ss.finish();
      } catch (error) {
        throw new ProtocolError('TRUNCATED_HANDSHAKE', 'truncated Trojan handshake', { cause: error });
      }
      throw new ProtocolError('TRUNCATED_HANDSHAKE', 'truncated Trojan handshake');
    }
    this.ss.finish();
    return { status: 'ok', address: this.address, udpDns: this.udpDns, handshake: this.handshake };
  }

  encodeDownstream(input) {
    if (!this.address) throw new ProtocolError('STATE', 'Trojan handshake must be parsed before response');
    return this.ss.encodeDownstream(input);
  }

  #parseHeader() {
    if (this.header.length < 59) return new Uint8Array(0);
    for (let i = 0; i < 56; i++) if (this.header[i] !== this.trojanKey[i]) throw new ProtocolError('AUTH_FAILED', 'Trojan password mismatch');
    if (this.header[56] !== 13 || this.header[57] !== 10) throw new ProtocolError('FORMAT', 'Trojan password line is missing CRLF');
    const command = this.header[58];
    if (command !== 1 && command !== 3) throw new ProtocolError('COMMAND', `unsupported Trojan command: ${command}`);
    const parsed = parseSocksAddress(this.header.subarray(59));
    if (parsed.incomplete) return new Uint8Array(0);
    const addressEnd = 59 + parsed.next;
    if (this.header.length < addressEnd + 2) return new Uint8Array(0);
    if (!equal(this.header.subarray(addressEnd, addressEnd + 2), CRLF)) throw new ProtocolError('FORMAT', 'Trojan address is missing CRLF');
    this.address = parsed.address;
    this.udpDns = command === 3;
    const firstPayload = this.header.subarray(addressEnd + 2);
    this.handshake = { address: this.address, command, firstPayload: copy(firstPayload) };
    this.header = new Uint8Array(0);
    return copy(firstPayload);
  }
}

export function trojanSS(options) {
  return new TrojanSSCodec(options);
}

export const createTrojanSSCodec = trojanSS;
export { deriveTrojanKey as trojanKey };
