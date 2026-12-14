import { uuidBytes } from './dial.mjs';
import { vless } from './proto/vless.mjs';
import { createLegacyServerCodec } from './proto/ss.mjs';
import { decodeGostRequest, encodeGostResponse } from './frame/gost.mjs';
import {
  MuxDecoder,
  encodeMuxData,
  encodeMuxEnd,
} from './frame/v2mux.mjs';
import {
  SingMuxDecoder,
  decodeSingMuxStreamRequest,
  encodeSingMuxStreamResponse,
} from './frame/singmux.mjs';
import {
  SmuxDecoder,
  encodeSmuxData,
  encodeSmuxFin,
} from './frame/smux.mjs';
import {
  XudpDecoder,
  encodeXudp,
} from './frame/xudp.mjs';

const EMPTY = new Uint8Array();

const concat = (...parts) => {
  const nonEmpty = parts.filter(part => part && part.length);
  const out = new Uint8Array(nonEmpty.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of nonEmpty) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};

const copy = value => new Uint8Array(value);

function bytes(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  throw new TypeError('relay input must be bytes');
}

function expectedUuid(options) {
  const value = options.uuid ?? options.id ?? options.expectedId ?? options.userId;
  if (value === undefined) throw new TypeError('VLESS UUID is required');
  const out = typeof value === 'string' ? uuidBytes(value) : bytes(value);
  if (out.length !== 16) throw new TypeError('VLESS UUID must be 16 bytes');
  return copy(out);
}

function asError(error, code = 'PROTOCOL') {
  if (error instanceof RelayProtocolError) return error;
  return new RelayProtocolError(code, error?.message || String(error), { cause: error });
}

function takeOutput(output) {
  if (output.length === 0) return EMPTY;
  const result = concat(...output);
  output.length = 0;
  return result;
}

function emitOutput(output, onOutput, value) {
  const data = copy(value);
  if (data.length === 0) return;
  output.push(data);
  if (typeof onOutput === 'function') {
    try { onOutput(data); } catch {}
  }
}

async function getReader(readable) {
  if (readable && typeof readable.getReader === 'function') return readable.getReader();
  throw new TypeError('dial result must expose a readable stream');
}

function getWriter(writable) {
  if (writable && typeof writable.getWriter === 'function') return writable.getWriter();
  throw new TypeError('dial result must expose a writable stream');
}

async function releaseReader(reader) {
  try { reader.releaseLock?.(); } catch {}
}

async function releaseWriter(writer) {
  try { writer.releaseLock?.(); } catch {}
}

/** Error raised for malformed carrier framing or an invalid carrier state. */
export class RelayProtocolError extends Error {
  constructor(code, message = code, details = undefined) {
    super(message);
    this.name = 'RelayProtocolError';
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}

class RelayAdapter {
  constructor({ onOutput } = {}) {
    this.output = [];
    this.onOutput = onOutput;
    this.closed = false;
  }

  _emit(value) {
    emitOutput(this.output, this.onOutput, value);
  }

  drainOutput() {
    return takeOutput(this.output);
  }

  _assertOpen() {
    if (this.closed) throw new RelayProtocolError('CLOSED', 'relay adapter is closed');
  }

  async close() {
    this.closed = true;
  }

  async finish() {
    this._assertOpen();
  }

  push(input) {
    return this.feed(input);
  }
}

async function closeTarget(state) {
  if (state.writer && !state.writerClosed) {
    state.writerClosed = true;
    try { await state.writer.close(); } catch {}
  }
  await releaseWriter(state.writer);
  await releaseReader(state.reader);
  try { state.socket?.close?.(); } catch {}
}

/**
 * Stateful SMUX stream adapter for carriers that put one VLESS request in
 * every logical stream. The physical target is always supplied by `dial`.
 */
class VlessSmuxRelay extends RelayAdapter {
  constructor(options = {}) {
    super(options);
    this.uuid = expectedUuid(options);
    this.dial = options.dial;
    if (typeof this.dial !== 'function') throw new TypeError('dial function is required');
    this.version = options.version ?? 1;
    this.decoder = new SmuxDecoder({
      version: this.version,
      maxFrameLength: options.maxFrameLength,
    });
    this.parseVless = vless(this.uuid);
    this.streams = new Map();
  }

  async _feedSmux(input) {
    const frames = this.decoder.push(input);
    for (const frame of frames) await this._handleSmuxFrame(frame);
  }

  async _handleSmuxFrame(frame) {
    const { command, sid } = frame;
    if (command === 3 || command === 4) return;
    if (command === 0) {
      if (this.streams.has(sid)) throw new RelayProtocolError('STREAM_STATE', `SMUX stream ${sid} was opened twice`);
      this.streams.set(sid, {
        sid,
        version: this.version,
        buffer: EMPTY,
        ready: false,
        closed: false,
        finSent: false,
        peerFin: false,
        writerClosed: false,
        socket: null,
        writer: null,
        reader: null,
        writeChain: Promise.resolve(),
      });
      return;
    }

    const state = this.streams.get(sid);
    if (!state) throw new RelayProtocolError('STREAM_STATE', `SMUX stream ${sid} is not open`);
    if (state.closed) throw new RelayProtocolError('STREAM_STATE', `SMUX stream ${sid} is closed`);
    if (command === 1) {
      await this._handleFin(state);
      return;
    }
    if (command === 2) {
      await this._handleData(state, frame.data);
      return;
    }
    throw new RelayProtocolError('COMMAND', `unsupported SMUX command ${command}`);
  }

  async _handleData(state, data) {
    if (!state.ready) {
      state.buffer = concat(state.buffer, data);
      const parsed = this.parseVless(state.buffer);
      if (parsed === null) return;
      if (parsed.err) {
        await this._failStream(state, new RelayProtocolError('VLESS', `invalid VLESS request: ${parsed.err}`));
        return;
      }
      state.ready = true;
      state.host = parsed.host;
      state.port = parsed.port;
      const firstPayload = parsed.rest;
      state.buffer = EMPTY;
      try {
        await this._openTarget(state, { startPump: false });
        this._emit(encodeSmuxData(state.sid, parsed.reply, this.version));
        state.readTask = this._pumpTarget(state);
        if (firstPayload.length) await this._writeTarget(state, firstPayload);
      } catch (error) {
        await this._failStream(state, asError(error, 'DIAL'));
      }
      return;
    }
    try {
      await this._writeTarget(state, data);
    } catch (error) {
      await this._failStream(state, asError(error, 'TARGET_WRITE'));
    }
  }

  async _openTarget(state, { startPump = true } = {}) {
    state.socket = await this.dial(state.host, state.port);
    if (!state.socket) throw new Error('dial returned no socket');
    state.writer = getWriter(state.socket.writable);
    state.reader = await getReader(state.socket.readable);
    if (startPump) state.readTask = this._pumpTarget(state);
  }

  async _writeTarget(state, data) {
    if (!data.length) return;
    if (!state.writer || state.writerClosed) throw new RelayProtocolError('STREAM_STATE', `target ${state.sid} is not writable`);
    state.writeChain = state.writeChain.then(() => state.writer.write(copy(data)));
    try {
      await state.writeChain;
    } catch (error) {
      throw asError(error, 'TARGET_WRITE');
    }
  }

  async _pumpTarget(state) {
    try {
      for (;;) {
        const result = await state.reader.read();
        if (result.done) break;
        const data = bytes(result.value);
        if (data.length) this._emit(encodeSmuxData(state.sid, data, this.version));
      }
    } catch (error) {
      if (!state.closed) await this._failStream(state, asError(error, 'TARGET_READ'));
      return;
    } finally {
      await releaseReader(state.reader);
      state.reader = null;
    }
    if (!state.closed) await this._finishTarget(state);
  }

  async _handleFin(state) {
    state.peerFin = true;
    if (!state.ready) {
      await this._failStream(state, new RelayProtocolError('VLESS', `SMUX stream ${state.sid} ended before VLESS`));
      return;
    }
    if (!state.writer) {
      await this._finishTarget(state);
      return;
    }
    if (!state.writerClosed) {
      state.writerClosed = true;
      try { await state.writer.close(); } catch (error) {
        if (!state.closed) await this._failStream(state, asError(error, 'TARGET_WRITE'));
      }
      await releaseWriter(state.writer);
      state.writer = null;
    }
    if (state.reader === null && !state.finSent) await this._finishTarget(state);
  }

  async _finishTarget(state) {
    if (state.finSent) return;
    state.finSent = true;
    state.closed = true;
    this._emit(encodeSmuxFin(state.sid, this.version));
    await closeTarget(state);
  }

  async _failStream(state, error) {
    if (state.finSent) return;
    state.error = error;
    state.closed = true;
    state.finSent = true;
    await closeTarget(state);
    this._emit(encodeSmuxFin(state.sid, this.version));
  }

  async feed(input) {
    this._assertOpen();
    try {
      await this._feedSmux(bytes(input));
      return this.drainOutput();
    } catch (error) {
      const normalized = asError(error);
      await this.close();
      throw normalized;
    }
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    await Promise.all([...this.streams.values()].map(state => closeTarget(state)));
  }

  async finish() {
    this._assertOpen();
    try {
      this.decoder.finish();
    } catch (error) {
      await this.close();
      throw asError(error, 'TRUNCATED');
    }
  }
}

/** Create a VLESS-over-SMUX adapter for a raw SMUX carrier. */
export function createSmuxRelay(options = {}) {
  return new VlessSmuxRelay(options);
}

/** Create a VLESS-over-sing-mux adapter (sing-mux carrier + SMUX v1). */
export class SingMuxRelay extends VlessSmuxRelay {
  constructor(options = {}) {
    super(options);
    this.carrier = new SingMuxDecoder({ maxPaddingLength: options.maxPaddingLength });
    this.carrierReady = false;
    this.nativeStreamRequests = options.nativeStreamRequests ?? true;
  }

  async _handleData(state, data) {
    if (state.ready) {
      try {
        await this._writeTarget(state, data);
      } catch (error) {
        await this._failStream(state, asError(error, 'TARGET_WRITE'));
      }
      return;
    }

    state.buffer = concat(state.buffer, data);
    const nativeRequest = this.nativeStreamRequests && this._looksLikeSingMuxRequest(state.buffer);
    if (nativeRequest) {
      let request;
      try {
        request = decodeSingMuxStreamRequest(state.buffer);
      } catch (error) {
        await this._failStream(state, asError(error, 'STREAM_REQUEST'));
        return;
      }
      if (request === null) return;
      if ((request.flags & ~3) !== 0 || request.network !== 'tcp') {
        await this._failStream(state, new RelayProtocolError('NETWORK', 'sing-mux adapter only supports TCP streams'));
        return;
      }
      state.mode = 'singmux';
      state.ready = true;
      state.host = request.host;
      state.port = request.port;
      const remainder = state.buffer.subarray(request.next);
      state.buffer = EMPTY;
      try {
        await this._openTarget(state, { startPump: false });
        this._emit(encodeSmuxData(state.sid, encodeSingMuxStreamResponse(0), this.version));
        state.readTask = this._pumpTarget(state);
        if (remainder.length) await this._writeTarget(state, remainder);
      } catch (error) {
        if (!state.finSent) this._emit(encodeSmuxData(state.sid, encodeSingMuxStreamResponse(1, error?.message || 'dial failed'), this.version));
        await this._failStream(state, asError(error, 'DIAL'));
      }
      return;
    }

    const buffered = state.buffer;
    state.buffer = EMPTY;
    await super._handleData(state, buffered);
  }

  _looksLikeSingMuxRequest(buffer) {
    if (buffer.length < 2) return false;
    const flags = (buffer[0] << 8) | buffer[1];
    if (flags > 3) return false;
    if ((flags & 2) !== 0 && (flags & 1) === 0) return false;
    if (buffer.length < 3) return true;
    const type = buffer[2];
    return type === 1 || type === 3 || type === 4;
  }

  async feed(input) {
    this._assertOpen();
    try {
      const decoded = this.carrier.push(bytes(input));
      if (decoded !== null) {
        if (decoded.protocol !== 0) throw new RelayProtocolError('PROTOCOL', `sing-mux protocol ${decoded.protocol} is not SMUX`);
        this.carrierReady = true;
        if (decoded.payload.length) await this._feedSmux(decoded.payload);
      }
      return this.drainOutput();
    } catch (error) {
      const normalized = asError(error);
      await this.close();
      throw normalized;
    }
  }

  async finish() {
    this._assertOpen();
    try {
      this.carrier.finish();
      if (this.carrierReady) this.decoder.finish();
    } catch (error) {
      await this.close();
      throw asError(error, 'TRUNCATED');
    }
  }
}

export function createSingMuxRelay(options = {}) {
  return new SingMuxRelay(options);
}

/**
 * GOST relay request followed by a SMUX stream. The GOST request is a
 * carrier handshake; each SMUX stream still performs its own VLESS auth and
 * target dial.
 */
export class GostMuxRelay extends VlessSmuxRelay {
  constructor(options = {}) {
    super(options);
    this.gostBuffer = EMPTY;
    this.gostReady = false;
    this.gostOptions = options;
  }

  async feed(input) {
    this._assertOpen();
    try {
      let rest = bytes(input);
      if (!this.gostReady) {
        this.gostBuffer = concat(this.gostBuffer, rest);
        const request = decodeGostRequest(this.gostBuffer, { maxFrameLength: this.gostOptions.maxGostFrameLength ?? 0xffff });
        if (request === null) return this.drainOutput();
        if (request.udp) throw new RelayProtocolError('NETWORK', 'GOST mux carrier must be TCP');
        if (this.gostOptions.username !== undefined && request.username !== this.gostOptions.username) throw new RelayProtocolError('AUTH', 'GOST username mismatch');
        if (this.gostOptions.password !== undefined && request.password !== this.gostOptions.password) throw new RelayProtocolError('AUTH', 'GOST password mismatch');
        this.gostReady = true;
        rest = this.gostBuffer.subarray(request.next);
        this.gostBuffer = EMPTY;
        this._emit(encodeGostResponse(0));
      }
      if (rest.length) await this._feedSmux(rest);
      return this.drainOutput();
    } catch (error) {
      const normalized = asError(error);
      await this.close();
      throw normalized;
    }
  }

  async finish() {
    this._assertOpen();
    if (!this.gostReady) {
      throw new RelayProtocolError('TRUNCATED', 'truncated GOST request');
    }
    return super.finish();
  }
}

export function createGostMuxRelay(options = {}) {
  return new GostMuxRelay(options);
}

class V2MuxRelay extends RelayAdapter {
  constructor(options = {}) {
    super(options);
    this.dial = options.dial;
    if (typeof this.dial !== 'function') throw new TypeError('dial function is required');
    this.ss = options.ssCodec || options.codec || createLegacyServerCodec({
      ...(options.ss || options),
      parseAddress: true,
    });
    this.decoder = new MuxDecoder({
      maxMetadataLength: options.maxMetadataLength,
      maxPayloadLength: options.maxPayloadLength,
    });
    this.marker = options.marker ?? 'v1.mux.cool';
    this.streams = new Map();
    this.ready = false;
  }

  async _handleFrame(frame) {
    if (frame.status === 1) {
      if (frame.network !== 'tcp') throw new RelayProtocolError('NETWORK', 'v2ray mux relay only supports TCP streams');
      if (frame.option !== 0 && frame.option !== 1) throw new RelayProtocolError('OPTION', 'invalid v2ray mux New options');
      if (this.streams.has(frame.id)) throw new RelayProtocolError('STREAM_STATE', `mux stream ${frame.id} was opened twice`);
      const state = {
        id: frame.id,
        host: frame.host,
        port: frame.port,
        socket: null,
        writer: null,
        reader: null,
        writerClosed: false,
        closed: false,
        finSent: false,
        writeChain: Promise.resolve(),
      };
      this.streams.set(frame.id, state);
      try {
        await this._openTarget(state);
      } catch (error) {
        await this._failStream(state, asError(error, 'DIAL'));
      }
      return;
    }
    if (frame.status === 2) {
      const state = this.streams.get(frame.id);
      if (!state) throw new RelayProtocolError('STREAM_STATE', `mux stream ${frame.id} is not open`);
      if (state.closed) throw new RelayProtocolError('STREAM_STATE', `mux stream ${frame.id} is closed`);
      if ((frame.option & 2) !== 0) throw new RelayProtocolError('TARGET', `v2ray mux stream ${frame.id} reported an error`);
      try {
        if (frame.data?.length) await this._writeTarget(state, frame.data);
      } catch (error) {
        await this._failStream(state, asError(error, 'TARGET_WRITE'));
      }
      return;
    }
    if (frame.status === 3) {
      const state = this.streams.get(frame.id);
      if (!state) throw new RelayProtocolError('STREAM_STATE', `mux stream ${frame.id} is not open`);
      if (state.closed) return;
      state.peerFin = true;
      if (state.writer && !state.writerClosed) {
        state.writerClosed = true;
        try { await state.writer.close(); } catch {}
        await releaseWriter(state.writer);
        state.writer = null;
      }
      if (state.reader === null) {
        state.closed = true;
        state.finSent = true;
        this._emitMux(encodeMuxEnd(frame.id));
      }
      return;
    }
    if (frame.status === 4) return;
    throw new RelayProtocolError('STATUS', `unsupported mux status ${frame.status}`);
  }

  async _openTarget(state, { startPump = true } = {}) {
    state.socket = await this.dial(state.host, state.port);
    if (!state.socket) throw new Error('dial returned no socket');
    state.writer = getWriter(state.socket.writable);
    state.reader = await getReader(state.socket.readable);
    if (startPump) state.readTask = this._pumpTarget(state);
  }

  async _writeTarget(state, data) {
    if (!state.writer || state.writerClosed) throw new RelayProtocolError('STREAM_STATE', `mux target ${state.id} is not writable`);
    state.writeChain = state.writeChain.then(() => state.writer.write(copy(data)));
    try { await state.writeChain; } catch (error) { throw asError(error, 'TARGET_WRITE'); }
  }

  async _pumpTarget(state) {
    try {
      for (;;) {
        const result = await state.reader.read();
        if (result.done) break;
        const data = bytes(result.value);
        if (data.length) this._emitMux(encodeMuxData(state.id, data));
      }
    } catch {
      if (!state.closed) await this._failStream(state, new RelayProtocolError('TARGET_READ', 'v2ray mux target read failed'));
      return;
    } finally {
      await releaseReader(state.reader);
      state.reader = null;
    }
    if (!state.finSent) {
      state.finSent = true;
      state.closed = true;
      this._emitMux(encodeMuxEnd(state.id));
      await closeTarget(state);
    }
  }

  async _failStream(state, error) {
    if (state.finSent) return;
    state.error = error;
    state.finSent = true;
    state.closed = true;
    await closeTarget(state);
    this._emitMux(encodeMuxEnd(state.id, true));
  }

  _emitMux(frame) {
    this._emit(this.ss.encodeDownstream(frame));
  }

  async feed(input) {
    this._assertOpen();
    try {
      const result = this.ss.feed(bytes(input));
      if (result.address && !this.ready) {
        if (result.address.host !== this.marker) throw new RelayProtocolError('TARGET', `legacy SS target is not ${this.marker}`);
        this.ready = true;
      }
      if (result.payload.length) {
        for (const frame of this.decoder.push(result.payload)) await this._handleFrame(frame);
      }
      return this.drainOutput();
    } catch (error) {
      const normalized = asError(error);
      await this.close();
      throw normalized;
    }
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    await Promise.all([...this.streams.values()].map(state => closeTarget(state)));
  }

  async finish() {
    this._assertOpen();
    try {
      this.ss.finish();
      this.decoder.finish();
    } catch (error) {
      await this.close();
      throw asError(error, 'TRUNCATED');
    }
  }
}

/**
 * Legacy Shadowsocks + mux.cool. `ssCodec` is an already configured
 * createLegacyServerCodec instance, which keeps the adapter independent from
 * the cipher implementation and makes all target I/O injectable.
 */
export function createLegacyV2MuxRelay(options = {}) {
  return new V2MuxRelay(options);
}

export const createV2MuxRelay = createLegacyV2MuxRelay;

class XudpDnsRelay extends RelayAdapter {
  constructor(options = {}) {
    super(options);
    this.dnsConnector = options.dnsConnector ?? options.connector;
    if (typeof this.dnsConnector !== 'function') throw new TypeError('dnsConnector function is required');
    this.decoder = new XudpDecoder({
      maxFrameLength: options.maxFrameLength,
      maxPayloadLength: options.maxPayloadLength,
    });
    this.socket = null;
    this.writer = null;
    this.reader = null;
    this.destination = null;
    this.started = false;
    this.ended = false;
    this.dnsBuffer = EMPTY;
    this.writeChain = Promise.resolve();
  }

  async _start(host) {
    this.socket = await this.dnsConnector(host, 53);
    if (!this.socket) throw new Error('dnsConnector returned no socket');
    this.writer = getWriter(this.socket.writable);
    this.reader = await getReader(this.socket.readable);
    this.readTask = this._pumpDns();
    this.started = true;
  }

  async _writeDns(data) {
    if (!data.length) return;
    if (data.length > 0xffff) throw new RelayProtocolError('LENGTH', 'DNS payload exceeds TCP length limit');
    const frame = Uint8Array.of(data.length >>> 8, data.length & 255, ...data);
    this.writeChain = this.writeChain.then(() => this.writer.write(frame));
    try { await this.writeChain; } catch (error) { throw asError(error, 'TARGET_WRITE'); }
  }

  async _pumpDns() {
    try {
      for (;;) {
        const result = await this.reader.read();
        if (result.done) break;
        this.dnsBuffer = concat(this.dnsBuffer, bytes(result.value));
        while (this.dnsBuffer.length >= 2) {
          const length = (this.dnsBuffer[0] << 8) | this.dnsBuffer[1];
          if (this.dnsBuffer.length < length + 2) break;
          const payload = this.dnsBuffer.slice(2, length + 2);
          this.dnsBuffer = this.dnsBuffer.slice(length + 2);
          if (this.destination) this._emit(encodeXudp(this.destination.host, 53, payload, { first: false, includeAddress: true }));
        }
      }
    } catch {
      // A connector failure closes the DNS session. XUDP has no FIN frame.
    } finally {
      await releaseReader(this.reader);
      this.reader = null;
    }
  }

  async _handleFrame(frame) {
    if (frame.status === 1) {
      if (this.started) throw new RelayProtocolError('STATE', 'XUDP DNS session was opened twice');
      if (frame.network !== 2 || frame.port !== 53 || frame.host === undefined) throw new RelayProtocolError('TARGET', 'XUDP DNS relay only permits UDP target port 53');
      this.destination = { host: frame.host, port: 53 };
      await this._start(frame.host);
      await this._writeDns(frame.data);
      return;
    }
    if (!this.started) throw new RelayProtocolError('STATE', 'XUDP data arrived before the DNS session was opened');
    if (frame.status === 2) {
      if (frame.port !== undefined && frame.port !== 53) throw new RelayProtocolError('TARGET', 'XUDP DNS relay only permits port 53');
      if (frame.host !== undefined && frame.host !== this.destination.host) throw new RelayProtocolError('TARGET', 'XUDP DNS destination changed');
      await this._writeDns(frame.data);
      return;
    }
    if (frame.status === 3) {
      this.ended = true;
      await this.close();
      return;
    }
    if (frame.status === 4) return;
    throw new RelayProtocolError('STATUS', `unsupported XUDP status ${frame.status}`);
  }

  async feed(input) {
    this._assertOpen();
    try {
      let frame = this.decoder.push(bytes(input));
      while (frame !== null) {
        await this._handleFrame(frame);
        if (this.closed) break;
        frame = this.decoder.push(EMPTY);
      }
      return this.drainOutput();
    } catch (error) {
      const normalized = asError(error);
      await this.close();
      throw normalized;
    }
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    if (this.writer && !this.writerClosed) {
      this.writerClosed = true;
      try { await this.writer.close(); } catch {}
    }
    await releaseWriter(this.writer);
    try { this.socket?.close?.(); } catch {}
  }

  async finish() {
    this._assertOpen();
    try {
      this.decoder.finish();
      if (this.dnsBuffer.length) throw new RelayProtocolError('TRUNCATED', 'truncated DNS-over-TCP response');
    } catch (error) {
      await this.close();
      throw asError(error, 'TRUNCATED');
    }
  }
}

export function createXudpDnsRelay(options = {}) {
  return new XudpDnsRelay(options);
}

export const createXudpRelay = createXudpDnsRelay;

/**
 * Dispatcher-friendly protocol selector. It deliberately creates one
 * stateful adapter per physical WebSocket/carrier connection; it never shares
 * target sockets between adapters.
 */
export function createMuxRelay(kind, options = {}) {
  if (kind && typeof kind === 'object') {
    options = kind;
    kind = options.kind ?? options.protocol ?? options.type;
  }
  switch (String(kind || '').toLowerCase()) {
    case 'smux': return createSmuxRelay(options);
    case 'singmux':
    case 'sing-mux': return createSingMuxRelay(options);
    case 'gost':
    case 'gost-mux': return createGostMuxRelay(options);
    case 'v2mux':
    case 'mux.cool':
    case 'legacy-v2mux': return createLegacyV2MuxRelay(options);
    case 'xudp':
    case 'xudp-dns': return createXudpDnsRelay(options);
    default: throw new TypeError(`unsupported mux relay kind: ${kind}`);
  }
}

export const createMuxAdapter = createMuxRelay;
export const createSingMuxSmuxRelay = createSingMuxRelay;
export const createSingMuxAdapter = createSingMuxRelay;
export const createGostSmuxRelay = createGostMuxRelay;
export const createGostRelay = createGostMuxRelay;
export const createLegacySsV2MuxRelay = createLegacyV2MuxRelay;
export const createV2rayMuxRelay = createLegacyV2MuxRelay;
export const createSmuxAdapter = createSmuxRelay;
export const createXudpDnsOnlyRelay = createXudpDnsRelay;

// The codec factory is kept separate so callers can inject an existing
// Shadowsocks session without importing cipher dependencies in dispatch code.
export function createLegacyV2MuxRelayWithCodec(options = {}) {
  return createLegacyV2MuxRelay(options);
}

export { VlessSmuxRelay, V2MuxRelay, XudpDnsRelay };
