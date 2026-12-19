import { vless } from './proto/vless.mjs';

const EMPTY = new Uint8Array();
const concat = (left, right) => {
  const out = new Uint8Array(left.length + right.length);
  out.set(left, 0);
  out.set(right, left.length);
  return out;
};

export const toBytes = value => {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  throw new TypeError('HTTP carrier body chunks must be binary');
};

export class CarrierError extends Error {
  constructor(status, message, cause) {
    super(message);
    this.name = 'CarrierError';
    this.status = status;
    if (cause) this.cause = cause;
  }
}

const closeSocket = socket => {
  try { socket?.close?.(); } catch {}
};

const settle = promise => { Promise.resolve(promise).catch(() => {}); };

export class HttpSession {
  constructor({
    uuid,
    connect,
    onClose,
    encodeDown = chunk => chunk,
    maxHeaderBytes = 64 * 1024,
    maxPendingPackets = 64,
    maxPendingBytes = 1024 * 1024,
    maxSequenceGap = 256,
    maxDownloadBytes = 2 * 1024 * 1024,
  } = {}) {
    this.uuid = uuid;
    this.parse = vless(uuid);
    this.connect = connect;
    this.onClose = onClose;
    this.encodeDown = encodeDown;
    this.maxHeaderBytes = maxHeaderBytes ?? 64 * 1024;
    this.maxPendingPackets = maxPendingPackets ?? 64;
    this.maxPendingBytes = maxPendingBytes ?? 1024 * 1024;
    this.maxSequenceGap = maxSequenceGap ?? 256;
    this.maxDownloadBytes = maxDownloadBytes ?? 2 * 1024 * 1024;

    this.header = EMPTY;
    this.initialized = false;
    this.closed = false;
    this.closeError = null;
    this.socket = null;
    this.writer = null;
    this.targetReader = null;
    this.targetTask = null;
    this.serial = Promise.resolve();
    this.readers = new Set();

    this.pending = new Map();
    this.pendingBytes = 0;
    this.nextSequence = 0;

    this.downController = null;
    this.downStream = null;
    this.downQueue = [];
    this.downBytes = 0;
    this.downDone = false;
  }

  trackReader(reader) {
    if (reader) this.readers.add(reader);
    return reader;
  }

  untrackReader(reader) {
    if (reader) this.readers.delete(reader);
  }

  createDownload() {
    if (this.downStream) throw new CarrierError(409, 'download already attached');
    this.downStream = new ReadableStream({
      start: controller => {
        this.downController = controller;
        if (this.closed) {
          if (this.closeError) {
            try { controller.error(this.closeError); } catch {}
          } else {
            try { controller.close(); } catch {}
          }
          return;
        }
        this.flushDownload();
        if (this.downDone) {
          try { controller.close(); } catch {}
        }
      },
      cancel: reason => {
        this.close(reason instanceof Error ? reason : undefined);
      },
    });
    return this.downStream;
  }

  flushDownload() {
    if (!this.downController) return;
    while (this.downQueue.length && !this.closed) {
      const chunk = this.downQueue.shift();
      this.downBytes -= chunk.length;
      try { this.downController.enqueue(chunk); } catch {
        this.close();
        return;
      }
    }
  }

  sendDownload(chunk) {
    if (this.closed || !chunk?.length) return;
    let encoded;
    try { encoded = toBytes(this.encodeDown(chunk)); } catch (error) {
      this.close(error);
      return;
    }
    if (!encoded.length) return;
    const copy = encoded.slice();
    if (this.downController) {
      try { this.downController.enqueue(copy); } catch (error) { this.close(error); }
      return;
    }
    if (this.downBytes + copy.length > this.maxDownloadBytes) {
      this.close(new CarrierError(413, 'download buffer limit exceeded'));
      return;
    }
    this.downQueue.push(copy);
    this.downBytes += copy.length;
  }

  finishDownload(error) {
    this.downDone = true;
    if (!this.downController) return;
    try {
      if (error) this.downController.error(error);
      else this.downController.close();
    } catch {}
  }

  enqueue(task) {
    const run = this.serial.then(task, task);
    this.serial = run.catch(() => {});
    return run;
  }

  async ingest(data) {
    const chunk = toBytes(data);
    if (!chunk.length) return this.initialized;
    return this.enqueue(() => this.ingestNow(chunk));
  }

  async ingestPacket(sequence, data) {
    const chunk = toBytes(data);
    return this.enqueue(async () => {
      if (this.closed) throw this.closeError || new CarrierError(499, 'session closed');
      if (!Number.isSafeInteger(sequence) || sequence < 0) throw new CarrierError(400, 'invalid packet sequence');
      if (chunk.length > this.maxPendingBytes) throw new CarrierError(413, 'packet too large');
      if (sequence < this.nextSequence || this.pending.has(sequence)) return { duplicate: true, initialized: this.initialized };
      if (sequence - this.nextSequence > this.maxSequenceGap) throw new CarrierError(413, 'packet sequence gap exceeded');
      if (this.pending.size >= this.maxPendingPackets || this.pendingBytes + chunk.length > this.maxPendingBytes) {
        throw new CarrierError(413, 'packet reorder buffer exceeded');
      }
      this.pending.set(sequence, chunk.slice());
      this.pendingBytes += chunk.length;
      while (this.pending.has(this.nextSequence)) {
        const packet = this.pending.get(this.nextSequence);
        this.pending.delete(this.nextSequence);
        this.pendingBytes -= packet.length;
        this.nextSequence++;
        await this.ingestNow(packet);
      }
      return { duplicate: false, initialized: this.initialized };
    });
  }

  async ingestNow(chunk) {
    if (this.closed) throw this.closeError || new CarrierError(499, 'session closed');
    if (!this.initialized) {
      this.header = concat(this.header, chunk);
      const parsed = this.parse(this.header);
      const headerBytes = this.header.length - (parsed?.rest?.length || 0);
      if (!parsed?.err && headerBytes > this.maxHeaderBytes) throw new CarrierError(413, 'VLESS header too large');
      if (!parsed) return false;
      if (parsed.err === 'auth') throw new CarrierError(401, 'invalid UUID');
      if (parsed.err) throw new CarrierError(400, `invalid VLESS ${parsed.err}`);
      await this.open(parsed);
      this.initialized = true;
      this.header = EMPTY;
      this.sendDownload(parsed.reply || Uint8Array.of(1, 0));
      this.startTargetPump();
      if (parsed.rest?.length) await this.writeTarget(parsed.rest);
      return true;
    }
    await this.writeTarget(chunk);
    return true;
  }

  async open(parsed) {
    if (typeof this.connect !== 'function') throw new CarrierError(503, 'socket connector unavailable');
    let socket;
    try {
      socket = await this.connect({ hostname: parsed.host, port: parsed.port });
      if (socket?.opened) await socket.opened;
      if (!socket?.readable?.getReader || !socket?.writable?.getWriter) throw new Error('invalid socket');
      if (this.closed) throw new CarrierError(499, 'session closed');
      this.socket = socket;
      this.writer = socket.writable.getWriter();
      this.targetReader = socket.readable.getReader();
    } catch (error) {
      closeSocket(socket);
      if (error instanceof CarrierError) throw error;
      throw new CarrierError(502, 'target connection failed', error);
    }
  }

  startTargetPump() {
    if (this.targetTask || this.closed) return;
    this.targetTask = this.pumpTarget();
    settle(this.targetTask);
  }

  async pumpTarget() {
    try {
      for (;;) {
        const { done, value } = await this.targetReader.read();
        if (done) break;
        const chunk = toBytes(value);
        if (chunk.length) this.sendDownload(chunk);
        if (this.closed) return;
      }
      if (!this.closed) this.close();
    } catch (error) {
      if (!this.closed) this.close(error, true);
    }
  }

  async writeTarget(data) {
    if (this.closed || !this.writer) throw this.closeError || new CarrierError(502, 'target is unavailable');
    try {
      await this.writer.write(toBytes(data));
    } catch (error) {
      if (!this.closed) this.close(error, true);
      throw new CarrierError(502, 'target write failed', error);
    }
  }

  async endInput(halfClose = true) {
    if (!halfClose || this.closed || !this.writer) return;
    const writer = this.writer;
    this.writer = null;
    try {
      await writer.close();
    } catch (error) {
      if (!this.closed) this.close(error, true);
    } finally {
      try { writer.releaseLock(); } catch {}
    }
  }

  close(reason, isError = false) {
    if (this.closed) return;
    this.closed = true;
    this.closeError = reason instanceof Error ? reason : null;
    this.pending.clear();
    this.pendingBytes = 0;
    this.finishDownload(isError ? (reason instanceof Error ? reason : new Error('target closed')) : null);

    for (const reader of this.readers) settle(reader.cancel(reason));
    this.readers.clear();
    if (this.targetReader) settle(this.targetReader.cancel(reason));
    if (this.writer) settle(this.writer.abort(reason));
    try { this.writer?.releaseLock(); } catch {}
    closeSocket(this.socket);
    this.writer = null;
    this.targetReader = null;
    this.socket = null;
    try { this.onClose?.(this); } catch {}
  }
}

export const emptyBodyReader = () => new ReadableStream({ start(controller) { controller.close(); } }).getReader();
