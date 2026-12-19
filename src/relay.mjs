import { dial } from './dial.mjs';
import { wsResponse } from './http.mjs';
import { createProtocolSession, protocolForPath, toBytes, validateProtocolConfig } from './ws-protocols.mjs';

const CONFIG = Object.freeze({
  queueLimit: 8 * 1024 * 1024,
  highWaterMark: 2 * 1024 * 1024,
  lowWaterMark: 512 * 1024,
  maxEarlyData: 8 * 1024,
  concurrentDials: 1,
});

const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

function makeQueue(limit) {
  const entries = [];
  let size = 0;
  return {
    get empty() { return entries.length === 0; },
    get bytes() { return size; },
    push(value) {
      const data = toBytes(value);
      if (!data.length) return true;
      if (entries.length >= 1024 || size + data.length > limit) return false;
      entries.push(data);
      size += data.length;
      return true;
    },
    shift() {
      const data = entries.shift() || null;
      if (data) size -= data.length;
      return data;
    },
    clear() { entries.length = 0; size = 0; },
  };
}

function decodeEarlyData(value) {
  if (!value) return null;
  const encoded = String(value);
  if (encoded.length > CONFIG.maxEarlyData * 4 / 3 + 4) throw new Error('WebSocket early data is too large');
  const normalized = encoded.replaceAll('-', '+').replaceAll('_', '/');
  const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  const data = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) data[i] = binary.charCodeAt(i);
  return data;
}

/**
 * Build the protocol-independent WebSocket data plane. Tests can drive
 * receive/close directly; the production handler supplies WebSocketPair's
 * send/bufferedAmount/close operations.
 */
export function createWsDispatcher(options = {}) {
  const pathname = options.pathname || '/';
  const protocol = options.protocol || protocolForPath(pathname);
  const env = options.env || {};
  const queue = makeQueue(options.queueLimit || CONFIG.queueLimit);
  const send = options.send || (() => {});
  const bufferedAmount = options.bufferedAmount || (() => 0);
  const closeSocket = options.onClose || (() => {});
  const fetcher = options.out?.connect ? options.out : options.fetcher;
  const proxy = env.PROXYIP || '';
  const concurrentDials = options.concurrentDials || CONFIG.concurrentDials;
  let session;
  let socket;
  let writer;
  let reader;
  let draining;
  let downlinkTask;
  let closed = false;
  let closeReason;
  let preAuth = 0;

  const stop = reason => {
    if (closed) return;
    closed = true;
    closeReason = reason;
    queue.clear();
    try { reader?.cancel(reason)?.catch(()=>{}); } catch {}
    try { writer?.releaseLock(); } catch {}
    try { socket?.close()?.catch(()=>{}); } catch {}
    try { closeSocket(reason); } catch {}
  };

  const sendWithBackpressure = async value => {
    if (closed) throw closeReason || new Error('WebSocket is closed');
    while (bufferedAmount() > CONFIG.highWaterMark) {
      await delay(0);
      if (closed) throw closeReason || new Error('WebSocket is closed');
    }
    send(value);
  };

  const startDownlink = () => {
    if (downlinkTask) return;
    reader = socket.readable.getReader();
    downlinkTask = (async () => {
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          const encoded = session.encodeDownstream(toBytes(value));
          if (encoded.length) await sendWithBackpressure(encoded);
        }
      } catch (error) {
        if (!closed) stop(error);
      } finally {
        try { reader.releaseLock(); } catch {}
        if (!closed) stop();
      }
    })();
  };

  const sessionEnv = { ...env, __dial: (host, port) => dial(fetcher, host, port, proxy, concurrentDials), __dnsConnector: async host => dial(fetcher, host, 53, proxy, concurrentDials) };
  const ensureSession = () => {
    if (!protocol) throw new Error(`unsupported WebSocket pathname: ${pathname}`);
    return session ||= createProtocolSession(protocol, sessionEnv);
  };

  const connect = async (address, initialPayload) => {
    if (!fetcher?.connect) throw new Error('connect unavailable');
    socket = await dial(fetcher, address.host, address.port, proxy, concurrentDials);
    if (closed) { await socket.close(); return; }
    writer = socket.writable.getWriter();
    if (initialPayload.length) await writer.write(initialPayload);
    startDownlink();
  };

  const process = async data => {
    if (!socket && (preAuth += data.byteLength) > 128 * 1024) throw new Error('oversize handshake');
    const current = ensureSession();
    const result = current.mux ? await current.feed(data) : current.feed(data);
    if (current.mux) {
      for (const output of result || []) await sendWithBackpressure(output);
      return;
    }
    if (!socket && result.ready) {
      if (result.response?.length) await sendWithBackpressure(result.response);
      await connect(result.address, result.payload);
    } else if (socket && result.payload.length) await writer.write(result.payload);
  };

  const drain = () => {
    if (draining) return draining;
    draining = (async () => {
      try {
        while (!closed) {
          const data = queue.shift();
          if (!data) break;
          await process(data);
        }
      } catch (error) {
        stop(error);
        throw error;
      } finally {
        draining = null;
      }
    })();
    return draining;
  };

  return {
    protocol,
    get closed() { return closed; },
    get socket() { return socket; },
    get downlink() { return downlinkTask; },
    receive(data) {
      if (closed) return Promise.reject(closeReason || new Error('WebSocket is closed'));
      if (!queue.push(data)) {
        const error = new Error('WebSocket upload queue limit exceeded');
        stop(error);
        return Promise.reject(error);
      }
      return drain();
    },
    async close(reason) {
      stop(reason);
      try { await downlinkTask; } catch {}
    },
    error(reason) { stop(reason instanceof Error ? reason : new Error(String(reason || 'WebSocket error'))); },
  };
}

/** Handle a WebSocket request using protocol dispatch selected by pathname. */
export async function ws(req, env = {}, out = {}) {
  const pathname = new URL(req.url).pathname;
  const protocol = protocolForPath(pathname);
  if (!protocol) return new Response('unsupported WebSocket pathname', { status: 404 });
  try {
    validateProtocolConfig(protocol, env);
  } catch (error) {
    return new Response(`WebSocket protocol unavailable: ${error.message}`, { status: 404 });
  }

  let pair;
  try {
    pair = Object.values(new WebSocketPair());
  } catch (error) {
    return new Response(`WebSocket unavailable: ${error.message}`, { status: 500 });
  }
  const [client, server] = pair;
  server.accept({ allowHalfOpen: true });
  server.binaryType = 'arraybuffer';

  const dispatcher = createWsDispatcher({
    pathname,
    env,
    out: out.connect ? out : undefined,
    fetcher: out.connect ? undefined : (req.fetcher || out),
    send: value => server.send(value),
    bufferedAmount: () => Number(server.bufferedAmount || 0),
    onClose: () => { try { server.close(); } catch {} },
  });

  const deadline = setTimeout(() => { if (!dispatcher.socket) dispatcher.error('handshake timeout'); }, 12000);
  const receive = data => {
    if (typeof data==='string') return dispatcher.error('binary only');
    void dispatcher.receive(data).then(() => { if (dispatcher.socket) clearTimeout(deadline); }, () => clearTimeout(deadline));
  };
  server.addEventListener('message', event => receive(event.data));
  server.addEventListener('close', () => { clearTimeout(deadline); void dispatcher.close(); });
  server.addEventListener('error', event => dispatcher.error(event));

  try {
    const early = decodeEarlyData(req.headers.get('sec-websocket-protocol'));
    if (early?.length) receive(early);
  } catch (error) {
    dispatcher.error(error);
  }
  return wsResponse(client);
}

export const handleWs = ws;
export { CONFIG, protocolForPath };
