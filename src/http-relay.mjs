import { ws as relayWs } from './relay.mjs';
import { GunDecoder, encodeGun } from './frame/gun.mjs';
import { uuidBytes } from './dial.mjs';
import { extractMeta, XHTTP, xhttpHeaders } from './xhttp.mjs';
import { viaDOHttp } from './route.mjs';
import { CarrierError, HttpSession, toBytes } from './http-session.mjs';

const text = s => new TextEncoder().encode(s);
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
};
const responseHeaders = mode => new Headers({ ...xhttpHeaders(mode), 'Content-Type': mode === XHTTP.PACKET_UP ? 'application/octet-stream' : xhttpHeaders(mode)['Content-Type'] || 'text/event-stream' });
const errorResponse = error => new Response(error?.message || 'carrier error', { status: error?.status || 500 });
const settle = promise => { Promise.resolve(promise).catch(() => {}); };
const bindAbort = (request, session) => {
  const signal = request.signal;
  if (!signal?.addEventListener) return;
  let active = true;
  const abort = () => session.close(signal.reason instanceof Error ? signal.reason : undefined);
  if (signal.aborted) abort();
  else signal.addEventListener('abort', abort, { once: true });
  const previous = session.onClose;
  session.onClose = current => {
    if (active) {
      active = false;
      signal.removeEventListener('abort', abort);
    }
    try { previous?.(current); } catch {}
  };
};
const readAll = async (body, maxBytes) => {
  if (!body) throw new CarrierError(400, 'body required');
  const reader = body.getReader();
  let output = new Uint8Array();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = toBytes(value);
      if (output.length + chunk.length > maxBytes) throw new CarrierError(413, 'request body too large');
      output = concat(output, chunk);
    }
    return output;
  } finally {
    try { reader.releaseLock(); } catch {}
  }
};
const modeOf = request => {
  const url = new URL(request.url);
  const m = /^\/xh\/([a-zA-Z0-9_-]{16,64})(?:\/(\d+))?\/?$/.exec(url.pathname);
  if (m) return m[2] !== undefined ? XHTTP.PACKET_UP : XHTTP.STREAM_UP;
  const mode = url.searchParams.get('mode') || request.headers.get('x-xhttp-mode') || request.headers.get('x-http-mode') || '';
  if (mode === XHTTP.STREAM_UP || mode === XHTTP.PACKET_UP) return mode;
  if (url.pathname.includes('/packet-up')) return XHTTP.PACKET_UP;
  if (url.pathname.includes('/stream-up')) return XHTTP.STREAM_UP;
  return XHTTP.STREAM_ONE;
};
const pathMeta = request => {
  const pathname = new URL(request.url).pathname;
  const native = /^\/xh\/([a-zA-Z0-9_-]{16,64})(?:\/(\d+))?\/?$/.exec(pathname);
  if (native) return {session:native[1],seqText:native[2] || ''};
  const base = pathname.endsWith('/Tun') ? pathname.slice(0, -5) : pathname;
  const parts = base.split('/').filter(Boolean);
  const seqText = parts.length && /^\d+$/.test(parts.at(-1)) ? parts.pop() : '';
  const session = parts.at(-1) || new URL(request.url).searchParams.get('session') || request.headers.get('x-session-id') || '';
  return { session, seqText };
};

export function createHttpCarrier({
  uuid,
  connect,
  maxHeaderBytes,
  maxPendingPackets,
  maxPendingBytes,
  maxSequenceGap,
  maxDownloadBytes,
} = {}) {
  if (!uuid) throw new TypeError('uuid is required');
  const expectedId = typeof uuid === 'string' ? uuidBytes(uuid) : toBytes(uuid).slice();
  if (expectedId.length !== 16) throw new TypeError('uuid must be 16 bytes');
  const sessions = new Map();
  const options = { connect, maxHeaderBytes, maxPendingPackets, maxPendingBytes, maxSequenceGap, maxDownloadBytes };
  const getSession = (key = 'stream-one', encodeDown) => {
    let session = sessions.get(key);
    if (!session || session.closed) {
      session = new HttpSession({ ...options, uuid: expectedId, encodeDown, onClose: () => { if (sessions.get(key) === session) sessions.delete(key); } });
      sessions.set(key, session);
    } else if (encodeDown) session.encodeDown = encodeDown;
    return session;
  };
  const removeSession = key => { const session = sessions.get(key); session?.close(); sessions.delete(key); };

  async function streamOne(request, requestBody = request.body) {
    if (request.method !== 'POST' && request.method !== 'PUT') return new Response('method', { status: 405 });
    if (!requestBody) return errorResponse(new CarrierError(400, 'VLESS body required'));
    const session = new HttpSession({ ...options, uuid: expectedId });
    bindAbort(request, session);
    const output = session.createDownload();
    const reader = requestBody.getReader();
    session.trackReader(reader);
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) throw new CarrierError(400, 'VLESS header required');
        await session.ingest(value);
        if (session.initialized) break;
      }
    } catch (error) {
      session.close(error, true);
      try { reader.releaseLock(); } catch {}
      return errorResponse(error);
    }
    const response = new Response(output, { status: 200, headers: responseHeaders(XHTTP.STREAM_ONE) });
    settle(processBody(reader, session, true));
    return response;
  }

  async function processBody(reader, session, halfClose) {
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        await session.ingest(value);
      }
      await session.endInput(halfClose);
    } catch (error) {
      if (error instanceof CarrierError && !session.initialized) session.close(error, true);
      else session.close(error, true);
    } finally {
      session.untrackReader(reader);
      try { reader.releaseLock(); } catch {}
    }
  }

  async function streamUp(request) {
    const { session: id } = pathMeta(request);
    if (!id) return new Response('session required', { status: 400 });
    if (request.method === 'GET') {
      const state = getSession(id);
      bindAbort(request, state);
      let output;
      try { output = state.createDownload(); } catch (error) { return errorResponse(error); }
      const response = new Response(output, { status: 200, headers: responseHeaders(XHTTP.STREAM_UP) });
      if (state.closed) state.finishDownload(state.closeError);
      return response;
    }
    if (request.method !== 'POST' && request.method !== 'PUT') return new Response('method', { status: 405 });
    if (!request.body) return new Response('body required', { status: 400 });
    let state = sessions.get(id);
    if (!state) state = getSession(id);
    if (state.uploadAttached || state.inputMode === 'packet') return new Response(null,{status:409});
    state.inputMode = 'stream';
    state.uploadAttached = true;
    bindAbort(request, state);
    const reader = request.body.getReader();
    state.trackReader(reader);
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) throw new CarrierError(400, 'VLESS header required');
        await state.ingest(value);
        if (state.initialized) break;
      }
    } catch (error) {
      state.close(error, true);
      try { reader.releaseLock(); } catch {}
      return errorResponse(error);
    }
    settle(processBody(reader, state, request.method === 'PUT'));
    return new Response(null, { status: 200, headers: responseHeaders(XHTTP.STREAM_UP) });
  }

  async function packetUp(request) {
    const { session: id, seqText } = pathMeta(request);
    if (!id) return new Response('session required', { status: 400 });
    if (request.method === 'GET') {
      const state = sessions.get(id) || getSession(id);
      let output;
      try { output = state.createDownload(); } catch (error) { return errorResponse(error); }
      return new Response(output, { status: 200, headers: responseHeaders(XHTTP.PACKET_UP) });
    }
    if (request.method !== 'POST' && request.method !== 'PUT') return new Response('method', { status: 405 });
    const seq = seqText || new URL(request.url).searchParams.get('seq') || request.headers.get('x-seq');
    if (!/^\d+$/.test(seq || '')) return new Response('sequence required', { status: 400 });
    let state = sessions.get(id);
    if (!state) state = getSession(id);
    if (state.inputMode === 'stream') return new Response(null,{status:409});
    state.inputMode = 'packet';
    try {
      const packet = await readAll(request.body, state.maxPendingBytes);
      await state.ingestPacket(Number(seq), packet);
      return new Response(null, { status: 200, headers: responseHeaders(XHTTP.PACKET_UP) });
    } catch (error) {
      state.close(error, true);
      return errorResponse(error);
    }
  }

  async function gun(request) {
    if (request.method !== 'POST') return new Response('method', { status: 405 });
    const state = new HttpSession({
      ...options,
      uuid: expectedId,
      encodeDown: encodeGun,
    });
    bindAbort(request, state);
    const output = state.createDownload();
    const response = new Response(output, { status: 200, headers: new Headers({ ...responseHeaders(XHTTP.STREAM_UP), 'Content-Type': 'application/grpc' }) });
    const decoder = new GunDecoder({ maxFrameLength: maxPendingBytes || 16 * 1024 * 1024, maxPayloadLength: maxPendingBytes || 16 * 1024 * 1024 });
    if (!request.body) { state.close(); return new Response(null, {status:400, headers:{'Content-Type':'application/grpc'}}); }
    const reader = request.body.getReader();
    state.trackReader(reader);
    settle((async () => {
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          for (const payload of decoder.push(toBytes(value))) await state.ingest(payload);
        }
        decoder.finish();
        await state.endInput(true);
      } catch (error) {
        state.close(error, true);
      } finally {
        state.untrackReader(reader);
        try { reader.releaseLock(); } catch {}
      }
    })());
    return response;
  }

  async function fetch(request) {
    const pathname = new URL(request.url).pathname;
    try {
      if (pathname.endsWith('/Tun')) return gun(request);
      const mode = modeOf(request);
      if (mode === XHTTP.STREAM_UP) return streamUp(request);
      if (mode === XHTTP.PACKET_UP) return packetUp(request);
      return streamOne(request);
    } catch (error) {
      return errorResponse(error);
    }
  }

  return {
    fetch,
    http: fetch,
    sessions,
    close(session = '') { if (session) removeSession(session); else for (const key of [...sessions.keys()]) removeSession(key); },
  };
}

let defaultCarrier;
const carrierFor = (env = {}, out = {}) => {
  const uuid = env.VLESS_UUID || env.UUID;
  if (!uuid) throw new CarrierError(503, 'missing VLESS credential');
  const connect = out.connect || env.connect || env.CONNECT || env.SOCKETS?.connect;
  if (!defaultCarrier || defaultCarrier.uuid !== uuid || defaultCarrier.connect !== connect) {
    defaultCarrier = createHttpCarrier({ uuid, connect });
    defaultCarrier.uuid = uuid;
    defaultCarrier.connect = connect;
  }
  return defaultCarrier;
};

export async function http(req, env = {}, out = {}) {
  const pathname = new URL(req.url).pathname;
  if (pathname.startsWith('/xh')) return carrierFor(env, out).fetch(req);
  if (pathname.endsWith('/Tun')) return carrierFor(env, out).fetch(req);
  return new Response(text('GrainTCP ready'));
}

export async function handleHttp(req, env = {}, protocolHandler) {
  const handler = protocolHandler || (request => http(request, env));
  return viaDOHttp(req, env, handler);
}
export function isCarrierRequest(req) { const path = new URL(req.url).pathname; return (req.method === 'POST' || req.method === 'PUT' || req.method === 'GET') && (path.startsWith('/xh') || path.endsWith('/Tun')); }
export { extractMeta, XHTTP, xhttpHeaders, concat, relayWs };
