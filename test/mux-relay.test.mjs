import assert from 'node:assert/strict';
import test from 'node:test';
import {
  RelayProtocolError,
  createGostMuxRelay,
  createLegacyV2MuxRelay,
  createMuxRelay,
  createSingMuxRelay,
  createSmuxRelay,
  createXudpDnsRelay,
} from '../src/mux-relay.mjs';
import { encodeGostRequest, decodeGostResponse } from '../src/frame/gost.mjs';
import { MuxDecoder, encodeMuxData, encodeMuxEnd, encodeMuxNew } from '../src/frame/v2mux.mjs';
import { SingMuxDecoder, encodeSingMux, encodeSingMuxStreamRequest } from '../src/frame/singmux.mjs';
import { SmuxDecoder, encodeSmuxData, encodeSmuxFin, encodeSmuxOpen } from '../src/frame/smux.mjs';
import { XudpDecoder, encodeXudp } from '../src/frame/xudp.mjs';

const enc = new TextEncoder();
const cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
};
const bytes = value => [...value];
const tick = () => new Promise(resolve => setTimeout(resolve, 0));
const uuid = Uint8Array.from({ length: 16 }, (_, i) => i + 1);

function vlessRequest(host, port, payload = new Uint8Array(), id = uuid) {
  const domain = enc.encode(host);
  return cat(Uint8Array.of(1, ...id, 0, 1, port >>> 8, port & 255, 2, domain.length), domain, payload);
}

function fakeSocket() {
  let controller;
  const writes = [];
  let writeClosed = false;
  const readable = new ReadableStream({ start(c) { controller = c; } });
  const writable = new WritableStream({
    write(chunk) { writes.push(new Uint8Array(chunk)); },
    close() { writeClosed = true; },
  });
  return {
    readable,
    writable,
    writes,
    get writeClosed() { return writeClosed; },
    push(chunk) { controller.enqueue(new Uint8Array(chunk)); },
    end() { controller.close(); },
    close() { try { controller.close(); } catch {} },
  };
}

async function feedBytes(adapter, data, size = 1) {
  const output = [];
  for (let offset = 0; offset < data.length; offset += size) {
    const chunk = await adapter.feed(data.subarray(offset, Math.min(offset + size, data.length)));
    if (chunk.length) output.push(chunk);
  }
  return cat(...output);
}

function decodeSmuxWire(wire, version) {
  return new SmuxDecoder({ version }).push(wire);
}

test('smux adapter keeps two VLESS streams independent across fragmented frames', async () => {
  const sockets = [];
  const calls = [];
  const adapter = createSmuxRelay({
    uuid,
    dial: async (host, port) => {
      calls.push([host, port]);
      const socket = fakeSocket();
      sockets.push(socket);
      return socket;
    },
  });
  const ingress = cat(
    encodeSmuxOpen(7),
    encodeSmuxData(7, vlessRequest('one.example', 443, enc.encode('one'))),
    encodeSmuxOpen(9),
    encodeSmuxData(9, vlessRequest('two.example', 8443, enc.encode('two'))),
  );
  const ingressResponse = await feedBytes(adapter, ingress);
  assert.deepEqual(decodeSmuxWire(ingressResponse, 1).map(frame => ({ command: frame.command, sid: frame.sid, data: bytes(frame.data) })), [
    { command: 2, sid: 7, data: [1, 0] },
    { command: 2, sid: 9, data: [1, 0] },
  ]);
  assert.deepEqual(calls, [['one.example', 443], ['two.example', 8443]]);
  assert.deepEqual(bytes(cat(...sockets[0].writes)), bytes(enc.encode('one')));
  assert.deepEqual(bytes(cat(...sockets[1].writes)), bytes(enc.encode('two')));

  sockets[0].push(enc.encode('reply-one'));
  sockets[0].end();
  sockets[1].push(enc.encode('reply-two'));
  sockets[1].end();
  await tick();
  const response = cat(ingressResponse, await adapter.drainOutput());
  const frames = decodeSmuxWire(response, 1);
  assert.deepEqual(frames.map(frame => ({ command: frame.command, sid: frame.sid, data: bytes(frame.data) })), [
    { command: 2, sid: 7, data: [1, 0] },
    { command: 2, sid: 9, data: [1, 0] },
    { command: 2, sid: 7, data: bytes(enc.encode('reply-one')) },
    { command: 2, sid: 9, data: bytes(enc.encode('reply-two')) },
    { command: 1, sid: 7, data: [] },
    { command: 1, sid: 9, data: [] },
  ]);
});

test('smux FIN half-closes the target and target EOF produces one response FIN', async () => {
  const socket = fakeSocket();
  const adapter = createSmuxRelay({ uuid, dial: async () => socket });
  const ingressResponse = await adapter.feed(cat(encodeSmuxOpen(3), encodeSmuxData(3, vlessRequest('fin.example', 443, enc.encode('body')))));
  const finResponse = await adapter.feed(encodeSmuxFin(3));
  assert.equal(socket.writeClosed, true);
  socket.end();
  await tick();
  const frames = decodeSmuxWire(cat(ingressResponse, finResponse, await adapter.drainOutput()), 1);
  assert.deepEqual(frames.map(frame => frame.command), [2, 1]);
  assert.deepEqual(bytes(frames[0].data), [1, 0]);
});

test('smux rejects one stream UUID without killing another stream', async () => {
  const socket = fakeSocket();
  const adapter = createSmuxRelay({ uuid, dial: async () => socket });
  const wrong = Uint8Array.from(uuid, value => value ^ 0xff);
  const bad = await adapter.feed(cat(encodeSmuxOpen(1), encodeSmuxData(1, vlessRequest('bad.example', 443, new Uint8Array(), wrong))));
  const badFrames = decodeSmuxWire(bad, 1);
  assert.deepEqual(badFrames.map(frame => frame.command), [1]);

  const good = await adapter.feed(cat(encodeSmuxOpen(2), encodeSmuxData(2, vlessRequest('good.example', 443, enc.encode('ok')))));
  assert.deepEqual(bytes(cat(...socket.writes)), bytes(enc.encode('ok')));
  assert.deepEqual(decodeSmuxWire(good, 1).map(frame => ({ command: frame.command, sid: frame.sid, data: bytes(frame.data) })), [
    { command: 2, sid: 2, data: [1, 0] },
  ]);
});

test('sing-mux consumes a fragmented carrier header and frames response status plus VLESS reply', async () => {
  const socket = fakeSocket();
  const adapter = createSingMuxRelay({ uuid, dial: async () => socket });
  const ingress = cat(
    encodeSingMux({ version: 1, protocol: 0 }),
    encodeSmuxOpen(11),
    encodeSmuxData(11, vlessRequest('sing.example', 443, enc.encode('request'))),
  );
  const ingressResponse = await feedBytes(adapter, ingress, 1);
  assert.deepEqual(bytes(cat(...socket.writes)), bytes(enc.encode('request')));
  socket.push(enc.encode('sing-response'));
  socket.end();
  await tick();
  const frames = decodeSmuxWire(cat(ingressResponse, await adapter.drainOutput()), 1);
  assert.deepEqual(frames.map(frame => ({ command: frame.command, sid: frame.sid, data: bytes(frame.data) })), [
    { command: 2, sid: 11, data: [1, 0] },
    { command: 2, sid: 11, data: bytes(enc.encode('sing-response')) },
    { command: 1, sid: 11, data: [] },
  ]);
});

test('sing-mux native stream request works when explicitly enabled', async () => {
  const socket = fakeSocket();
  const adapter = createSingMuxRelay({ uuid, nativeStreamRequests: true, dial: async () => socket });
  const request = encodeSingMuxStreamRequest({ network: 'tcp', host: 'native.example', port: 443 });
  const ingress = cat(encodeSingMux({ version: 1, protocol: 0 }), encodeSmuxOpen(12), encodeSmuxData(12, request));
  const response = await feedBytes(adapter, ingress, 1);
  const frames = decodeSmuxWire(response, 1);
  assert.deepEqual(bytes(frames[0].data), [0]);
  assert.deepEqual(bytes(cat(...socket.writes)), []);
});

test('GOST mux sends an exact success response then serves smux VLESS data', async () => {
  const socket = fakeSocket();
  const adapter = createGostMuxRelay({
    uuid,
    dial: async () => socket,
  });
  const request = encodeGostRequest({ host: 'fallback.example', port: 443 });
  const ingress = cat(request, encodeSmuxOpen(4), encodeSmuxData(4, vlessRequest('gost.example', 443, enc.encode('gost'))));
  const response = await feedBytes(adapter, ingress, 1);
  assert.deepEqual(bytes(response.subarray(0, 4)), [1, 0, 0, 0]);
  assert.deepEqual(bytes(cat(...socket.writes)), bytes(enc.encode('gost')));
  socket.push(enc.encode('gost-response'));
  socket.end();
  await tick();
  const frames = decodeSmuxWire(cat(response.subarray(4), await adapter.drainOutput()), 1);
  assert.deepEqual(frames.map(frame => ({ command: frame.command, sid: frame.sid, data: bytes(frame.data) })), [
    { command: 2, sid: 4, data: [1, 0] },
    { command: 2, sid: 4, data: bytes(enc.encode('gost-response')) },
    { command: 1, sid: 4, data: [] },
  ]);
  assert.deepEqual(decodeGostResponse(response.subarray(0, 4)), { status: 0, features: new Uint8Array(), next: 4 });
});

test('legacy SS v2mux wrapper emits exact mux frames through the SS response codec', async () => {
  const socket = fakeSocket();
  const adapter = createLegacyV2MuxRelay({
    ss: { method: 'none' },
    parseVless: false,
    dial: async () => socket,
  });
  const target = encodeMuxNew(5, 'mux.example', 443);
  const marker = enc.encode('v1.mux.cool');
  const ingress = cat(Uint8Array.of(3, marker.length, ...marker, 0, 0), target, encodeMuxData(5, enc.encode('request')));
  const response = await adapter.feed(ingress);
  assert.deepEqual(bytes(cat(...socket.writes)), bytes(enc.encode('request')));
  assert.deepEqual(bytes(response), []);
  socket.push(enc.encode('response'));
  socket.end();
  await tick();
  const downstream = await adapter.drainOutput();
  const frames = new MuxDecoder().push(downstream);
  assert.deepEqual(frames.map(frame => ({ status: frame.status, id: frame.id, data: frame.data ? bytes(frame.data) : [] })), [
    { status: 2, id: 5, data: [bytes(enc.encode('response'))][0] },
    { status: 3, id: 5, data: [] },
  ]);
});

test('XUDP DNS relay enforces port 53, writes DNS-over-TCP, and emits address-bearing responses', async () => {
  const socket = fakeSocket();
  const calls = [];
  const adapter = createXudpDnsRelay({
    dnsConnector: async (host, port) => {
      calls.push([host, port]);
      return socket;
    },
  });
  await feedBytes(adapter, encodeXudp('dns.example', 53, enc.encode('query')), 1);
  assert.deepEqual(calls, [['dns.example', 53]]);
  assert.deepEqual(bytes(cat(...socket.writes)), [0, 5, ...bytes(enc.encode('query'))]);

  socket.push(Uint8Array.of(0, 4, ...enc.encode('resp')));
  socket.end();
  await tick();
  const response = await adapter.drainOutput();
  const decoded = new XudpDecoder().push(response);
  assert.deepEqual({ status: decoded.status, option: decoded.option, host: decoded.host, port: decoded.port, data: bytes(decoded.data) }, {
    status: 2, option: 1, host: 'dns.example', port: 53, data: bytes(enc.encode('resp')),
  });
});

test('XUDP DNS relay rejects a non-DNS destination before dialing', async () => {
  let dialed = false;
  const adapter = createXudpDnsRelay({ dnsConnector: async () => { dialed = true; return fakeSocket(); } });
  await assert.rejects(() => adapter.feed(encodeXudp('not-dns.example', 443, Uint8Array.of(1))), RelayProtocolError);
  assert.equal(dialed, false);
});

test('dispatcher factory exposes stateful adapter variants', () => {
  assert.equal(createMuxRelay('smux', { uuid, dial: async () => fakeSocket() }).constructor.name, 'VlessSmuxRelay');
  assert.equal(createMuxRelay('sing-mux', { uuid, dial: async () => fakeSocket() }).constructor.name, 'SingMuxRelay');
  assert.equal(createMuxRelay('gost', { uuid, dial: async () => fakeSocket() }).constructor.name, 'GostMuxRelay');
  assert.throws(() => createMuxRelay('unknown', { uuid, dial: async () => fakeSocket() }), /unsupported mux relay kind/i);
});

test('mux adapters reject data for an unopened stream with a protocol error', async () => {
  const adapter = createSmuxRelay({ uuid, dial: async () => fakeSocket() });
  await assert.rejects(() => adapter.feed(encodeSmuxData(99, Uint8Array.of(1))), RelayProtocolError);
});

void encodeMuxData;
void encodeMuxEnd;
void encodeSingMux;
void encodeSmuxData;
void encodeSmuxFin;
