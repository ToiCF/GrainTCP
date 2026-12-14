import assert from 'node:assert/strict';
import test from 'node:test';
import { createHttpCarrier } from '../src/http-relay.mjs';
import { route } from '../src/route.mjs';

const UUID = '01020304-0506-0708-090a-0b0c0d0e0f10';
const idBytes = Uint8Array.from({ length: 16 }, (_, index) => index + 1);
const text = new TextEncoder();

function vlessHeader({ id = idBytes, host = 'echo.test', port = 7, payload = [] } = {}) {
  const name = text.encode(host);
  return Uint8Array.from([1, ...id, 0, 1, port >>> 8, port & 255, 2, name.length, ...name, ...payload]);
}

function fakeSocket({ echo = true, closeAfterWrite = false } = {}) {
  let readableController;
  const writes = [];
  let closed = 0;
  let aborted = 0;
  const readable = new ReadableStream({
    start(controller) { readableController = controller; },
    cancel() { closed++; },
  });
  const writable = new WritableStream({
    write(chunk) {
      const copy = new Uint8Array(chunk);
      writes.push(copy);
      if (echo) queueMicrotask(() => readableController?.enqueue(copy));
    },
    abort() { aborted++; },
    close() { queueMicrotask(() => { try { readableController?.close(); } catch {} }); },
  });
  return {
    readable,
    writable,
    opened: Promise.resolve(),
    writes,
    get closed() { return closed; },
    get aborted() { return aborted; },
    close() { closed++; try { readableController?.close(); } catch {} },
    push(chunk) { readableController.enqueue(new Uint8Array(chunk)); },
    end() { readableController.close(); },
  };
}

function connectFor(socket) {
  const calls = [];
  const connect = options => { calls.push(options); return Promise.resolve(socket); };
  connect.calls = calls;
  return connect;
}

function carrier(socket, options = {}) {
  return createHttpCarrier({ uuid: UUID, connect: connectFor(socket), ...options });
}

async function bytes(response) {
  return [...new Uint8Array(await response.arrayBuffer())];
}

test('stream-one validates VLESS, dials, sends response header, and carries target echo', async () => {
  const socket = fakeSocket();
  const c = carrier(socket);
  const request = new Request('https://edge.invalid/xh', {
    method: 'POST',
    body: vlessHeader({ payload: [9, 8, 7] }),
    duplex: 'half',
  });

  const response = await c.fetch(request);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('content-type'), 'text/event-stream');
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(response.headers.get('x-accel-buffering'), 'no');
  assert.deepEqual(await bytes(response), [1, 0, 9, 8, 7]);
  assert.deepEqual([...socket.writes[0]], [9, 8, 7]);
});

test('stream-one rejects a bad UUID without dialing', async () => {
  const socket = fakeSocket();
  const connect = connectFor(socket);
  const c = createHttpCarrier({ uuid: UUID, connect });
  const bad = vlessHeader({ id: idBytes.map(byte => byte ^ 0xff) });
  const response = await c.fetch(new Request('https://edge.invalid/xh', {
    method: 'POST', body: bad, duplex: 'half',
  }));
  assert.equal(response.status, 401);
  assert.equal(connect.calls.length, 0);
});

test('PUT uses the same stream-one TCP data plane', async () => {
  const socket = fakeSocket();
  const response = await carrier(socket).fetch(new Request('https://edge.invalid/xh', {
    method: 'PUT', body: vlessHeader({ payload: [4, 5] }), duplex: 'half',
  }));
  assert.deepEqual(await bytes(response), [1, 0, 4, 5]);
});

test('stream-one returns a gateway error on a failed dial', async () => {
  const connect = () => ({ opened: Promise.reject(new Error('refused')), close() { this.closed = true; } });
  const response = await createHttpCarrier({ uuid: UUID, connect }).fetch(new Request('https://edge.invalid/xh', {
    method: 'POST', body: vlessHeader(), duplex: 'half',
  }));
  assert.equal(response.status, 502);
});

test('stream-one cancellation closes the target', async () => {
  const socket = fakeSocket({ echo: false });
  const body = new ReadableStream({ start(controller) { controller.enqueue(vlessHeader({ payload: [1] })); } });
  const response = await carrier(socket).fetch(new Request('https://edge.invalid/xh', {
    method: 'POST', body, duplex: 'half',
  }));
  const reader = response.body.getReader();
  assert.deepEqual(await reader.read(), { value: Uint8Array.of(1, 0), done: false });
  await reader.cancel('client disconnected');
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.ok(socket.closed > 0);
});

test('stream-one request abort closes the target socket', async () => {
  const socket = fakeSocket({ echo: false });
  const controller = new AbortController();
  const c = carrier(socket);
  const response = await c.fetch(new Request('https://edge.invalid/xh', {
    method: 'POST', body: vlessHeader({ payload: [2] }), duplex: 'half', signal: controller.signal,
  }));
  const reader = response.body.getReader();
  await reader.read();
  controller.abort();
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.ok(socket.closed > 0);
  await reader.cancel();
});

test('stream-up permits GET before POST and forwards target data', async () => {
  const socket = fakeSocket();
  const c = carrier(socket);
  const getResponse = await c.fetch(new Request('https://edge.invalid/xh/session-a?mode=stream-up'));
  const reader = getResponse.body.getReader();
  const pending = reader.read();
  const upload = await c.fetch(new Request('https://edge.invalid/xh/session-a?mode=stream-up', {
    method: 'POST', body: vlessHeader({ payload: [6, 7] }), duplex: 'half',
  }));
  assert.equal(upload.status, 200);
  assert.equal((await pending).value[0], 1);
  assert.deepEqual([...((await reader.read()).value)], [6, 7]);
  await reader.cancel();
});

test('packet-up reorders packets and ignores duplicates', async () => {
  const socket = fakeSocket({ echo: false });
  const c = carrier(socket, { maxPendingPackets: 4, maxPendingBytes: 64 });
  const first = await c.fetch(new Request('https://edge.invalid/xh/session-p/1?mode=packet-up', {
    method: 'POST', body: Uint8Array.of(2), duplex: 'half',
  }));
  assert.equal(first.status, 200);
  await c.fetch(new Request('https://edge.invalid/xh/session-p/0?mode=packet-up', {
    method: 'POST', body: vlessHeader({ payload: [1] }), duplex: 'half',
  }));
  await c.fetch(new Request('https://edge.invalid/xh/session-p/1?mode=packet-up', {
    method: 'POST', body: Uint8Array.of(99), duplex: 'half',
  }));
  assert.deepEqual(socket.writes.map(chunk => [...chunk]).flat(), [1, 2]);
});

test('packet-up GET exposes the same session download stream', async () => {
  const socket = fakeSocket();
  const c = carrier(socket);
  const getResponse = await c.fetch(new Request('https://edge.invalid/xh/session-get?mode=packet-up'));
  assert.equal(getResponse.status, 200);
  assert.equal(getResponse.headers.get('content-type'), 'application/octet-stream');
  const reader = getResponse.body.getReader();
  const upload = await c.fetch(new Request('https://edge.invalid/xh/session-get/0?mode=packet-up', {
    method: 'POST', body: vlessHeader({ payload: [3, 4] }), duplex: 'half',
  }));
  assert.equal(upload.status, 200);
  assert.deepEqual([...((await reader.read()).value)], [1, 0]);
  assert.deepEqual([...((await reader.read()).value)], [3, 4]);
  await reader.cancel();
});

test('route sends PUT and GET carriers through the HTTP handler', async () => {
  const calls = [];
  const relay = { idFromName: name => name, get: () => ({ fetch: request => { calls.push(request.method); return Promise.resolve(new Response('ok')); } }) };
  const env = { RELAY: relay };
  const direct = () => new Response('direct');
  assert.equal((await route(new Request('https://edge.invalid/xh', { method: 'PUT', body: vlessHeader(), duplex: 'half' }), env, direct, request => relay.get().fetch(request))).status, 200);
  assert.equal((await route(new Request('https://edge.invalid/xh/a?mode=stream-up'), env, direct, request => relay.get().fetch(request))).status, 200);
  assert.deepEqual(calls, ['PUT', 'GET']);
});

test('packet-up rejects excess pending packets', async () => {
  const socket = fakeSocket({ echo: false });
  const c = carrier(socket, { maxPendingPackets: 1 });
  await c.fetch(new Request('https://edge.invalid/xh/limited/2?mode=packet-up', {
    method: 'POST', body: Uint8Array.of(2), duplex: 'half',
  }));
  const over = await c.fetch(new Request('https://edge.invalid/xh/limited/3?mode=packet-up', {
    method: 'POST', body: Uint8Array.of(3), duplex: 'half',
  }));
  assert.equal(over.status, 413);
});

test('gun decodes fragmented input and encodes target output', async () => {
  const { encodeGun, GunDecoder } = await import('../src/frame/gun.mjs');
  const socket = fakeSocket();
  const c = carrier(socket);
  const input = encodeGun(vlessHeader({ payload: [8, 9] }));
  const body = new ReadableStream({
    start(controller) {
      controller.enqueue(input.subarray(0, 4));
      controller.enqueue(input.subarray(4));
      controller.close();
    },
  });
  const response = await c.fetch(new Request('https://edge.invalid/gun/Tun', {
    method: 'POST', body, duplex: 'half', headers: { 'content-type': 'application/grpc' },
  }));
  assert.equal(response.headers.get('content-type'), 'application/grpc');
  const reader = response.body.getReader();
  const one = await reader.read();
  const two = await reader.read();
  const decoder = new GunDecoder();
  assert.deepEqual(decoder.push(one.value).map(chunk => [...chunk]), [[1, 0]]);
  assert.deepEqual(decoder.push(two.value).map(chunk => [...chunk]), [[8, 9]]);
  await reader.cancel();
});
