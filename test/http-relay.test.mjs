import assert from 'node:assert/strict';
import test from 'node:test';
import { http } from '../src/http-relay.mjs';

test('xhttp stream-one responds with streaming event body', async () => {
  const socket = {
    opened: Promise.resolve(),
    readable: new ReadableStream({ start(controller) { controller.close(); } }),
    writable: new WritableStream(),
    close() {},
  };
  const body = new Uint8Array([1, ...Uint8Array.from({ length: 16 }, (_, index) => index + 1), 0, 1, 0, 7, 2, 4, ...new TextEncoder().encode('echo')]);
  const r = await http(new Request('https://x/xh', { method: 'POST', body, duplex: 'half' }), {
    UUID: '01020304-0506-0708-090a-0b0c0d0e0f10',
    connect: () => socket,
  });
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('content-type'), 'text/event-stream');
  assert.deepEqual([...new Uint8Array(await r.arrayBuffer())], [1, 0]);
});

test('grpc path returns grpc content type', async () => {
  const r = await http(new Request('https://x/gun/Tun', { method: 'POST' }), {
    UUID: '01020304-0506-0708-090a-0b0c0d0e0f10',
    connect: () => ({ opened: Promise.reject(new Error('unused')) }),
  });
  assert.equal(r.headers.get('content-type'), 'application/grpc');
});
