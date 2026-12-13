import assert from 'node:assert/strict';
import test from 'node:test';
import { http } from '../src/http-relay.mjs';

test('xhttp stream-one responds with streaming event body', async () => {
  const body = new ReadableStream({ start(c) { c.enqueue(Uint8Array.of(1, 2)); c.close(); } });
  const r = await http(new Request('https://x/xh', { method: 'POST', body, duplex: 'half' }));
  assert.equal(r.status, 200); assert.equal(r.headers.get('content-type'), 'text/event-stream'); assert.deepEqual([...new Uint8Array(await r.arrayBuffer())], [1, 2]);
});

test('grpc path returns grpc content type', async () => { const r = await http(new Request('https://x/gun/Tun', { method: 'POST' })); assert.equal(r.headers.get('content-type'), 'application/grpc'); });
