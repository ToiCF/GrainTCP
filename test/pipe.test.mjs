import assert from 'node:assert/strict';
import test from 'node:test';
import { collect, makeBodyStream, makePipe } from '../src/pipe.mjs';

test('pipe carries chunks and closes', async () => {
  const body = makeBodyStream();
  const p = makePipe({ body: body.stream });
  const got = collect(p.readable);
  await p.send(Uint8Array.of(1, 2));
  await p.close();
  assert.deepEqual((await got).map(x => [...x]), [[1, 2]]);
});

test('body fixture can enqueue and close', async () => {
  const b = makeBodyStream(); b.push(Uint8Array.of(3)); b.close();
  const r = b.stream.getReader(); assert.deepEqual(await r.read(), { done: false, value: Uint8Array.of(3) }); assert.equal((await r.read()).done, true);
});
