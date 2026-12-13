import assert from 'node:assert/strict';
import test from 'node:test';
import { MuxDecoder, encodeMuxData, encodeMuxEnd, encodeMuxNew } from '../src/frame/v2mux.mjs';

test('v2 mux decodes new/data/end frames', () => {
  const d = new MuxDecoder();
  const b = encodeMuxNew(1);
  assert.equal(d.push(b)[0].status, 1);
  assert.deepEqual([...d.push(encodeMuxData(1, Uint8Array.of(4, 5)))[0].data], [4, 5]);
  assert.equal(d.push(encodeMuxEnd(1))[0].status, 3);
});

test('v2 mux waits for split frame', () => {
  const d = new MuxDecoder(), b = encodeMuxData(1, Uint8Array.of(1));
  assert.deepEqual(d.push(b.subarray(0, 2)), []); assert.equal(d.push(b.subarray(2))[0].id, 1);
});
