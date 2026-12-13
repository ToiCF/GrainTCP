import assert from 'node:assert/strict';
import test from 'node:test';
import {
  SmuxDecoder,
  encodeSmux,
  encodeSmuxData,
  encodeSmuxDataFrames,
  encodeSmuxFin,
  encodeSmuxOpen,
  encodeSmuxUpdate,
} from '../src/frame/smux.mjs';

const bytes = value => [...value];

test('smux v1 frame header is version/cmd/LE length/LE stream id', () => {
  assert.deepEqual(bytes(encodeSmux(1, 2, 0x12345678, Uint8Array.of(8, 9))), [
    1, 2, 2, 0, 0x78, 0x56, 0x34, 0x12, 8, 9,
  ]);
  const decoder = new SmuxDecoder();
  assert.deepEqual(decoder.push(encodeSmuxOpen(0x12345678)), [{ version: 1, command: 0, sid: 0x12345678, data: new Uint8Array() }]);
  assert.deepEqual(decoder.push(encodeSmuxData(0x12345678, Uint8Array.of(8, 9))), [{ version: 1, command: 2, sid: 0x12345678, data: Uint8Array.of(8, 9) }]);
  assert.deepEqual(decoder.push(encodeSmuxFin(0x12345678)), [{ version: 1, command: 1, sid: 0x12345678, data: new Uint8Array() }]);
});

test('smux decoder handles split and concatenated frames without losing state', () => {
  const data = encodeSmuxData(3, Uint8Array.of(1, 2, 3));
  const decoder = new SmuxDecoder();
  assert.deepEqual(decoder.push(data.subarray(0, 5)), []);
  assert.deepEqual(decoder.push(Uint8Array.from([...data.subarray(5), ...encodeSmuxFin(3)])), [
    { version: 1, command: 2, sid: 3, data: Uint8Array.of(1, 2, 3) },
    { version: 1, command: 1, sid: 3, data: new Uint8Array() },
  ]);
});

test('smux splits payloads at the protocol maximum and rejects oversized input', () => {
  const payload = new Uint8Array(65536).fill(7);
  assert.throws(() => encodeSmuxData(1, payload), /large|length/i);
  const frames = encodeSmuxDataFrames(1, payload);
  assert.equal(frames.length, 2);
  assert.equal(new SmuxDecoder().push(Uint8Array.from([...frames[0], ...frames[1]])).reduce((n, f) => n + f.data.length, 0), payload.length);
  assert.throws(() => new SmuxDecoder({ maxFrameLength: 1 }).push(Uint8Array.of(1, 2, 2, 0, 1, 0, 0, 0)), /large|length/i);
});

test('smux rejects truncated, wrong-version, and unknown-command frames', () => {
  const frame = encodeSmuxData(1, Uint8Array.of(1));
  for (let i = 0; i < frame.length; i++) assert.deepEqual(new SmuxDecoder().push(frame.subarray(0, i)), [], `prefix ${i}`);
  assert.throws(() => new SmuxDecoder({ version: 1 }).push(Uint8Array.of(2, 0, 0, 0, 1, 0, 0, 0)), /version/i);
  assert.throws(() => new SmuxDecoder().push(Uint8Array.of(1, 9, 0, 0, 1, 0, 0, 0)), /command|protocol/i);
});

test('smux v2 update frame carries little-endian consumed and window counters', () => {
  const frame = encodeSmuxUpdate(0x10203040, 0x11223344, 0x55667788);
  assert.deepEqual([...frame], [2, 4, 8, 0, 0x40, 0x30, 0x20, 0x10, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55]);
  assert.deepEqual(new SmuxDecoder({ version: 2 }).push(frame), [{
    version: 2, command: 4, sid: 0x10203040, consumed: 0x11223344, window: 0x55667788, data: Uint8Array.from([0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55]),
  }]);
});
