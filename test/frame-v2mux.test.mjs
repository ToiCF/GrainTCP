import assert from 'node:assert/strict';
import test from 'node:test';
import {
  MuxDecoder,
  encodeMuxData,
  encodeMuxEnd,
  encodeMuxNew,
  encodeMuxPacket,
} from '../src/frame/v2mux.mjs';

const bytes = value => [...value];

test('v2ray mux.cool New metadata is big-endian and domain has no length byte', () => {
  const frame = encodeMuxNew(0x1234, 'example.com', 443);
  assert.deepEqual(bytes(frame), [
    0, 19, 0x12, 0x34, 1, 0, 1, 1, 0xbb, 2,
    0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
  ]);
  const decoded = new MuxDecoder().push(frame)[0];
  assert.deepEqual(decoded, {
    id: 0x1234, status: 1, option: 0, network: 'tcp', host: 'example.com', port: 443,
  });
});

test('v2ray mux.cool New metadata supports IPv4, IPv6, and UDP network types', () => {
  assert.deepEqual(new MuxDecoder().push(encodeMuxNew(1, '192.0.2.1', 53, true))[0], {
    id: 1, status: 1, option: 0, network: 'udp', host: '192.0.2.1', port: 53,
  });
  assert.deepEqual(new MuxDecoder().push(encodeMuxNew(1, '2001:db8::1', 443))[0], {
    id: 1, status: 1, option: 0, network: 'tcp', host: '2001:db8:0:0:0:0:0:1', port: 443,
  });
});

test('v2ray mux.cool data and end frames use the four-byte metadata length', () => {
  assert.deepEqual(bytes(encodeMuxData(0x1234, Uint8Array.of(4, 5))), [
    0, 4, 0x12, 0x34, 2, 1, 0, 2, 4, 5,
  ]);
  assert.deepEqual(bytes(encodeMuxEnd(0x1234)), [0, 4, 0x12, 0x34, 3, 0]);

  const decoder = new MuxDecoder();
  const split = encodeMuxData(0x1234, Uint8Array.of(4));
  assert.deepEqual(decoder.push(split.subarray(0, 7)), []);
  assert.deepEqual(decoder.push(split.subarray(7)), [{
    id: 0x1234, status: 2, option: 1, data: Uint8Array.of(4),
  }]);
  assert.deepEqual(decoder.push(encodeMuxEnd(0x1234)), [{ id: 0x1234, status: 3, option: 0 }]);
});

test('v2ray mux.cool UDP data frame carries network and address metadata', () => {
  const frame = encodeMuxPacket(7, '1.2.3.4', 53, Uint8Array.of(9));
  assert.deepEqual(new MuxDecoder().push(frame), [{
    id: 7, status: 2, option: 1, network: 'udp', host: '1.2.3.4', port: 53, data: Uint8Array.of(9),
  }]);
});

test('v2ray mux.cool skips keepalive and handles fragmented concatenated frames', () => {
  const keepalive = Uint8Array.of(0, 4, 0, 1, 4, 0);
  const data = encodeMuxData(1, Uint8Array.of(7, 8));
  const decoder = new MuxDecoder();
  const joined = Uint8Array.from([...keepalive, ...data, ...encodeMuxEnd(1)]);
  const out = decoder.push(joined);
  assert.equal(out.length, 2);
  assert.deepEqual(out[0], { id: 1, status: 2, option: 1, data: Uint8Array.of(7, 8) });
  assert.deepEqual(out[1], { id: 1, status: 3, option: 0 });
});

test('v2ray mux.cool rejects truncation, malformed metadata, and oversized declarations', () => {
  const frame = encodeMuxNew(1, 'dns.google', 53, true);
  for (let i = 0; i < frame.length; i++) assert.deepEqual(new MuxDecoder().push(frame.subarray(0, i)), [], `prefix ${i}`);
  assert.throws(() => new MuxDecoder({ maxMetadataLength: 8 }).push(Uint8Array.of(0, 9, 0, 1, 1, 0, 1, 1, 0, 53, 1, 1, 1, 1, 1)), /metadata|large|length/i);
  assert.throws(() => new MuxDecoder().push(Uint8Array.of(0, 4, 0, 1, 1, 0)), /metadata|address|network|length/i);
  assert.throws(() => encodeMuxData(1, new Uint8Array(65536)), /large|length/i);
});
