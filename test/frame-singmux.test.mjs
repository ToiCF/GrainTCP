import assert from 'node:assert/strict';
import test from 'node:test';
import {
  SingMuxDecoder,
  decodeSingMuxStreamRequest,
  decodeSingMuxStreamResponse,
  encodeSingMux,
  encodeSingMuxStreamRequest,
  encodeSingMuxStreamResponse,
} from '../src/frame/singmux.mjs';

const bytes = value => [...value];

test('sing-mux v1 header carries padding flag, big-endian padding length, and padding bytes', () => {
  const frame = encodeSingMux({
    version: 1,
    protocol: 0,
    paddingBytes: Uint8Array.of(0xaa, 0xbb, 0xcc),
    payload: Uint8Array.of(1, 2),
  });
  assert.deepEqual(bytes(frame), [1, 0, 1, 0, 3, 0xaa, 0xbb, 0xcc, 1, 2]);
  const decoder = new SingMuxDecoder();
  assert.equal(decoder.push(frame.subarray(0, 4)), null);
  assert.deepEqual(decoder.push(frame.subarray(4)), {
    version: 1, protocol: 0, padding: true, payload: Uint8Array.of(1, 2),
  });
  assert.deepEqual(decoder.push(Uint8Array.of(3, 4)), {
    version: 1, protocol: 0, padding: true, payload: Uint8Array.of(3, 4),
  });
});

test('sing-mux v0 has no padding field and stream request uses SOCKS address order', () => {
  assert.deepEqual(bytes(encodeSingMux({ version: 0, protocol: 2 })), [0, 2]);
  const request = encodeSingMuxStreamRequest({ network: 'tcp', host: 'dns', port: 53 });
  assert.deepEqual(bytes(request), [0, 0, 3, 3, 100, 110, 115, 0, 53]);
  assert.deepEqual(decodeSingMuxStreamRequest(request), {
    flags: 0, network: 'tcp', packetAddr: false, host: 'dns', port: 53, next: request.length,
  });
});

test('sing-mux UDP packet-address request and stream response are exact', () => {
  const request = encodeSingMuxStreamRequest({ network: 'udp', packetAddr: true, host: '1.2.3.4', port: 9999 });
  assert.deepEqual(bytes(request), [0, 3, 1, 1, 2, 3, 4, 0x27, 0x0f]);
  assert.deepEqual(decodeSingMuxStreamRequest(request), {
    flags: 3, network: 'udp', packetAddr: true, host: '1.2.3.4', port: 9999, next: request.length,
  });
  const response = encodeSingMuxStreamResponse(1, 'bad');
  assert.deepEqual(bytes(response), [1, 3, 0x62, 0x61, 0x64]);
  assert.deepEqual(decodeSingMuxStreamResponse(response), { status: 1, message: 'bad', next: 5 });
});

test('sing-mux address serializer supports IPv6 and rejects unsupported response status', () => {
  const request = encodeSingMuxStreamRequest({ network: 'tcp', host: '2001:db8::1', port: 443 });
  assert.equal(decodeSingMuxStreamRequest(request).host, '2001:db8:0:0:0:0:0:1');
  assert.throws(() => encodeSingMuxStreamResponse(2), /status/i);
});

test('sing-mux stream codecs return incomplete for truncation and reject malicious lengths', () => {
  const request = encodeSingMuxStreamRequest({ network: 'tcp', host: 'example.com', port: 443 });
  for (let i = 0; i < request.length; i++) assert.equal(decodeSingMuxStreamRequest(request.subarray(0, i)), null, `request prefix ${i}`);
  const response = encodeSingMuxStreamResponse(1, 'bad');
  for (let i = 0; i < response.length; i++) assert.equal(decodeSingMuxStreamResponse(response.subarray(0, i)), null, `response prefix ${i}`);
  assert.throws(() => new SingMuxDecoder({ maxPaddingLength: 8 }).push(Uint8Array.of(1, 0, 1, 0xff, 0xff)), /padding|large|length/i);
  assert.equal(decodeSingMuxStreamResponse(Uint8Array.of(1, 0x80)), null);
  assert.throws(() => decodeSingMuxStreamResponse(Uint8Array.of(1, ...new Uint8Array(8).fill(0x80))), /varint|length/i);
  assert.throws(() => encodeSingMux({ version: 0, protocol: 0, padding: true }), /padding|version/i);
});
