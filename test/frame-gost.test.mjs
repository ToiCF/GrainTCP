import assert from 'node:assert/strict';
import test from 'node:test';
import {
  GostDecoder,
  decodeGostRequest,
  decodeGostResponse,
  encodeGostRequest,
  encodeGostResponse,
} from '../src/frame/gost.mjs';

const bytes = value => [...value];

const gostRequest = encodeGostRequest({
  username: 'u',
  password: 'p',
  host: 'example.com',
  port: 443,
});

// 01 01 001e, then auth(01/0004), addr(02/000f), network(04/0002).
test('GOST request uses big-endian feature lengths and address fields', () => {
  assert.deepEqual(bytes(gostRequest), [
    0x01, 0x01, 0x00, 0x1e,
    0x01, 0x00, 0x04, 0x01, 0x75, 0x01, 0x70,
    0x02, 0x00, 0x0f, 0x03, 0x0b,
    0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    0x01, 0xbb,
    0x04, 0x00, 0x02, 0x00, 0x00,
  ]);
  assert.deepEqual(decodeGostRequest(gostRequest), {
    username: 'u', password: 'p', host: 'example.com', port: 443, udp: false, next: gostRequest.length,
  });
});

test('GOST supports UDP and IPv4 requests and response status', () => {
  const request = encodeGostRequest({ host: '192.0.2.1', port: 53, udp: true });
  assert.deepEqual(bytes(request), [
    1, 0x81, 0, 15,
    2, 0, 7, 1, 192, 0, 2, 1, 0, 53,
    4, 0, 2, 0, 1,
  ]);
  assert.deepEqual(decodeGostRequest(request), {
    username: '', password: '', host: '192.0.2.1', port: 53, udp: true, next: request.length,
  });

  const response = encodeGostResponse(5);
  assert.deepEqual(bytes(response), [1, 5, 0, 0]);
  assert.deepEqual(decodeGostResponse(response), { status: 5, features: new Uint8Array(), next: 4 });
});

test('GOST decoders preserve TCP fragmentation and multiple frames', () => {
  const decoder = new GostDecoder({ kind: 'request' });
  assert.deepEqual(decoder.push(gostRequest.subarray(0, 2)), []);
  assert.deepEqual(decoder.push(gostRequest.subarray(2, 17)), []);
  assert.deepEqual(decoder.push(Uint8Array.from([...gostRequest.subarray(17), ...gostRequest, ...gostRequest.subarray(0, 17)])), [
    { username: 'u', password: 'p', host: 'example.com', port: 443, udp: false, next: gostRequest.length },
    { username: 'u', password: 'p', host: 'example.com', port: 443, udp: false, next: gostRequest.length },
  ]);
});

test('GOST returns incomplete for every truncated request and response', () => {
  for (let i = 0; i < gostRequest.length; i++) assert.equal(decodeGostRequest(gostRequest.subarray(0, i)), null, `request prefix ${i}`);
  const response = encodeGostResponse(0);
  for (let i = 0; i < response.length; i++) assert.equal(decodeGostResponse(response.subarray(0, i)), null, `response prefix ${i}`);
});

test('GOST rejects command/network mismatches and malformed response lengths', () => {
  const tcpWithUdpNetwork = encodeGostRequest({ host: 'example.com', port: 443, udp: false }).slice();
  tcpWithUdpNetwork[tcpWithUdpNetwork.length - 1] = 1;
  assert.throws(() => decodeGostRequest(tcpWithUdpNetwork), /mismatch|network/i);
  assert.equal(decodeGostResponse(Uint8Array.of(1, 0, 0, 4, 1)), null);
});

test('GOST rejects malformed features, invalid addresses, and configured oversized declarations', () => {
  assert.throws(() => decodeGostRequest(Uint8Array.from([1, 1, 0, 3, 1, 0, 2])), /feature|short|length/i);
  assert.throws(() => decodeGostRequest(Uint8Array.from([1, 1, 0, 8, 2, 0, 5, 1, 1, 2, 3, 4])), /address|short|length/i);
  assert.throws(() => new GostDecoder({ kind: 'request', maxFrameLength: 32 }).push(Uint8Array.from([1, 1, 0xff, 0xff])), /large|length/i);
  assert.throws(() => encodeGostRequest({ username: 'x'.repeat(256), host: 'example.com', port: 1 }), /length/i);
  assert.throws(() => encodeGostRequest({ host: 'example.com', port: 65536 }), /port/i);
});
