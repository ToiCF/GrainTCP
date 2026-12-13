import assert from 'node:assert/strict';
import test from 'node:test';
import { XHTTP, appendPath, extractMeta, makePacketPath, xhttpHeaders } from '../src/xhttp.mjs';

test('xhttp path modes are deterministic', () => {
  assert.equal(appendPath('/xh/', 'abc'), '/xh/abc');
  assert.equal(makePacketPath('/xh', 'abc', 7), '/xh/abc/7');
  assert.deepEqual(extractMeta({ url: 'https://x/xh/abc/7', headers: { get: () => null } }, '/xh'), { session: 'abc', seq: '7' });
  assert.deepEqual(extractMeta({ url: 'https://x/xh?s=abc&q=7', headers: { get: () => null } }, '/xh', { sessionPlacement: 'query', seqPlacement: 'query', sessionKey: 's', seqKey: 'q' }), { session: 'abc', seq: '7' });
});

test('xhttp response headers distinguish stream and packet modes', () => {
  assert.equal(xhttpHeaders(XHTTP.STREAM_ONE)['Content-Type'], 'text/event-stream');
  assert.equal(xhttpHeaders(XHTTP.PACKET_UP)['Content-Type'], undefined);
  assert.equal(xhttpHeaders(XHTTP.STREAM_ONE)['Cache-Control'], 'no-store');
});
