import assert from 'node:assert/strict';
import test from 'node:test';
import { encodeSingMux, SingMuxDecoder } from '../src/frame/singmux.mjs';

test('sing mux parses v1 with optional padding', () => {
  const b = encodeSingMux({ protocol: 0, padding: true, payload: Uint8Array.of(1, 2) });
  const x = new SingMuxDecoder().push(b); assert.equal(x.version, 1); assert.equal(x.protocol, 0); assert.equal(x.padding, true); assert.deepEqual([...x.payload], [1, 2]);
});

test('sing mux waits for incomplete padding', () => { const d = new SingMuxDecoder(); assert.equal(d.push(Uint8Array.of(1, 0, 1, 1)), null); });
