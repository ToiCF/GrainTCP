import assert from 'node:assert/strict';
import test from 'node:test';
import { isWebSocket } from '../src/http.mjs';

test('isWebSocket handles case insensitive Upgrade header', () => {
  assert.equal(isWebSocket({ headers: { get: () => 'WebSocket' } }), true);
  assert.equal(isWebSocket({ headers: { get: () => 'h2c' } }), false);
});
