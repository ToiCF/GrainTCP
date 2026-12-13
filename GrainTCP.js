import { connect as sockConnect } from 'cloudflare:sockets';
import { route } from './src/route.mjs';

const CFG = {
  id: '2523c510-9ff0-415b-9582-93949bfae7e3',
  chunk: 64 * 1024, dnPack: 32 * 1024, dnTail: 512, dnDirect: 8 * 1024,
  dnHigh: 2 * 1024 * 1024, dnLow: 512 * 1024, upPack: 20 * 1024, maxED: 8 * 1024, concur: 4, tls: 1
};

export class GrainRelay {
  constructor(state, env) { this.env = env; }
  fetch(req) { return relayWebSocket(req, this.env, { connect: sockConnect }); }
}

// The protocol implementation is intentionally isolated from the existing relay path.
// T2 integration wires this function to the tested transport/protocol modules.
async function relayWebSocket(req, env, out) {
  const { ws } = await import('./src/relay.mjs');
  return ws(req, env, out);
}

export default { fetch: (req, env) => {
  const makeDirect = (r, e) => relayWebSocket(r, e, { connect: sockConnect });
  return route(req, env, makeDirect);
} };
export { CFG, relayWebSocket };
