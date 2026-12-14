import { connect as sockConnect } from 'cloudflare:sockets';
import { route } from './src/route.mjs';
import { http, isCarrierRequest } from './src/http-relay.mjs';
import { ws } from './src/relay.mjs';

const CFG = {
  id: '2523c510-9ff0-415b-9582-93949bfae7e3',
  chunk: 64 * 1024, dnPack: 32 * 1024, dnTail: 512, dnDirect: 8 * 1024,
  dnHigh: 2 * 1024 * 1024, dnLow: 512 * 1024, upPack: 20 * 1024, maxED: 8 * 1024, concur: 4, tls: 1
};

export class GrainRelay {
  constructor(state, env) { this.env = env; }
  fetch(req) {
    if (!req.headers.get('Upgrade') && isCarrierRequest(req)) return http(req, this.env, { connect: sockConnect });
    return ws(req, this.env, { connect: sockConnect });
  }
}

export default { fetch: (req, env) => {
  const makeDirect = (r, e) => ws(r, e, { connect: sockConnect });
  return route(req, env, makeDirect, (r, e) => http(r, e, { connect: sockConnect }));
} };
export { CFG };
