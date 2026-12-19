import { connect } from 'cloudflare:sockets';
import { entry, objectHandler } from './src/production.mjs';

// Keep the production SQLite class/namespace and the existing colo object names.
export class GrainRelay {
  constructor(state,env) { this.handle = objectHandler(env,connect); }
  fetch(req) { return this.handle(req); }
}
export default {fetch(req,env){ return entry(req,env,connect); }};
