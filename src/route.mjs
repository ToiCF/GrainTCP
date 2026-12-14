import { isWebSocket, readyResponse } from './http.mjs';
import { http } from './http-relay.mjs';
import { createProtocol } from './protocol-registry.mjs';

export function route(req, env = {}, direct, httpHandler = http) {
  if (isWebSocket(req)) {
    const pathname = new URL(req.url).pathname;
    if (!env.RELAY || /^\/lite\/?$/.test(pathname)) return direct(req, env);
    return viaDO(req, env, direct);
  }
  if (req.method === 'POST' || req.method === 'PUT' || req.method === 'GET') {
    const path = new URL(req.url).pathname;
    if (path.startsWith('/xh') || path.endsWith('/Tun')) return viaDOHttp(req, env, httpHandler);
  }
  return readyResponse();
}

export async function viaDOHttp(req, env, fallback) {
  try {
    if (env.RELAY) {
      const res = await env.RELAY.get(env.RELAY.idFromName(`http:${req.cf?.colo || 'x'}`)).fetch(req);
      if (res && res.status < 500) return res;
    }
  } catch {}
  return fallback(req, env);
}

export async function viaDO(req, env, direct) {
  try {
    const res = await env.RELAY.get(env.RELAY.idFromName(`colo:${req.cf?.colo || 'x'}`)).fetch(req);
    if (res?.status === 101) return res;
  } catch {}
  return direct(req, env);
}
