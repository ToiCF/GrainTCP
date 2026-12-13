import { isWebSocket, readyResponse } from './http.mjs';

export function route(req, env = {}, direct) {
  if (!isWebSocket(req)) return readyResponse();
  const pathname = new URL(req.url).pathname;
  if (!env.RELAY || /^\/lite\/?$/.test(pathname)) return direct(req, env);
  return viaDO(req, env, direct);
}

export async function viaDO(req, env, direct) {
  try {
    const res = await env.RELAY.get(env.RELAY.idFromName(`colo:${req.cf?.colo || 'x'}`)).fetch(req);
    if (res?.status === 101) return res;
  } catch {}
  return direct(req, env);
}
