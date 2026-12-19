// Authenticated GrainTCP ingress for the existing demo Worker. No mount prefix.
import { isWebSocket } from './http.mjs';
import { ws } from './relay.mjs';
import { createHttpCarrier } from './http-relay.mjs';
import { protocolForPath } from './ws-protocols.mjs';

const testHosts = new Set(['checkip.amazonaws.com', 'www.gnu.org', 'www.debian.org']);
const xhttp = /^\/xh(?:\/([a-zA-Z0-9_-]{16,64})(?:\/(0|[1-9][0-9]{0,9}))?)?\/?$/;
const deny = (status=404) => new Response(null, {status, headers:{'Cache-Control':'no-store'}});
function publicSite(host, own) {
  if (typeof host !== 'string' || host.length > 253 || !/^[a-z0-9.-]+$/i.test(host)) return false;
  const h=host.toLowerCase();
  if (h===own || h.endsWith('.'+own) || /(^|\.)(?:internal|intranet|arpa|local|localhost|invalid|onion|test|lan|home|localdomain)$/.test(h)) return false;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) {
    const [a,b,c,d]=h.split('.').map(Number);
    if ([a,b,c,d].join('.')!==h || [a,b,c,d].some(x=>x>255)) return false;
    return !(a===0 || a===10 || a===127 || a>=224 || (a===100 && b>=64 && b<=127) || (a===169 && b===254) || (a===172 && b>=16 && b<=31) || (a===192 && (b===168 || b===0 || b===88 && c===99)) || (a===198 && (b===18 || b===19 || b===51 && c===100)) || (a===203 && b===0 && c===113));
  }
  return /\.[a-z]{2,63}$/.test(h) && h.split('.').every(l=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l));
}
export function limitConnector(connect,env={}) {
  return ({hostname,port}) => {
    const ok = env.WEB_PORTS === '80,443'
      ? (port===80 || port===443) && publicSite(hostname,env.TEST_HOST) && hostname.toLowerCase()!==env.WORKER_ALIAS
      : port===443 && testHosts.has(hostname);
    if (!ok) throw Object.assign(new Error('destination not allowed'), {code:'DESTINATION_DENIED'});
    return connect({hostname,port});
  };
}
function classify(req,path) {
  if (isWebSocket(req)) return req.method==='GET' && protocolForPath(path) ? {ws:true} : null;
  if (path==='/gun/Tun') return req.method==='POST' && /^application\/grpc(?:$|[;+])/i.test(req.headers.get('Content-Type')||'') ? {} : null;
  const m=xhttp.exec(path);
  if (!m) return null;
  if (req.method==='GET') return m[1] && m[2]===undefined ? {sid:m[1]} : null;
  if (req.method!=='POST' && !(req.method==='PUT' && !m[1])) return null;
  return {sid:m[1]};
}
function valid(env) {
  return !!env.VLESS_UUID && /^[a-f\d]{8}(?:-?[a-f\d]{4}){3}-?[a-f\d]{12}$/i.test(env.VLESS_UUID);
}
export async function canary(req,env,connect) {
  const url = new URL(req.url);
  if (url.protocol!=='https:' || url.hostname!==env.TEST_HOST) return deny();
  const path=url.pathname;
  if (!valid(env)) return deny(503);
  if (path==='/' && !isWebSocket(req) && ['GET','HEAD'].includes(req.method)) {
    return new Response(req.method==='GET'?'OK':null,{headers:{'Cache-Control':'no-store','Content-Type':'text/plain; charset=utf-8'}});
  }
  const mode=classify(req,path);
  if (!mode) return deny();
  if (mode.ws && /^\/lite\/?$/.test(path)) return ws(req,env,{connect:limitConnector(connect,env)});
  const relay=env.SESSIONS || env.RELAY;
  if (!relay) return deny(503);
  // The colon-delimited keyspace is distinct from legacy signed session tokens.
  const key='grain:v1:'+(mode.sid?'xh:'+mode.sid:'colo:'+(req.cf?.colo||'x'));
  try { return await relay.get(relay.idFromName(key)).fetch(req); }
  catch { return deny(503); } // Do not re-submit consumed requests.
}
export function insideObject(env,connect) {
  if (!valid(env)) return () => deny(503);
  const safe=limitConnector(connect,env);
  const carrier=createHttpCarrier({uuid:env.VLESS_UUID,connect:safe,maxHeaderBytes:4096,maxPendingBytes:1048576,maxPendingPackets:16,maxSequenceGap:32});
  return req => {
    const url=new URL(req.url);
    if (url.hostname!==env.TEST_HOST || url.protocol!=='https:') return deny();
    const mode=classify(req,url.pathname);
    if (!mode) return deny();
    if (mode.ws) return ws(req,env,{connect:safe});
    if (req.headers.has('x-xhttp-mode') || req.headers.has('x-http-mode') || url.searchParams.has('mode')) return deny(400);
    return carrier.fetch(req);
  };
}
