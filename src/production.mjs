import {legacyWS, validHeader} from './stable-vless.mjs';
import {isWebSocket} from './http.mjs';
import {protocolForPath} from './ws-protocols.mjs';
import {insideObject} from './canary.mjs';
export {validHeader};
const deny=(status=404)=>new Response(null,{status,headers:{'Cache-Control':'no-store'}});
const validId=id=>typeof id==='string' && /^(?:[a-f0-9]{32}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})$/i.test(id);
const xh=/^\/xh(?:\/([A-Za-z0-9_-]{16,64})(?:\/(0|[1-9][0-9]{0,9}))?)?\/?$/;
function identify(req,env){
 const url=new URL(req.url),path=url.pathname;
 if(url.protocol!=='https:' || (url.hostname!==env.HOST && url.hostname!==env.WORKER_ALIAS))return null;
 if(!isWebSocket(req) && path==='/' && ['GET','HEAD'].includes(req.method))return {ready:true};
 if(isWebSocket(req) && req.method==='GET'){
  if(path==='/' || path==='/lite' || path==='/lite/')return {legacy:true,lite:path!=='/',ws:true};
  if(url.hostname!==env.HOST || !protocolForPath(path))return null;
  return {ws:true};
 }
 if(url.hostname!==env.HOST || isWebSocket(req))return null;
 if(path==='/gun/Tun') return req.method==='POST' && /^application\/grpc(?:$|[;+])/i.test(req.headers.get('Content-Type')||'')?{}:null;
 const m=xh.exec(path); if(!m)return null;
 if(req.method==='GET')return m[1] && m[2]===undefined?{sid:m[1]}:null;
 return (req.method==='POST'||(req.method==='PUT' && !m[1]))?{sid:m[1]}:null;
}
export async function entry(req,env,connect,direct=legacyWS){
 const mode=identify(req,env);
 if(!mode)return deny();
 if(!validId(env.VLESS_UUID))return deny(503);
 if(mode.ready)return new Response(req.method==='GET'?'OK':null,{headers:{'Content-Type':'text/plain; charset=utf-8','Cache-Control':'no-store'}});
 const fallback=()=>direct(req,env,req.fetcher?.connect ? req.fetcher : {connect});
 if(mode.lite)return fallback();
 const colo='colo:'+(req.cf?.colo||'x');
 const key=mode.legacy?colo:('multi:v1:'+(mode.sid?'xh:'+mode.sid:colo));
 try{
  const response=await env.RELAY.get(env.RELAY.idFromName(key)).fetch(req);
  if(!mode.legacy || response.status===101)return response;
 }catch{if(!mode.legacy)return deny(503);}
 return fallback();
}
export function objectHandler(env,connect){
 // Connector policy is enforced before both direct dial and any proxy fallback.
 const scoped={...env,TEST_HOST:env.HOST};
 const multi=insideObject(scoped,connect);
 return req=>{
  const mode=identify(req,env);
  if(!mode || mode.ready || !validId(env.VLESS_UUID))return deny();
  if(mode.legacy)return legacyWS(req,env,{connect});
  return multi(req);
 };
}
