import {test} from 'node:test';
import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
import {uuidBytes} from '../src/dial.mjs';
const mod=new URL('../src/production.mjs',import.meta.url);
const prod=existsSync(mod)?await import(mod):{};
const cfg={HOST:'live.example.org', LEGACY_VLESS_UUID:'15'.repeat(16),VLESS_UUID:'29'.repeat(16),WEB_PORTS:'80,443', WORKER_ALIAS:'live.example.workers.dev'};
const fake={status:101,webSocket:{},route:'legacy'};
const req=(p='/',host=cfg.HOST,upgrade=true)=>{const q=new Request('https://'+host+p,{headers:upgrade?{Upgrade:'websocket'}:{}});Object.defineProperty(q,'cf',{value:{colo:'SIN'}});return q};
const paths=['/1','/2','/3','/4','/5','/6'];
test('public root stays on the original colo DO, lite bypasses it, new paths use isolated keys',async()=>{
 assert.equal(typeof prod.entry,'function');const keys=[];const direct=[];
 const env={...cfg,RELAY:{idFromName(s){keys.push(s);return s},get(){return{fetch:()=>fake}}}};
 const fetch=(q,e=env)=>prod.entry(q,e,()=>assert.fail('unexpected connect'),(r)=>{direct.push(new URL(r.url).pathname);return fake});
 const root=await fetch(req('/',cfg.HOST,false));assert.equal(root.headers.get('x-graintcp'),null);assert.equal(await root.text(),'OK');assert.equal(keys.length,0);
 for(const path of ['/','/?ed=2048','/lite','/lite/'])assert.equal(await fetch(req(path)),fake);
 assert.deepEqual(keys,['colo:SIN','colo:SIN']);assert.deepEqual(direct,['/lite','/lite/']);
 for(const path of paths)assert.equal(await fetch(req(path)),fake);
 assert.ok(keys.slice(2).every(k=>k==='multi:v1:colo:SIN'));assert.equal(keys.length,paths.length+2);
 for(const path of ['/xudp','/mux','/smux','/singmux','/v2mux','/unknown','/tj','/vm','/ss','/ss2022','/tss','/gost'])assert.equal((await fetch(req(path))).status,404);
 assert.equal((await fetch(req('/','other.example.org'))).status,404);
 assert.equal((await fetch(req('/2',cfg.WORKER_ALIAS))).status,404);
 assert.equal(await fetch(req('/',cfg.WORKER_ALIAS)),fake);
});
test('legacy VLESS falls back on DO errors; protected protocol never downgrades',async()=>{
 assert.equal(typeof prod.entry,'function');
 for(const f of [()=>{throw Error('offline')},()=>({status:503})]){
  const env={...cfg,RELAY:{idFromName(k){return k},get(){return{fetch:f}}}};let n=0;
  const send=p=>prod.entry(req(p),env,null,()=>{n++;return fake});
  assert.equal(await send('/'),fake);assert.equal(n,1);assert.equal((await send('/1')).status,503);assert.equal(n,1);
 }
});
test('existing clients and issued VLESS credentials authenticate; others never pass',()=>{
 assert.equal(typeof prod.validHeader,'function');
 const header=(id,cmd=1)=>Uint8Array.of(0,...uuidBytes(id),0,cmd,1,187,2,3,97,98,99);
 for(const id of [cfg.VLESS_UUID,cfg.LEGACY_VLESS_UUID])assert.equal(prod.validHeader(header(id),cfg),true);
 assert.equal(prod.validHeader(header('a8'.repeat(16)),cfg),false);
 assert.equal(prod.validHeader(header(cfg.VLESS_UUID,3),cfg),false);
 assert.equal(prod.validHeader(header(cfg.VLESS_UUID),{}),false);
 assert.equal(prod.validHeader(new Uint8Array(),cfg),false);
});
test('new paths reject non-web or private destinations before even a fallback attempt',async()=>{
 assert.equal(typeof prod.objectHandler,'function');const calls=[];const handle=prod.objectHandler({...cfg,PROXYIP:'upstream.example.org:443'},v=>{calls.push(v);throw Error('no dial')});
 for(const path of ['/smux','/xudp','/ghost','/singmux'])assert.equal((await handle(req(path))).status,404);
 assert.deepEqual(calls,[]);
});
