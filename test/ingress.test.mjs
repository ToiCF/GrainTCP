import {test} from 'node:test';
import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
const src=new URL('../src/canary.mjs',import.meta.url);
const api=existsSync(src)?await import(src):{};
const base='https://sandbox.invalid/';
const env={TEST_HOST:'sandbox.invalid',VLESS_UUID:'11'.repeat(16)};
const send=async (url,params={},e=env)=>api.canary(new Request(url,params),e,()=>{throw new Error('unexpected dial')});
test('GrainTCP replaces the demo at the root; other hosts, cleartext and naked mux are denied',async()=>{
 assert.equal(typeof api.canary,'function');
 assert.equal(await (await send(base)).text(),'OK');
 for (const u of [base.replace('https:','http:'),base.replace('sandbox','other'),base+'grain/',base+'smux',base+'xudp',base+'singmux',base+'v2mux',base+'gost-mux',base+'xhbad']) assert.ok((await send(u,{headers:{Upgrade:'websocket'}})).status>=400,u);
 assert.ok((await send(base,{headers:{Upgrade:'websocket'}},{TEST_HOST:'sandbox.invalid'})).status>=400);
});
test('shared XHTTP session is pinned by id and never replays the body on failure',async()=>{
 assert.equal(typeof api.canary,'function');
 const names=[];const received=[];const id='0123456789abcdef0123456789abcdef';
 const e={...env,RELAY:{idFromName(s){names.push(s);return s},get(){return {async fetch(q){received.push(new URL(q.url).pathname);if(q.method==='POST')await q.arrayBuffer();return new Response('upstream failure',{status:502})}}}}};
 for(const s of ['xh/'+id,'xh/'+id+'/0'])assert.equal((await send(base+s,s.endsWith('/0')?{method:'POST',body:'test'}:{},e)).status,502);
 assert.deepEqual(names,['grain:v1:xh:'+id,'grain:v1:xh:'+id]);assert.deepEqual(received,['/xh/'+id,'/xh/'+id+'/0']);
});
test('socket boundary uses only fixed test destinations and ports',()=>{
 assert.equal(typeof api.limitConnector,'function');
 const log=[];const c=api.limitConnector(x=>log.push(x));
 for(const hostname of ['localhost','127.0.0.1','www.gnu.org.invalid','test.juv.me','::1','169.254.169.254'])assert.throws(()=>c({hostname,port:443}));
 assert.throws(()=>c({hostname:'www.gnu.org',port:22}));
 c({hostname:'www.gnu.org',port:443});assert.deepEqual(log,[{hostname:'www.gnu.org',port:443}]);
});
