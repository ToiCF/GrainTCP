import assert from 'node:assert/strict';
import test from 'node:test';
import {createWsDispatcher} from '../src/relay.mjs';
import {createHttpCarrier} from '../src/http-relay.mjs';
import {canary,insideObject,limitConnector} from '../src/canary.mjs';
import {encodeGun} from '../src/frame/gun.mjs';
import {encodeGostRequest} from '../src/frame/gost.mjs';
import {buildTrojanHeader} from '../src/proto/trojan.mjs';
const id=new Uint8Array(16).fill(77), hex=Buffer.from(id).toString('hex');
const host='www.debian.org';
const wrong=Uint8Array.of(0,...new Uint8Array(16),0,1,1,187,2,host.length,...new TextEncoder().encode(host));
const cfg={VLESS_UUID:hex,VMESS_UUID:hex,TROJAN_PASSWORD:'fixture',GOST_USER:'fixture',GOST_PASS:'fixture',SS_METHOD:'aes-128-gcm',SS_PASSWORD:'fixture',SS2022_METHOD:'2022-blake3-aes-128-gcm',SS2022_PASSWORD:Buffer.from(id).toString('base64'),TROJAN_SS_PASSWORD:'fixture',TEST_HOST:'demo.invalid',WEB_PORTS:'80,443'};
const base='https://demo.invalid/';
test('root uses the existing session namespace, legacy demo endpoints are gone',async()=>{
 const seen=[];
 const e={...cfg,SESSIONS:{idFromName(k){seen.push(k);return k},get(){return {fetch(req){return new Response(new URL(req.url).pathname,{status:200})}}}}};
 const result=await canary(new Request(base,{headers:{Upgrade:'websocket'}}),e);
 assert.equal(result.status,200);assert.equal(await result.text(),'/');assert.deepEqual(seen,['grain:v1:colo:x']);
 for (const s of ['init','ws','grain/','api/session','api/bootstrap'])assert.equal((await canary(new Request(base+s),e)).status,404);
});
test('all public websocket paths close on wrong secrets and none dials',async()=>{
 let attempts=0;
 for(const path of ['/','/lite','/lite/','/1','/2','/3','/4','/5','/6']){
  const bad=path==='/6'?encodeGostRequest({username:'fixture',password:'wrong',host,port:443}):path==='/1'?buildTrojanHeader('wrong',host,443):path==='/'||path.startsWith('/lite')?wrong:new Uint8Array(512).fill(43);
  const relay=createWsDispatcher({pathname:path,env:cfg,out:{connect(){attempts++;throw Error('unexpected dial')}}});
  await assert.rejects(relay.receive(bad),undefined,path);assert.equal(relay.closed,true,path);assert.equal(attempts,0,path);
 }
});
test('HTTP XHTTP, split sessions and gun reject wrong UUID before a socket',async()=>{
 let n=0;const handle=insideObject(cfg,()=>{n++;throw Error('unexpected dial')});
 for(const p of ['xh/','xh/abcdefghijklmnop','xh/1234567890abcdef/0']){
  const r=await handle(new Request(base+p,{method:'POST',body:wrong}));assert.equal(r.status,401,p);
 }
 const r=await handle(new Request(base+'gun/Tun',{method:'POST',headers:{'Content-Type':'application/grpc'},body:encodeGun(wrong)}));
 if(r.status===200)await assert.rejects(r.arrayBuffer());else assert.equal(r.status,401);
 assert.equal(n,0);
});
test('web profile rejects loopback, private ranges, non-web, invalid names and recursion',()=>{
 let dialed=0;const connect=limitConnector(()=>dialed++,cfg);
 for(const hostname of ['localhost','other.localhost','demo.invalid','127.0.0.1','[::1]','::1','::ffff:127.0.0.1','0x7f000001','169.254.169.254','10.1.2.3','100.64.1.2','192.168.200.1','172.16.0.1','[fd00::ab]','192.168.0.1.nip.io.invalid','a:b@domain.org','foo.internal','foo/bar'])assert.throws(()=>connect({hostname,port:443}),undefined,hostname);
 for(const port of [0,25,53,22,3306,12345,65536])assert.throws(()=>connect({hostname:host,port}));
 assert.equal(dialed,0);connect({hostname:'www.kernel.org',port:443});connect({hostname:'www.debian.org',port:80});assert.equal(dialed,2);
});
