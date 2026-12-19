import assert from 'node:assert/strict';
import test from 'node:test';
import { createWsDispatcher } from '../src/relay.mjs';
import { limitConnector } from '../src/canary.mjs';
import { buildTrojanHeader } from '../src/proto/trojan.mjs';
const env={VLESS_UUID:'11'.repeat(16),TEST_HOST:'edge.example.org',WEB_PORTS:'80,443',TROJAN_PASSWORD:'fixture',PROXYIP:'fallback.example.org:443'};
test('ACL refusal never starts the fallback sockets',async()=>{
 for (const [host,port] of [['127.0.0.1',443],['edge.example.org',443],['admin.local',443],['www.debian.org',22]]){
  const hits=[];const out={connect:limitConnector(x=>{hits.push(x);throw Error('denied')},env)};
  const dispatch=createWsDispatcher({pathname:'/1',env,out});
  await assert.rejects(dispatch.receive(buildTrojanHeader('fixture',host,port)));
  assert.deepEqual(hits,[],host);
 }
});
test('a real TLS connect error can still use the configured production fallback',async()=>{
 const hits=[];const out={connect:limitConnector(x=>{hits.push(x.hostname);throw Error('dial failed')},env)};
 const dispatch=createWsDispatcher({pathname:'/1',env,out});
 await assert.rejects(dispatch.receive(buildTrojanHeader('fixture','www.debian.org',443)));
 assert.deepEqual(hits,['www.debian.org','fallback.example.org']);
});
