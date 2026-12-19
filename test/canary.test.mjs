import assert from 'node:assert/strict';
import test from 'node:test';
import {vless} from '../src/proto/vless.mjs';
import {createProtocolSession,protocolForPath} from '../src/ws-protocols.mjs';
import {createHttpCarrier,http} from '../src/http-relay.mjs';
import {VmessChunkReader,VmessChunkWriter} from '../src/proto/vmess.mjs';
import {createCipheriv} from 'node:crypto';
const id = new Uint8Array(16).fill(42);
const hexId = Buffer.from(id).toString('hex');
const packet = Uint8Array.of(0, ...id, 0, 1, 1, 187, 2, 3, 97, 98, 99);
test('mihomo uses version zero and expects zero in the reply', () => {
  const head = vless(id)(packet);
  assert.deepEqual(head.reply, Uint8Array.of(0,0));
  assert.equal(head.host,'abc');
  assert.equal(vless(id)(Uint8Array.of(8,...packet.subarray(1))).err,'version');
  assert.equal(vless(id.map(x=>x^1))(packet).err,'auth');
  assert.equal(protocolForPath('/lite/'),'vless');
});
test('no implicit test credentials on any carrier', async () => {
  assert.throws(()=>createProtocolSession('vless',{}));
  assert.throws(()=>createProtocolSession('ss',{SS_METHOD:'none',SS_PASSWORD:'placeholder'}));
  let calls=0;
  const result=await http(new Request('https://edge.invalid/xh',{method:'POST',body:packet}), {VLESS_UUID:hexId,UUID:'01'.repeat(16)}, {connect(){calls++; throw new Error('test refusal');}});
  assert.equal(calls,1);assert.equal(result.status,502);
});
test('VMess GCM has one BE length and no extra length inside the ciphertext',()=>{
  const iv = new Uint8Array(16).fill(5), payload=Uint8Array.of(1,2,3);
  const conf={option:1,security:3,iv,key:id};
  const nonce=iv.slice(0,12);nonce.fill(0,0,2);
  const cipher=createCipheriv('aes-128-gcm',id,nonce);
  const wire=Uint8Array.of(0,19,...cipher.update(payload),...cipher.final(),...cipher.getAuthTag());
  assert.deepEqual(new VmessChunkWriter(conf).write(payload),wire);
  assert.deepEqual(new VmessChunkReader(conf).read(wire),payload);
});
test('mihomo XHTTP default session placement needs no mode query parameter', async()=>{
 const c=createHttpCarrier({uuid:id,connect(){throw new Error('no target needed');}});
 const base='https://edge.invalid/xh/0123456789abcdef0123456789abcdef';
 try {
  const res=await c.fetch(new Request(base));assert.equal(res.status,200);
  assert.equal((await c.fetch(new Request(base+'/1',{method:'POST',body:Uint8Array.of(0)}))).status,200);
  assert.equal((await c.fetch(new Request(base))).status,409);
  await res.body.cancel();
 } finally {c.close();}
});
