/// <reference types="node" />
import {execFileSync} from 'node:child_process'
import {describe,it,expect} from 'vitest'
import {b64url,canonical,unb64,verify,createEnvelope,decryptEnvelope,makeKeys,validateEnvelope,validatePayload,encryptStore,decryptStore} from './crypto'
import vector from './test-vectors.json'
describe('KhataSeal browser interoperability',()=>{
 it('matches Python RFC 8785 payload and envelope byte-for-byte',()=>{
  expect(canonical(vector.payload)).toBe(vector.payload_canonical)
  expect(canonical(vector.envelope)).toBe(vector.envelope_canonical)
  const aad:any={...vector.envelope};delete aad.nonce;delete aad.ciphertext;delete aad.wrapped_keys;delete aad.key_commitment
  expect(canonical(aad)).toBe(vector.aad_canonical)
 })
 it('verifies Python-generated raw P-256 signatures',async()=>{
  const key=await crypto.subtle.importKey('spki',unb64(vector.signing_spki),{name:'ECDSA',namedCurve:'P-256'},false,['verify'])
  expect(await verify(key,vector.envelope,vector.signatures.shopkeeper)).toBe(true)
  const changed={...vector.envelope,sequence:2}
  expect(await verify(key,changed,vector.signatures.shopkeeper)).toBe(false)
 })
 it('matches the backend canonical record hash',async()=>{
  const record={domain:'KhataSeal.record',version:1,envelope:vector.envelope,signatures:vector.signatures}
  const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(canonical(record)))
  expect(Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,'0')).join('')).toBe(vector.record_hash)
 })
})
describe('Strict browser crypto',()=>{
 it.each(['YQ==','YR','a','+A'])('rejects noncanonical base64 %s',value=>expect(()=>unb64(value)).toThrow())
 it.each([true,1.1,9007199254740992,0])('rejects unsafe amount %s',amount=>expect(()=>validatePayload({version:1,kind:'credit',amount_paisa:amount,description:'',reverses:null})).toThrow())
 it('rejects extra envelope fields and invalid payload reversals',()=>{
  expect(()=>validateEnvelope({...vector.envelope,extra:true})).toThrow()
  expect(()=>validatePayload({...vector.payload,kind:'reversal'})).toThrow()
  expect(()=>canonical('\ud800')).toThrow()
 })
 it('encrypts canonical payload and authenticates all fields',async()=>{
  const keys=await makeKeys()
  const e=await createEnvelope({id:vector.envelope.id,ledger_id:vector.envelope.ledger_id,
   shopkeeper_id:vector.envelope.shopkeeper_id,customer_id:vector.envelope.customer_id,
   signing:vector.envelope.signing_certificates,encryption:vector.envelope.encryption_certificates,
   sequence:1,previous_hash:'0'.repeat(64),created_at:1700000000,kind:'credit',amount_paisa:100,
   description:'चाय',keys:{shopkeeper:keys.encryption.publicKey,customer:keys.encryption.publicKey}})
  expect((await decryptEnvelope(e,keys.encryption.privateKey,'customer')).amount_paisa).toBe(100)
  // Transient synthetic private key travels only over local child stdin, never a fixture.
  const python=execFileSync('../.venv/bin/python',['-c',`
import json,sys
from pathlib import Path
sys.path.insert(0,str(Path('../backend').resolve()))
from khata.crypto import b64url_decode,decrypt_payload
from cryptography.hazmat.primitives import serialization
value=json.load(sys.stdin)
key=serialization.load_der_private_key(b64url_decode(value['key']),password=None)
print(json.dumps(decrypt_payload(value['envelope'],'customer',key).model_dump()))
`],{encoding:'utf8',input:JSON.stringify({envelope:e,key:b64url(await crypto.subtle.exportKey('pkcs8',keys.encryption.privateKey))})})
  expect(JSON.parse(python)).toEqual({version:1,kind:'credit',amount_paisa:100,description:'चाय',reverses:null})
  for(const changed of [{...e,sequence:2},{...e,key_commitment:'0'.repeat(64)},{...e,ciphertext:'A'.repeat(32)}]){
   await expect(decryptEnvelope(changed,keys.encryption.privateKey,'customer')).rejects.toThrow()
  }
 })
 it('authenticates keystore and enforces binary lengths',async()=>{
  const box=await encryptStore({secret:'test'},'long test password')
  expect(await decryptStore(box,'long test password')).toEqual({secret:'test'})
  await expect(decryptStore(box,'wrong password')).rejects.toThrow()
  await expect(decryptStore({...box,iv:'AA'},'long test password')).rejects.toThrow()
  await expect(decryptStore({...box,salt:'AA'},'long test password')).rejects.toThrow()
  await expect(decryptStore({...box,iv:b64url(new Uint8Array(12).buffer)},'long test password')).rejects.toThrow()
  await expect(decryptStore({...box,salt:b64url(new Uint8Array(16).buffer)},'long test password')).rejects.toThrow()
  await expect(decryptStore({...box,ciphertext:'A'.repeat(32)},'long test password')).rejects.toThrow()
  await expect(decryptStore({...box,iterations:1},'long test password')).rejects.toThrow()
 })
})

import {encryptStore as sealStore,decryptStore as openStore,b64url as encode} from './crypto'
import {test as legacyTest,expect as check} from 'vitest'
legacyTest('new key stores use 600k iterations and legacy 310k stores still open',async()=>{
  const password='long test password',enc=new TextEncoder() // pragma: allowlist secret
  check((await sealStore({a:1},password)).iterations).toBe(600000)
  const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12))
  const base=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveKey'])
  const key=await crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:310000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt'])
  const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,enc.encode('{"a":1}'))
  const box={version:1,kdf:'PBKDF2-SHA256',iterations:310000,salt:encode(salt.buffer),iv:encode(iv.buffer),ciphertext:encode(ciphertext)}
  check(await openStore(box,password)).toEqual({a:1})
},20000)
