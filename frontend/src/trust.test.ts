/// <reference types="node" />
import {beforeAll,describe,expect,it,vi} from 'vitest'
import {execFileSync} from 'node:child_process'
import {validateDirectory,verifyLedger,verifyReceipt} from './trust'

let sample:any
beforeAll(()=>{
 sample=JSON.parse(execFileSync('../.venv/bin/python',['-c',`
import json,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path('../backend').resolve()))
from khata.pki import *
from khata.crypto import *
from cryptography.hazmat.primitives.asymmetric import rsa
with tempfile.TemporaryDirectory() as directory:
 p=Path(directory); password=b'coursework-password'
 initialize_pki(p/'pki',p/'root-key.pem',password); ca=PKI(p/'pki',password)
 signing=ec.generate_private_key(ec.SECP256R1()); encryption=rsa.generate_private_key(public_exponent=65537,key_size=3072)
 spki=lambda k:k.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
 ids=['00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000002']
 pairs={a:ca.issue_pair(a,spki(signing),spki(encryption)) for a in ids}
 serial=lambda c:str(x509.load_pem_x509_certificate(c.encode()).serial_number)
 metadata=dict(version=1,domain='KhataSeal.transaction',id=ids[0],ledger_id=ids[0],shopkeeper_id=ids[0],customer_id=ids[1],sequence=1,previous_hash='0'*64,created_at=1700000000,expires_at=1700000900,signing_certificates={r:serial(pairs[a]['signing']) for r,a in zip(['shopkeeper','customer'],ids)},encryption_certificates={r:serial(pairs[a]['encryption']) for r,a in zip(['shopkeeper','customer'],ids)})
 envelope=encrypt_payload(metadata,dict(version=1,kind='credit',amount_paisa=100,description='test',reverses=None),dict(shopkeeper=encryption.public_key(),customer=encryption.public_key()))
 signatures={r:sign(signing,canonicalize(envelope)) for r in ['shopkeeper','customer']}
 receipt=dict(version=1,envelope=envelope.model_dump(),signatures=signatures,record_hash=transaction_hash(envelope,signatures),certificates={r:pairs[a]['signing'] for r,a in zip(['shopkeeper','customer'],ids)},encryption_certificates={r:pairs[a]['encryption'] for r,a in zip(['shopkeeper','customer'],ids)})
 trust=dict(root_certificate=ca.root_certificate,issuing_certificate=ca.issuing_certificate,crl=ca.crl_pem())
 ca.revoke(metadata['signing_certificates']['customer'])
 print(json.dumps(dict(trust=trust,revoked_crl=ca.crl_pem(),receipt=receipt,directory=dict(user=dict(id=ids[0]),signing_certificate=pairs[ids[0]]['signing'],encryption_certificate=pairs[ids[0]]['encryption']))))
`],{encoding:'utf8'}))
})
describe('Python PKI interoperability in WebCrypto',()=>{
 it('validates account OID, chains, signed CRL, receipt and ledger',async()=>{
  const {receipt,trust,directory}=sample
  const checked=await validateDirectory(directory,trust,receipt.envelope.shopkeeper_id)
  expect(checked.signing.serial).toBe(receipt.envelope.signing_certificates.shopkeeper)
  expect(checked.encryption.key.algorithm.name).toBe('RSA-OAEP')
  expect(await verifyReceipt(receipt,trust)).toBe(receipt.record_hash)
  expect(await verifyLedger([receipt],trust,{ledgerId:receipt.envelope.ledger_id,sequence:1,headHash:receipt.record_hash})).toEqual({headHash:receipt.record_hash,sequence:1})
 })
 it.each(['signature','ciphertext','root','serial','revoked','account','usage','head','sequence'])('rejects %s',async failure=>{
  const {receipt,trust,directory}=structuredClone(sample)
  if(failure==='account'){await expect(validateDirectory(directory,trust,receipt.envelope.customer_id)).rejects.toThrow();return}
  if(failure==='usage'){directory.signing_certificate=directory.encryption_certificate;await expect(validateDirectory(directory,trust,receipt.envelope.shopkeeper_id)).rejects.toThrow();return}
  if(failure==='head'||failure==='sequence'){
   await expect(verifyLedger([receipt],trust,{ledgerId:receipt.envelope.ledger_id,sequence:failure==='sequence'?2:1,headHash:'0'.repeat(64)})).rejects.toThrow();return
  }
  if(failure==='signature')receipt.signatures.customer=''
  if(failure==='ciphertext')receipt.envelope.ciphertext='A'.repeat(32)
  if(failure==='root')receipt.root_certificate=trust.issuing_certificate
  if(failure==='serial')receipt.envelope.signing_certificates.customer='1'
  if(failure==='revoked')trust.crl=sample.revoked_crl
  await expect(verifyReceipt(receipt,trust)).rejects.toThrow()
 })
 it.each([8,400])('rejects stale CRL or expired cert after %i days',async days=>{
  const spy=vi.spyOn(Date,'now').mockReturnValue(Date.now()+days*86400000)
  try{await expect(verifyReceipt(sample.receipt,sample.trust)).rejects.toThrow()}
  finally{spy.mockRestore()}
 })
 it('rejects an untrusted anchor and an altered CRL signature',async()=>{
  await expect(verifyReceipt(sample.receipt,{...sample.trust,root_certificate:sample.trust.issuing_certificate})).rejects.toThrow()
  const lines=sample.trust.crl.trim().split('\n'),last=lines.length-2
  lines[last]=(lines[last][0]==='A'?'B':'A')+lines[last].slice(1)
  await expect(verifyReceipt(sample.receipt,{...sample.trust,crl:lines.join('\n')})).rejects.toThrow()
 })
})
