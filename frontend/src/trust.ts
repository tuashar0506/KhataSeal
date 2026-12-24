/**
 * Trust must be obtained from same-origin /trust over authenticated HTTPS.
 * First delivery trusts that transport; receipt/directory material cannot replace it.
 * Current validity only; issuer revocation and historical TSA validation are not supported.
 */
import 'reflect-metadata'
import {BasicConstraintsExtension, ExtendedKeyUsageExtension, KeyUsagesExtension, X509Certificate, X509Crl} from '@peculiar/x509'
import {digest, recordHash, uuid, validateEnvelope, verify} from './crypto'

export type Trust = {root_certificate:string;issuing_certificate:string;crl:string}
type Checked = {certificate:X509Certificate;serial:string;key:CryptoKey}
const accountOID='1.3.6.1.4.1.57264.1.1'
const certSerial=(cert:X509Certificate)=>BigInt(`0x${cert.serialNumber}`).toString()
function sameCertificate(a:string,b:string){
 const left=new Uint8Array(new X509Certificate(a).rawData),right=new Uint8Array(new X509Certificate(b).rawData)
 return left.length===right.length&&left.every((v,i)=>v===right[i])
}
function pinned(value:any,trust:Trust){
 for(const field of ['root_certificate','root'])if(value[field]!==undefined&&!sameCertificate(value[field],trust.root_certificate))throw new Error('Substituted root')
 if(value.issuing_certificate!==undefined&&!sameCertificate(value.issuing_certificate,trust.issuing_certificate))throw new Error('Substituted issuer')
}
function valid(cert:X509Certificate,time=Date.now()){
 if(!Number.isFinite(cert.notBefore.getTime())||!Number.isFinite(cert.notAfter.getTime())||time<cert.notBefore.getTime()||time>cert.notAfter.getTime())throw new Error('Certificate outside validity')
 if(cert.extensions.some(e=>e.critical&&!['2.5.29.19','2.5.29.15'].includes(e.type)))throw new Error('Unsupported critical certificate extension')
 if(new Set(cert.extensions.map(e=>e.type)).size!==cert.extensions.length)throw new Error('Duplicate certificate extension')
 if(cert.signatureAlgorithm.name!=='ECDSA'||(cert.signatureAlgorithm as any).hash?.name!=='SHA-256')throw new Error('Unsupported certificate signature')
}
async function signingKey(cert:X509Certificate){
 const key=await cert.publicKey.export({name:'ECDSA',namedCurve:'P-256'},['verify'],crypto)
 if(key.algorithm.name!=='ECDSA'||(key.algorithm as EcKeyAlgorithm).namedCurve!=='P-256')throw new Error('P256 required')
 return key
}
async function chain(trust:Trust){
 const root=new X509Certificate(trust.root_certificate),issuer=new X509Certificate(trust.issuing_certificate)
 for(const [cert,path] of [[root,1],[issuer,0]] as const){
  valid(cert)
  const bc=cert.getExtension(BasicConstraintsExtension),ku=cert.getExtension(KeyUsagesExtension)
  if(!bc?.ca||bc.pathLength!==path||Number(ku?.usages)!==96)throw new Error('Invalid CA constraints')
 }
 const rootKey=await signingKey(root),issuerKey=await signingKey(issuer)
 if(root.issuer!==root.subject||issuer.issuer!==root.subject||
    !await root.verify({publicKey:rootKey},crypto)||!await issuer.verify({publicKey:rootKey},crypto))throw new Error('Invalid CA chain')
 const crl=new X509Crl(trust.crl),time=Date.now()
 if(crl.issuer!==issuer.subject||crl.signatureAlgorithm.name!=='ECDSA'||(crl.signatureAlgorithm as any).hash?.name!=='SHA-256'||
    !await crl.verify({publicKey:issuerKey},crypto))throw new Error('Invalid CRL signature')
 if(!crl.nextUpdate||!Number.isFinite(crl.thisUpdate.getTime())||!Number.isFinite(crl.nextUpdate.getTime())||time<crl.thisUpdate.getTime()||time>crl.nextUpdate.getTime())throw new Error('Stale CRL')
 if(crl.extensions.some(e=>e.critical)||crl.entries.some(entry=>entry.extensions.some(e=>e.critical)))throw new Error('Unsupported critical CRL extension')
 return {issuer,issuerKey,crl}
}
async function leaf(pem:string,purpose:'signing'|'encryption',accountId:string,context:Awaited<ReturnType<typeof chain>>,signedAt?:number):Promise<Checked>{
 uuid(accountId)
 const certificate=new X509Certificate(pem);valid(certificate,signedAt)
 const bc=certificate.getExtension(BasicConstraintsExtension),ku=certificate.getExtension(KeyUsagesExtension)
 if(!bc||bc.ca||ku?.usages!==(purpose==='signing'?1:4))throw new Error('Wrong certificate usage')
 const binding=certificate.getExtension(accountOID)
 if(!binding||new TextDecoder('utf-8',{fatal:true}).decode(binding.value)!==accountId)throw new Error('Certificate account mismatch')
 if(certificate.issuer!==context.issuer.subject||!await certificate.verify({publicKey:context.issuerKey},crypto))throw new Error('Invalid leaf signature')
 const serial=certSerial(certificate)
 // Revocation after a proven signing time does not erase the earlier signature.
 if(context.crl.entries.some(entry=>BigInt(`0x${entry.serialNumber}`).toString()===serial&&(signedAt===undefined||entry.revocationDate.getTime()<signedAt)))throw new Error('Revoked certificate')
 const key=purpose==='signing'?await signingKey(certificate):await certificate.publicKey.export({name:'RSA-OAEP',hash:'SHA-256'},['encrypt'],crypto)
 if(purpose==='encryption'){
  const a=key.algorithm as RsaHashedKeyAlgorithm
  if(a.name!=='RSA-OAEP'||a.modulusLength!==3072||Array.from(a.publicExponent).join(',')!=='1,0,1'||a.hash.name!=='SHA-256')throw new Error('RSA3072 required')
 }
 return {certificate,serial,key}
}
export async function validateDirectory(directory:any,trust:Trust,accountId:string){
 pinned(directory,trust)
 if(directory.user?.id!==undefined&&directory.user.id!==accountId)throw new Error('Directory account mismatch')
 const context=await chain(trust)
 return {signing:await leaf(directory.signing_certificate,'signing',accountId,context),
         encryption:await leaf(directory.encryption_certificate,'encryption',accountId,context)}
}
/** Returns the signing time (ms) proven by the platform timestamp key. Not an independent authority. */
async function timestampTime(token:any,hash:string,context:Awaited<ReturnType<typeof chain>>){
 if(!Number.isSafeInteger(token?.time))throw new Error('Invalid timestamp')
 const time=token.time*1000,certificate=new X509Certificate(token.certificate)
 if(time>Date.now()+60000)throw new Error('Timestamp in the future')
 valid(certificate,time)
 if(!certificate.getExtension(ExtendedKeyUsageExtension)?.usages.includes('1.3.6.1.5.5.7.3.8'))throw new Error('Not a timestamp certificate')
 if(certificate.issuer!==context.issuer.subject||!await certificate.verify({publicKey:context.issuerKey,signatureOnly:true},crypto))throw new Error('Invalid timestamp certificate')
 const serial=certSerial(certificate)
 if(context.crl.entries.some(entry=>BigInt(`0x${entry.serialNumber}`).toString()===serial))throw new Error('Revoked timestamp certificate')
 if(!await verify(await signingKey(certificate),{domain:'KhataSeal.timestamp',version:1,record_hash:hash,time:token.time},token.signature))throw new Error('Invalid timestamp signature')
 return time
}
export async function verifyReceipt(receipt:any,trust:Trust){
 if(receipt.version!==1)throw new Error('Invalid receipt version')
 pinned(receipt,trust);const envelope=validateEnvelope(receipt.envelope),context=await chain(trust)
 const hash=await recordHash(envelope,receipt.signatures)
 if(hash!==receipt.record_hash)throw new Error('Record hash mismatch')
 let signedAt:number|undefined
 if(receipt.timestamp!==undefined){
  signedAt=await timestampTime(receipt.timestamp,hash,context)
  if(receipt.timestamp.time<envelope.created_at-60||receipt.timestamp.time>envelope.expires_at)throw new Error('Timestamp outside entry lifetime')
 }
 for(const party of ['shopkeeper','customer']){
  const signing=await leaf(receipt.certificates[party],'signing',envelope[`${party}_id`],context,signedAt)
  const encryption=await leaf(receipt.encryption_certificates[party],'encryption',envelope[`${party}_id`],context,signedAt)
  if(signing.serial!==envelope.signing_certificates[party]||encryption.serial!==envelope.encryption_certificates[party])throw new Error('Certificate serial mismatch')
  if(!await verify(signing.key,envelope,receipt.signatures[party]))throw new Error('Invalid participant signature')
 }
 return hash
}
export async function verifyLedger(receipts:any[],trust:Trust,expected:{ledgerId:string;sequence:number;headHash:string}){
 uuid(expected.ledgerId);digest(expected.headHash)
 if(!Array.isArray(receipts)||!Number.isSafeInteger(expected.sequence)||expected.sequence<0||expected.sequence!==receipts.length)throw new Error('Ledger sequence mismatch')
 let headHash='0'.repeat(64),participants=''
 for(let i=0;i<receipts.length;i++){
  const e=validateEnvelope(receipts[i].envelope),parties=`${e.shopkeeper_id}/${e.customer_id}`
  if(e.ledger_id!==expected.ledgerId||e.sequence!==i+1||e.previous_hash!==headHash||(participants&&participants!==parties))throw new Error('Ledger chain mismatch')
  participants=parties;headHash=await verifyReceipt(receipts[i],trust)
 }
 if(headHash!==expected.headHash)throw new Error('Ledger head mismatch')
 return {headHash,sequence:receipts.length}
}
