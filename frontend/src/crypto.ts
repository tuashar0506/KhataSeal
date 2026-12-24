export type Json = null|boolean|number|string|Json[]|{[key:string]:Json}
// RFC 8785 subset: the application schema rejects unsafe integers and undefined values.
export function canonical(value:Json):string {
  if(typeof value==='string' && /[\uD800-\uDFFF]/u.test(value.replace(/[\uD800-\uDBFF][\uDC00-\uDFFF]/g,'')))throw new Error('Unpaired surrogate')
  if(value===null||typeof value==='boolean'||typeof value==='string') return JSON.stringify(value)
  if(typeof value==='number'){if(!Number.isSafeInteger(value)) throw new Error('Only safe integer numbers are supported'); return String(value)}
  if(Array.isArray(value)){for(let i=0;i<value.length;i++)if(!Object.hasOwn(value,i))throw new Error('Sparse array');return `[${value.map(canonical).join(',')}]`}
   if(!value||typeof value!=='object'||Object.getPrototypeOf(value)!==Object.prototype)throw new Error('Invalid JSON')
   return `{${Object.keys(value).sort().map(k=>`${canonical(k)}:${canonical(value[k])}`).join(',')}}`
}
export const b64url=(b:ArrayBuffer)=>{let text='';for(const byte of new Uint8Array(b))text+=String.fromCharCode(byte);return btoa(text).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')}
export const unb64=(s:string,min=0,max=1048576):Uint8Array<ArrayBuffer>=>{
 if(typeof s!=='string'||s.length>Math.ceil(max*4/3)||!/^[A-Za-z0-9_-]*$/.test(s))throw new Error('Invalid base64url')
 const bytes=Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')+'==='.slice((s.length+3)%4)),c=>c.charCodeAt(0))
 if(bytes.length<min||bytes.length>max||b64url(bytes.buffer)!==s)throw new Error('Noncanonical base64url or invalid length')
 return bytes
}
const enc=new TextEncoder()
function p256(key:CryptoKey){if(key.algorithm.name!=='ECDSA'||(key.algorithm as EcKeyAlgorithm).namedCurve!=='P-256')throw new Error('P256 key required')}
function rsa3072(key:CryptoKey){const a=key.algorithm as RsaHashedKeyAlgorithm;if(a.name!=='RSA-OAEP'||a.modulusLength!==3072||a.hash.name!=='SHA-256'||Array.from(a.publicExponent).join(',')!=='1,0,1')throw new Error('RSA3072 OAEP SHA256 key required')}
export async function sign(privateKey:CryptoKey,data:Json){p256(privateKey);return b64url(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},privateKey,enc.encode(canonical(data))))}
export async function verify(publicKey:CryptoKey,data:Json,sig:string){p256(publicKey);return crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},publicKey,unb64(sig,64,64),enc.encode(canonical(data)))}
export async function makeKeys(){return {signing:await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),encryption:await crypto.subtle.generateKey({name:'RSA-OAEP',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['encrypt','decrypt'])}}
// OWASP guidance for PBKDF2-SHA256. 310,000 is still read so existing key stores open.
const KDF_ITERATIONS=600000,LEGACY_ITERATIONS=310000
export async function encryptStore(data:Json,password:string){
  if(password.length<10) throw new Error('Use at least 10 characters for your key-store passphrase.')
  const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12))
  const base=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveKey'])
  const key=await crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:KDF_ITERATIONS,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt'])
  const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,enc.encode(JSON.stringify(data)))
  return {version:1,kdf:'PBKDF2-SHA256',iterations:KDF_ITERATIONS,salt:b64url(salt.buffer),iv:b64url(iv.buffer),ciphertext:b64url(ciphertext)}
}
export async function decryptStore(box:{version:number;kdf:string;iterations:number;salt:string;iv:string;ciphertext:string},password:string){
   exact(box,['version','kdf','iterations','salt','iv','ciphertext'])
   unb64(box.salt,16,16);unb64(box.iv,12,12);unb64(box.ciphertext,16,1048576)
  if(box.version!==1||box.kdf!=='PBKDF2-SHA256'||(box.iterations!==KDF_ITERATIONS&&box.iterations!==LEGACY_ITERATIONS)) throw new Error('Unsupported key-store format.')
  const base=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveKey'])
  const key=await crypto.subtle.deriveKey({name:'PBKDF2',salt:unb64(box.salt),iterations:box.iterations,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt'])
  return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(box.iv)},key,unb64(box.ciphertext))))
}
export async function createEnvelope(input:{id:string;ledger_id:string;shopkeeper_id:string;customer_id:string;signing:{shopkeeper:string;customer:string};encryption:{shopkeeper:string;customer:string};sequence:number;previous_hash:string;created_at:number;kind:'credit'|'repayment';amount_paisa:number;description:string;keys:{shopkeeper:CryptoKey;customer:CryptoKey}}){
   rsa3072(input.keys.shopkeeper);rsa3072(input.keys.customer)
  const e:any={version:1,domain:'KhataSeal.transaction',id:input.id,ledger_id:input.ledger_id,shopkeeper_id:input.shopkeeper_id,customer_id:input.customer_id,signing_certificates:input.signing,encryption_certificates:input.encryption,sequence:input.sequence,previous_hash:input.previous_hash,created_at:input.created_at,expires_at:input.created_at+900,nonce:'',ciphertext:'',wrapped_keys:{shopkeeper:'',customer:''},key_commitment:''}
  const key=crypto.getRandomValues(new Uint8Array(32)),nonce=crypto.getRandomValues(new Uint8Array(12))
  const aes=await crypto.subtle.importKey('raw',key,'AES-GCM',false,['encrypt'])
  const aad:any={...e};delete aad.nonce;delete aad.ciphertext;delete aad.wrapped_keys;delete aad.key_commitment
   const payload={version:1,kind:input.kind,amount_paisa:input.amount_paisa,description:input.description,reverses:null};validatePayload(payload)
   const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce,additionalData:enc.encode(canonical(aad))},aes,enc.encode(canonical(payload)))
  e.nonce=b64url(nonce.buffer);e.ciphertext=b64url(ciphertext)
  for(const role of ['shopkeeper','customer'] as const)e.wrapped_keys[role]=b64url(await crypto.subtle.encrypt({name:'RSA-OAEP'},input.keys[role],key))
  const hash=await crypto.subtle.digest('SHA-256',new Uint8Array([...enc.encode('KhataSeal.key.v1\0'),...key]))
  e.key_commitment=Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,'0')).join('')
   validateEnvelope(e);return e
}
export async function decryptEnvelope(e:any,privateKey:CryptoKey,role:'shopkeeper'|'customer'){
   validateEnvelope(e)
   rsa3072(privateKey)
   if(!['shopkeeper','customer'].includes(role))throw new Error('Invalid party')
   const key=new Uint8Array(await crypto.subtle.decrypt({name:'RSA-OAEP'},privateKey,unb64(e.wrapped_keys[role])))
   if(key.length!==32)throw new Error('Invalid AES256 key')
  const aad={...e};delete (aad as any).nonce;delete (aad as any).ciphertext;delete (aad as any).wrapped_keys;delete (aad as any).key_commitment
  const aes=await crypto.subtle.importKey('raw',key,'AES-GCM',false,['decrypt'])
   const text=new TextDecoder('utf-8',{fatal:true}).decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(e.nonce),additionalData:enc.encode(canonical(aad))},aes,unb64(e.ciphertext)))
   const data=JSON.parse(text)
  const hash=await crypto.subtle.digest('SHA-256',new Uint8Array([...enc.encode('KhataSeal.key.v1\0'),...key]))
  if(Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,'0')).join('')!==e.key_commitment)throw new Error('Key commitment does not match.')
   validatePayload(data);if(canonical(data)!==text)throw new Error('Noncanonical payload')
  return data
}

export function exact(value:any,fields:string[]){
 if(!value||typeof value!=='object'||Array.isArray(value)||Object.getPrototypeOf(value)!==Object.prototype||Object.keys(value).sort().join('\0')!==fields.sort().join('\0'))throw new Error('Unexpected or missing fields')
}
export function uuid(value:any){if(typeof value!=='string'||!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value))throw new Error('Invalid UUID')}
export function digest(value:any){if(typeof value!=='string'||!/^[0-9a-f]{64}$/.test(value))throw new Error('Invalid digest')}
export function serial(value:any){if(typeof value!=='string'||!/^[1-9][0-9]{0,47}$/.test(value))throw new Error('Invalid serial')}
function integer(value:any,min:number){if(!Number.isSafeInteger(value)||value<min)throw new Error('Invalid integer')}
export function validatePayload(p:any){
 exact(p,['version','kind','amount_paisa','description','reverses'])
 if(p.version!==1||!['credit','repayment','reversal'].includes(p.kind)||typeof p.description!=='string'||Array.from(p.description).length>4096)throw new Error('Invalid payload')
 integer(p.amount_paisa,1);if(p.reverses!==null)uuid(p.reverses)
 if((p.kind==='reversal')!==(p.reverses!==null))throw new Error('Invalid reversal')
 canonical(p);return p
}
export function validateEnvelope(e:any){
 exact(e,['version','domain','id','ledger_id','shopkeeper_id','customer_id','signing_certificates','encryption_certificates','sequence','previous_hash','created_at','expires_at','nonce','ciphertext','wrapped_keys','key_commitment'])
 if(e.version!==1||e.domain!=='KhataSeal.transaction'||e.shopkeeper_id===e.customer_id)throw new Error('Invalid envelope')
 for(const field of ['id','ledger_id','shopkeeper_id','customer_id'])uuid(e[field])
 integer(e.sequence,1);integer(e.created_at,0);integer(e.expires_at,0)
 if(e.expires_at<=e.created_at)throw new Error('Invalid expiry')
 digest(e.previous_hash);digest(e.key_commitment)
 for(const field of ['signing_certificates','encryption_certificates','wrapped_keys']){
  exact(e[field],['shopkeeper','customer'])
  for(const party of ['shopkeeper','customer'])if(field==='wrapped_keys')unb64(e[field][party],384,384);else serial(e[field][party])
 }
 unb64(e.nonce,12,12);unb64(e.ciphertext,16,1048576);canonical(e);return e
}
export async function recordHash(envelope:any,signatures:any){
 validateEnvelope(envelope);exact(signatures,['shopkeeper','customer'])
 for(const role of ['shopkeeper','customer'])unb64(signatures[role],64,64)
 const bytes=await crypto.subtle.digest('SHA-256',enc.encode(canonical({domain:'KhataSeal.record',version:1,envelope,signatures})))
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('')
}
