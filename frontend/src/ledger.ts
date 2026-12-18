import {api} from './api'
import {decryptEnvelope,validatePayload} from './crypto'
import {validateDirectory,verifyLedger,Trust} from './trust'

export function formatPaisa(paisa:number){
 if(!Number.isSafeInteger(paisa))throw new Error('Amount must be a safe integer number of paisa.')
 const amount=BigInt(paisa),negative=amount<0n,absolute=negative?-amount:amount,whole=absolute/100n,fraction=(absolute%100n).toString().padStart(2,'0')
 return new Intl.NumberFormat('en-NP',{style:'currency',currency:'NPR',minimumFractionDigits:2,maximumFractionDigits:2}).formatToParts(negative?-whole:whole).map(part=>part.type==='fraction'?fraction:part.value).join('')
}
export function assertAtCurrentHead(envelope:any,ledger:any){
 if(envelope.ledger_id!==ledger.ledger_id)throw new Error('Entry belongs to a different ledger.')
 if(envelope.sequence!==ledger.sequence+1||envelope.previous_hash!==ledger.head_hash)throw new Error('This request is stale. Refresh the ledger and ask the shop to send it again.')
}
export function applyFinancialEntry(balance:number,payload:any){
 validatePayload(payload)
 if(payload.kind==='reversal')throw new Error('Reversals need manual review; balances cannot be verified for this ledger.')
 const next=balance+(payload.kind==='repayment'?-payload.amount_paisa:payload.amount_paisa)
 if(!Number.isSafeInteger(next)||next<0)throw new Error('Repayment is greater than the verified outstanding balance, or the total is unsafe.')
 return next
}
export type VerifiedLedgerEntry = {recordHash:string;ledgerId:string;reference:string;sequence:number;createdAt:number;kind:'credit'|'repayment';description:string;amountPaisa:number;balanceBefore:number;balanceAfter:number}
export async function readVerifiedLedger(ledger:any,accountId:string,privateKey:CryptoKey,trust:Trust):Promise<{outstanding:number;entries:VerifiedLedgerEntry[]}>{
 const receipts=ledger.records||[]
 const head=await verifyLedger(receipts,trust,{ledgerId:ledger.ledger_id,sequence:ledger.sequence,headHash:ledger.head_hash})
 if(head.sequence!==ledger.sequence||head.headHash!==ledger.head_hash)throw new Error('Ledger head verification failed.')
 const own=await validateDirectory(await api<any>(`/directory/${accountId}`),trust,accountId)
 let balance=0
 const entries:VerifiedLedgerEntry[]=[]
 for(const receipt of receipts){
  const envelope=receipt.envelope,role=envelope.shopkeeper_id===accountId?'shopkeeper':envelope.customer_id===accountId?'customer':null
  if(!role)throw new Error('Ledger receipt does not belong to this account.')
  if(own.encryption.serial!==envelope.encryption_certificates[role])throw new Error('This device encryption certificate does not match the ledger receipt.')
  const payload=await decryptEnvelope(envelope,privateKey,role)
  const balanceBefore=balance
  balance=applyFinancialEntry(balance,payload)
  entries.push({recordHash:receipt.record_hash,ledgerId:envelope.ledger_id,reference:envelope.id,sequence:envelope.sequence,createdAt:envelope.created_at,kind:payload.kind as 'credit'|'repayment',description:payload.description,amountPaisa:payload.amount_paisa,balanceBefore,balanceAfter:balance})
 }
 return {outstanding:balance,entries}
}
export async function calculateOutstanding(ledger:any,accountId:string,privateKey:CryptoKey,trust:Trust){
 return (await readVerifiedLedger(ledger,accountId,privateKey,trust)).outstanding
}
