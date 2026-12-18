import {beforeEach,describe,expect,it,vi} from 'vitest'
import {api} from './api'
import {decryptEnvelope} from './crypto'
import {validateDirectory,verifyLedger, type Trust} from './trust'
import {calculateOutstanding,readVerifiedLedger} from './ledger'

vi.mock('./api',()=>({api:vi.fn()}))
vi.mock('./trust',()=>({validateDirectory:vi.fn(),verifyLedger:vi.fn()}))
vi.mock('./crypto',async importOriginal=>({...await importOriginal<typeof import('./crypto')>(),decryptEnvelope:vi.fn()}))

// Boundary unit tests: real payload/balance rules, mocked trust/directory/decryption.
// These do not constitute cryptographic end-to-end verification.
describe('verified ledger details',()=>{
 const trust={} as Trust,key={} as CryptoKey
 const payloads=[
  {version:1,kind:'credit',amount_paisa:12345,description:'Rice and tea',reverses:null},
  {version:1,kind:'repayment',amount_paisa:2345,description:'Cash received',reverses:null},
 ]
 function ledger(){
  return {ledger_id:'ledger',sequence:2,head_hash:'hash-2',records:payloads.map((_,i)=>({
   record_hash:`hash-${i+1}`,envelope:{ledger_id:'ledger',id:`reference-${i+1}`,sequence:i+1,created_at:1700000000+i,shopkeeper_id:'shop',customer_id:'customer',encryption_certificates:{shopkeeper:'shop-cert',customer:'customer-cert'}},
  }))}
 }
 beforeEach(()=>{
  vi.resetAllMocks()
  vi.mocked(api).mockResolvedValue({directory:true})
  vi.mocked(verifyLedger).mockResolvedValue({sequence:2,headHash:'hash-2'})
  vi.mocked(validateDirectory).mockImplementation(async(_directory,_trust,account)=>({encryption:{serial:`${account}-cert`}} as any))
  vi.mocked(decryptEnvelope).mockImplementation(async envelope=>payloads[envelope.sequence-1] as any)
 })
 for(const [account,role] of [['shop','shopkeeper'],['customer','customer']] as const){
  it(`returns validated credit and repayment details for ${role}`,async()=>{
   const source=ledger()
   const result=await readVerifiedLedger(source,account,key,trust)
   expect(result).toEqual({outstanding:10000,entries:payloads.map((payload,i)=>({
    recordHash:`hash-${i+1}`,ledgerId:'ledger',reference:`reference-${i+1}`,sequence:i+1,createdAt:1700000000+i,kind:payload.kind,description:payload.description,amountPaisa:payload.amount_paisa,balanceBefore:i===0?0:12345,balanceAfter:i===0?12345:10000,
   }))})
   expect(verifyLedger).toHaveBeenCalledWith(source.records,trust,{ledgerId:'ledger',sequence:2,headHash:'hash-2'})
   expect(api).toHaveBeenCalledWith(`/directory/${account}`)
   expect(validateDirectory).toHaveBeenCalledWith({directory:true},trust,account)
   expect(decryptEnvelope).toHaveBeenCalledTimes(2)
   source.records.forEach((receipt,i)=>expect(decryptEnvelope).toHaveBeenNthCalledWith(i+1,receipt.envelope,key,role))
  })
 }
 it('keeps the outstanding wrapper result identical',async()=>{
  expect(await calculateOutstanding(ledger(),'shop',key,trust)).toBe((await readVerifiedLedger(ledger(),'shop',key,trust)).outstanding)
 })
 it('rejects verification failure before decryption',async()=>{
  vi.mocked(verifyLedger).mockRejectedValue(new Error('Invalid participant signature'))
  await expect(readVerifiedLedger(ledger(),'shop',key,trust)).rejects.toThrow('Invalid participant signature')
  expect(decryptEnvelope).not.toHaveBeenCalled()
 })
 it.each([{sequence:1,headHash:'hash-2'},{sequence:2,headHash:'wrong'}])('rejects a mismatched current head %j',async head=>{
  vi.mocked(verifyLedger).mockResolvedValue(head)
  await expect(readVerifiedLedger(ledger(),'shop',key,trust)).rejects.toThrow('Ledger head verification failed')
  expect(decryptEnvelope).not.toHaveBeenCalled()
 })
 it('rejects invalid own directory certificates',async()=>{
  vi.mocked(validateDirectory).mockRejectedValue(new Error('Revoked certificate'))
  await expect(readVerifiedLedger(ledger(),'shop',key,trust)).rejects.toThrow('Revoked certificate')
  expect(decryptEnvelope).not.toHaveBeenCalled()
 })
 it('rejects a nonmember',async()=>{
  await expect(readVerifiedLedger(ledger(),'stranger',key,trust)).rejects.toThrow('does not belong')
  expect(decryptEnvelope).not.toHaveBeenCalled()
 })
 it('rejects a participant certificate serial mismatch',async()=>{
  const source=ledger()
  source.records[1].envelope.encryption_certificates.shopkeeper='different'
  await expect(readVerifiedLedger(source,'shop',key,trust)).rejects.toThrow('certificate does not match')
  expect(decryptEnvelope).toHaveBeenCalledTimes(1)
 })
 it('rejects late decryption failure instead of returning partial details',async()=>{
  vi.mocked(decryptEnvelope).mockResolvedValueOnce(payloads[0] as any).mockRejectedValueOnce(new Error('Decrypt failed'))
  await expect(readVerifiedLedger(ledger(),'shop',key,trust)).rejects.toThrow('Decrypt failed')
 })
 it.each([
  {version:1,kind:'reversal',amount_paisa:1,description:'Reverse',reverses:'00000000-0000-4000-8000-000000000001'},
  {version:1,kind:'repayment',amount_paisa:12346,description:'Overpayment',reverses:null},
  {version:1,kind:'credit',amount_paisa:0,description:'Invalid',reverses:null},
 ])('rejects invalid financial details without a partial result: $description',async payload=>{
  vi.mocked(decryptEnvelope).mockResolvedValueOnce(payloads[0] as any).mockResolvedValueOnce(payload as any)
  await expect(readVerifiedLedger(ledger(),'shop',key,trust)).rejects.toThrow()
 })
})
