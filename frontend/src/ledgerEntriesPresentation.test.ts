import {describe,expect,it} from 'vitest'
import {newestEntries,verifiedShopName,type LedgerEntry} from './ledgerEntriesPresentation'
const entry=(reference:string,createdAt:number,sequence:number):LedgerEntry=>({recordHash:`hash-${reference}`,ledgerId:'ledger-1',reference,sequence,createdAt,kind:'credit',description:'Rice',amountPaisa:100,balanceBefore:0,balanceAfter:100})
describe('ledger entry presentation',()=>{
  it('sorts newest first with stable sequence and reference tie breaks',()=>{
    expect(newestEntries([entry('b',2,1),entry('a',2,1),entry('c',1,9)]).map(x=>x.reference)).toEqual(['b','a','c'])
  })
  it('only uses a shop name when owner and ledger identity match',()=>{
    const row=entry('ref',1,1),ledger={ledger_id:'ledger-1',shop_id:'shop-1',shopkeeper_id:'owner-1',customer_id:'customer-1',records:[{record_hash:row.recordHash,envelope:{ledger_id:'ledger-1',id:'ref',shopkeeper_id:'owner-1',customer_id:'customer-1'}}]},shops=[{id:'shop-1',owner_id:'owner-1',name:'Corner Shop'}]
    expect(verifiedShopName(ledger,row,shops)).toBe('Corner Shop')
    expect(verifiedShopName(ledger,row,[{id:'shop-1',owner_id:'other',name:'Wrong Shop'}])).toBeNull()
    expect(verifiedShopName(ledger,{...row,ledgerId:'other'},shops)).toBeNull()
  })
  it('refuses shop labels when raw receipt binding is absent or participants mismatch',()=>{
    const row=entry('ref',1,1),shops=[{id:'shop-1',owner_id:'owner-1',name:'Corner Shop'}],ledger:any={ledger_id:'ledger-1',shop_id:'shop-1',shopkeeper_id:'owner-1',customer_id:'customer-1',records:[]}
    expect(verifiedShopName(ledger,row,shops)).toBeNull()
    ledger.records=[{record_hash:row.recordHash,envelope:{ledger_id:'ledger-1',id:'ref',shopkeeper_id:'someone-else',customer_id:'customer-1'}}]
    expect(verifiedShopName(ledger,row,shops)).toBeNull()
  })
})
