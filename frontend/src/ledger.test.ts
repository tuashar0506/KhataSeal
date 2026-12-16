import {describe,it,expect} from 'vitest'
import {applyFinancialEntry,assertAtCurrentHead,formatPaisa} from './ledger'

describe('client balance decision rules',()=>{
 it('formats every paisa exactly, including the safe-integer boundary',()=>{
  expect(formatPaisa(0).endsWith('0.00')).toBe(true)
  expect(formatPaisa(1).endsWith('0.01')).toBe(true)
  expect(formatPaisa(125050).endsWith('1,250.50')).toBe(true)
  expect(formatPaisa(Number.MAX_SAFE_INTEGER).endsWith('409.91')).toBe(true)
  expect(()=>formatPaisa(Number.MAX_SAFE_INTEGER+1)).toThrow(/safe integer/)
  expect(()=>formatPaisa(1.5)).toThrow(/safe integer/)
 })
 it('adds credit and reduces outstanding balance by repayment in integer paisa',()=>{
  expect(applyFinancialEntry(0,{version:1,kind:'credit',amount_paisa:12345,description:'sale',reverses:null})).toBe(12345)
  expect(applyFinancialEntry(12345,{version:1,kind:'repayment',amount_paisa:2345,description:'paid',reverses:null})).toBe(10000)
 })
 it('refuses overpayment, reversals and unsafe totals',()=>{
  expect(()=>applyFinancialEntry(100,{version:1,kind:'repayment',amount_paisa:101,description:'too much',reverses:null})).toThrow(/greater/)
  expect(()=>applyFinancialEntry(100,{version:1,kind:'reversal',amount_paisa:50,description:'reverse',reverses:'00000000-0000-4000-8000-000000000001'})).toThrow(/manual review/)
  expect(()=>applyFinancialEntry(Number.MAX_SAFE_INTEGER,{version:1,kind:'credit',amount_paisa:1,description:'unsafe',reverses:null})).toThrow(/unsafe/)
 })
 it('allows approval only at the exact current ledger sequence and head',()=>{
  const ledger={ledger_id:'00000000-0000-4000-8000-000000000001',sequence:3,head_hash:'a'.repeat(64)}
  assertAtCurrentHead({ledger_id:ledger.ledger_id,sequence:4,previous_hash:ledger.head_hash},ledger)
  expect(()=>assertAtCurrentHead({ledger_id:ledger.ledger_id,sequence:3,previous_hash:ledger.head_hash},ledger)).toThrow(/stale/)
  expect(()=>assertAtCurrentHead({ledger_id:ledger.ledger_id,sequence:4,previous_hash:'b'.repeat(64)},ledger)).toThrow(/stale/)
 })
})
