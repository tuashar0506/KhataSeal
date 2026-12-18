import {describe,expect,it} from 'vitest'
import {balancePresentation,verifiedAggregate} from './balancePresentation'

describe('balance presentation',()=>{
  it('labels a positive shopkeeper balance as money to collect',()=>{
    expect(balancePresentation('shopkeeper',125)).toEqual({tone:'collect',label:'balanceCollect'})
  })
  it('labels a positive customer balance as left to pay',()=>{
    expect(balancePresentation('customer',125)).toEqual({tone:'payable',label:'balancePayable'})
  })
  it('only calls a verified zero balance settled',()=>{
    expect(balancePresentation('customer',0)).toEqual({tone:'settled',label:'balanceSettled'})
    expect(balancePresentation('shopkeeper',null).tone).toBe('unknown')
  })
  it('keeps missing or invalid balances unknown',()=>{
    expect(balancePresentation('customer',undefined).tone).toBe('unknown')
    expect(balancePresentation('customer',Number.NaN).tone).toBe('unknown')
    expect(balancePresentation('customer',-1).tone).toBe('unknown')
  })
  it('does not aggregate no ledgers or partially verified ledgers',()=>{
    expect(verifiedAggregate([],{})).toBeNull()
    expect(verifiedAggregate(['a','b'],{a:0})).toBeNull()
    expect(verifiedAggregate(['a','b'],{a:0,b:20})).toBe(20)
  })
})
