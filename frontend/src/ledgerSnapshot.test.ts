import {describe,expect,it} from 'vitest'
import {LedgerSnapshotLifecycle} from './ledgerSnapshot'
import {BalanceSession} from './balanceSession'

function deferred<T>() {
  let resolve!: (value:T)=>void
  let reject!: (error:Error)=>void
  const promise=new Promise<T>((res,rej)=>{resolve=res;reject=rej})
  return {promise,resolve,reject}
}
describe('accepted ledger snapshot lifecycle',()=>{
  it('keeps a fresh fetch through lock, while the crypto session can remain hidden',async()=>{
    const state=new LedgerSnapshotLifecycle<string>(),session=new BalanceSession(),fetchB=deferred<string[]>(),id=state.begin('acct')
    const work=fetchB.promise.then(ledgers=>state.commit(id,'acct',ledgers))
    session.lock()
    fetchB.resolve(['ledger-B'])
    await work
    expect(state.isReady).toBe(true)
    expect(session.isUnlocked).toBe(false)
    expect(state.accepted?.ledgers).toEqual(['ledger-B'])
  })
  it('blocks show during refresh and exposes only the accepted current snapshot',()=>{
    const state=new LedgerSnapshotLifecycle<string>(),session=new BalanceSession(),first=state.begin('acct')
    state.commit(first,'acct',['ledger-A'])
    const refresh=state.begin('acct')
    expect(state.isReady).toBe(false)
    expect(state.accepted).toBeNull()
    expect(session.isUnlocked).toBe(false)
    state.commit(refresh,'acct',['ledger-B'])
    expect(state.accepted?.ledgers).toEqual(['ledger-B'])
  })
  it('allows pending unlock work only against a still-current accepted snapshot',()=>{
    const state=new LedgerSnapshotLifecycle<string>(),session=new BalanceSession(),a=state.begin('acct')
    state.commit(a,'acct',['ledger-A'])
    const unlockAttempt=session.beginUnlock('acct')
    const pending=state.accepted
    const b=state.begin('acct')
    session.beginReload()
    expect(session.completeUnlock(unlockAttempt,'acct',{} as CryptoKey)).toBe(false)
    expect(state.isCurrent(pending!.requestId,'acct')).toBe(false)
    state.commit(b,'acct',['ledger-B'])
    expect(state.accepted?.ledgers).toEqual(['ledger-B'])
  })
  it('only newest overlapping load commits and old errors are ignored',async()=>{
    const state=new LedgerSnapshotLifecycle<string>(),a=deferred<string[]>(),b=deferred<string[]>()
    const idA=state.begin('acct'),jobA=a.promise.then(v=>state.commit(idA,'acct',v),()=>state.fail(idA,'acct'))
    const idB=state.begin('acct'),jobB=b.promise.then(v=>state.commit(idB,'acct',v),()=>state.fail(idB,'acct'))
    b.resolve(['new']);await jobB
    a.reject(new Error('old failure'));await jobA
    expect(state.isReady).toBe(true)
    expect(state.accepted?.ledgers).toEqual(['new'])
  })
  it('leaves readiness false on latest failure and blocks data after account switch',()=>{
    const state=new LedgerSnapshotLifecycle<string>(),a=state.begin('acct-A')
    state.commit(a,'acct-A',['old'])
    const request=state.begin('acct-A')
    state.invalidate('acct-B')
    expect(state.commit(request,'acct-A',['stale'])).toBe(false)
    const b=state.begin('acct-B')
    expect(state.fail(b,'acct-B')).toBe(true)
    expect(state.isReady).toBe(false)
    expect(state.accepted).toBeNull()
  })
  it('ignores a stale verification failure after lock and a newer unlock on the same snapshot',async()=>{
    const state=new LedgerSnapshotLifecycle<string>(),session=new BalanceSession(),id=state.begin('acct')
    state.commit(id,'acct',['current-ledger'])
    session.unlock('acct',{} as CryptoKey)
    const cryptoVersion=session.beginReload(),verification=deferred<number>()
    const oldCheck=verification.promise.catch(()=>{
      if(state.isCurrent(id,'acct')&&session.isCurrent(cryptoVersion,'acct'))session.fail(cryptoVersion,'acct')
    })
    session.lock()
    const attempt=session.beginUnlock('acct')
    expect(session.completeUnlock(attempt,'acct',{} as CryptoKey)).toBe(true)
    verification.reject(new Error('old verification failed'))
    await oldCheck
    expect(state.isReady).toBe(true)
    expect(state.accepted?.ledgers).toEqual(['current-ledger'])
    expect(session.isUnlocked).toBe(true)
  })
})
