export type LedgerSnapshot<T> = { requestId: number; account: string; ledgers: T[] }

/** Separates network snapshot freshness from crypto-key session generations. */
export class LedgerSnapshotLifecycle<T> {
  private requestId = 0
  private account: string | null = null
  private snapshot: LedgerSnapshot<T> | null = null
  private ready = false

  begin(account: string) {
    this.account = account
    this.snapshot = null
    this.ready = false
    return ++this.requestId
  }
  invalidate(account: string | null = null) {
    this.requestId++
    this.account = account
    this.snapshot = null
    this.ready = false
  }
  commit(requestId: number, account: string, ledgers: T[]) {
    if (!this.isCurrent(requestId, account)) return false
    this.snapshot = {requestId, account, ledgers}
    this.ready = true
    return true
  }
  fail(requestId: number, account: string) {
    if (!this.isCurrent(requestId, account)) return false
    this.snapshot = null
    this.ready = false
    return true
  }
  isCurrent(requestId: number, account: string) {
    return this.requestId === requestId && this.account === account
  }
  get accepted() { return this.snapshot }
  get isReady() { return this.ready }
}
