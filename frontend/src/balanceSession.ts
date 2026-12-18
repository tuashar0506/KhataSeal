export class BalanceSession {
  private account: string | null = null
  private key: CryptoKey | null = null
  private generation = 0
  private visible = false

  get isVisible() { return this.visible }
  get isUnlocked() { return this.key !== null }
  get keyForCurrentAccount() { return this.key }
  get currentAccount() { return this.account }
  get version() { return this.generation }

  unlock(account: string, key: CryptoKey) {
    this.account = account
    this.key = key
    this.visible = true
    this.generation++
  }
  beginUnlock(account: string) {
    this.generation++
    this.account = account
    this.key = null
    this.visible = false
    return this.generation
  }
  completeUnlock(version: number, account: string, key: CryptoKey) {
    if (this.generation !== version || this.account !== account || this.key !== null) return false
    this.key = key
    this.visible = true
    this.generation++
    return true
  }
  isAttemptCurrent(version: number, account: string) {
    return this.generation === version && this.account === account && this.key === null
  }
  setVisible(value: boolean) { this.visible = value && this.key !== null }
  beginReload() { this.generation++; return this.generation }
  isCurrent(version: number, account: string) { return this.generation === version && this.account === account && this.key !== null }
  fail(version: number, account: string) {
    if (!this.isCurrent(version, account)) return false
    this.lock()
    return true
  }
  lock() { this.key = null; this.account = null; this.visible = false; this.generation++ }
  resetAccount(account: string | null) {
    if (this.account !== account) this.lock()
  }
}
