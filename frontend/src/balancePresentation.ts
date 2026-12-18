export type LedgerRole = 'shopkeeper' | 'customer'
export type BalanceTone = 'unknown' | 'settled' | 'collect' | 'payable'

export function balancePresentation(role: LedgerRole, balance: number | null | undefined) {
  if (balance === null || balance === undefined || !Number.isFinite(balance) || balance < 0) {
    return { tone: 'unknown' as const, label: 'balanceUnknown' as const }
  }
  if (balance === 0) return { tone: 'settled' as const, label: 'balanceSettled' as const }
  return role === 'shopkeeper'
    ? { tone: 'collect' as const, label: 'balanceCollect' as const }
    : { tone: 'payable' as const, label: 'balancePayable' as const }
}

export function verifiedAggregate(
  ledgerIds: string[],
  balances: Record<string, number> | null | undefined,
): number | null {
  if (!ledgerIds.length || !balances) return null
  let total = 0
  for (const id of ledgerIds) {
    const balance = balances[id]
    if (!Number.isFinite(balance) || balance < 0) return null
    total += balance
    if (!Number.isFinite(total)) return null
  }
  return total
}
