export type LedgerEntry = {
  recordHash: string
  ledgerId: string
  reference: string
  sequence: number
  createdAt: number
  kind: 'credit' | 'repayment'
  description: string
  amountPaisa: number
  balanceBefore: number
  balanceAfter: number
}

export function newestEntries<T extends {createdAt:number;sequence:number;reference:string}>(entries: T[]) {
  return [...entries].sort((a,b)=>b.createdAt-a.createdAt||b.sequence-a.sequence||b.reference.localeCompare(a.reference))
}

export function verifiedShopName(ledger:any, identity:{ledgerId:string;recordHash:string;reference:string}, shops:any[]) {
  if (identity.ledgerId !== ledger.ledger_id || !ledger.shopkeeper_id || !ledger.customer_id) return null
  const receipt=(ledger.records||[]).find((r:any)=>r.record_hash===identity.recordHash)
  const envelope=receipt?.envelope
  if (!envelope || envelope.ledger_id!==ledger.ledger_id || envelope.id!==identity.reference ||
      envelope.shopkeeper_id!==ledger.shopkeeper_id || envelope.customer_id!==ledger.customer_id) return null
  const shop=shops.find(s=>s.id===ledger.shop_id)
  if (!shop || shop.owner_id!==ledger.shopkeeper_id) return null
  return shop.name || null
}
