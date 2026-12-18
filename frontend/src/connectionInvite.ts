export type InviteFragment =
  | {kind:'none'}
  | {kind:'valid';token:string}
  | {kind:'invalid'}

const TOKEN=/^[A-Za-z0-9_-]{43}$/

export function parseInviteFragment(hash:string):InviteFragment {
  if (!hash.startsWith('#connect=')) return {kind:'none'}
  let value:string
  try { value=decodeURIComponent(hash.slice('#connect='.length)) } catch { return {kind:'invalid'} }
  return TOKEN.test(value)?{kind:'valid',token:value}:{kind:'invalid'}
}

export function invitationLink(origin:string,token:string) {
  if (!TOKEN.test(token)) throw new Error('Invalid invitation token.')
  return `${origin.replace(/\/$/,'')}/#connect=${encodeURIComponent(token)}`
}

export function clearInviteFragment(history:Pick<History,'replaceState'>,location:Pick<Location,'pathname'|'search'>) {
  history.replaceState(null,'',`${location.pathname}${location.search}`)
}
