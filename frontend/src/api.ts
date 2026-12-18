export class ApiError extends Error {
  constructor(message:string, readonly status?:number, options?:ErrorOptions) {
    super(message,options)
    this.name='ApiError'
  }
}

export async function api<T=any>(path:string, init:RequestInit={}):Promise<T>{
  const csrf=document.cookie.split('; ').find(x=>x.startsWith('khata_csrf='))?.split('=').slice(1).join('=')
  const headers=new Headers(init.headers); if(init.body) headers.set('Content-Type','application/json')
  if(csrf&&init.method&&init.method!=='GET') headers.set('X-CSRF-Token',decodeURIComponent(csrf))
  let res:Response
  try {
    res=await fetch('/api'+path,{...init,headers,credentials:'same-origin'})
  } catch(cause) {
    throw new ApiError('Cannot reach the KhataSeal server. Check your connection and make sure the application is running, then try again.',undefined,{cause})
  }
  if(!res.ok){
    const body=await res.json().catch(()=>({}))
    const fallback=res.status>=500?`The KhataSeal server is temporarily unavailable (HTTP ${res.status}). Check that the API is running, then try again.`:`Request failed (${res.status})`
    throw new ApiError(typeof body?.detail==='string'?body.detail:fallback,res.status)
  }
  if(res.status===204)return undefined as T
  const body=await res.json()
  if(path==='/trust'){
    const pem=String(body.root_certificate||''),der=Uint8Array.from(atob(pem.replace(/-----[^-]+-----/g,'').replace(/\s/g,'')),c=>c.charCodeAt(0))
    if(!der.length)throw new Error('Trust root missing; integrity check failed.')
    const digest=await crypto.subtle.digest('SHA-256',der),fingerprint=Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,'0')).join(':').toUpperCase(),key='khataseal:trust-root-sha256:v1'
    const pinned=localStorage.getItem(key)
    if(pinned&&pinned!==fingerprint)throw new Error(`INTEGRITY WARNING: the trusted root certificate changed. Expected ${pinned}; received ${fingerprint}. Trust is blocked; never replace this pin automatically.`)
    if(!pinned)localStorage.setItem(key,fingerprint)
    body.root_fingerprint=fingerprint
    body.first_delivery=!pinned
  }
  return body
}
