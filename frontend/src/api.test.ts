import {afterEach,beforeEach,describe,expect,it,vi} from 'vitest'
import {api,ApiError} from './api'

describe('API connectivity and request boundaries',()=>{
  const fetchMock=vi.fn<typeof fetch>()
  beforeEach(()=>{
    vi.stubGlobal('document',{cookie:'khata_csrf=csrf-token'})
    vi.stubGlobal('fetch',fetchMock)
  })
  afterEach(()=>{
    vi.unstubAllGlobals()
    vi.resetAllMocks()
  })
  it('explains network failures without retrying a mutation or losing its cause',async()=>{
    const cause=new TypeError('NetworkError when attempting to fetch resource.')
    fetchMock.mockRejectedValue(cause)
    const error=await api('/auth/login',{method:'POST',body:'{}'}).catch(error=>error)
    expect(error).toBeInstanceOf(ApiError)
    expect(error.message).toContain('Cannot reach the KhataSeal server')
    expect(error.status).toBeUndefined()
    expect(error.cause).toBe(cause)
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })
  it('distinguishes an expired or absent session from an outage',async()=>{
    fetchMock.mockResolvedValue(new Response('{"detail":"authentication required"}',{status:401}))
    await expect(api('/auth/me')).rejects.toMatchObject({status:401,message:'authentication required'})
  })
  it('preserves same-origin cookies and CSRF headers on writes',async()=>{
    fetchMock.mockResolvedValue(new Response(null,{status:204}))
    await expect(api('/auth/logout',{method:'POST'})).resolves.toBeUndefined()
    const [url,init]=fetchMock.mock.calls[0]
    expect(url).toBe('/api/auth/logout')
    expect(init?.credentials).toBe('same-origin')
    expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('csrf-token')
  })
  it('keeps origin/CSRF rejection messages and does not hide them as connectivity errors',async()=>{
    fetchMock.mockResolvedValue(new Response('{"detail":"cross-origin request"}',{status:403}))
    await expect(api('/shops',{method:'POST',body:'{}'})).rejects.toMatchObject({status:403,message:'cross-origin request'})
  })
  it('falls back to HTTP status for structured or non-JSON error responses',async()=>{
    fetchMock.mockResolvedValueOnce(new Response('{"detail":[{"msg":"invalid"}]}',{status:422}))
    await expect(api('/shops')).rejects.toMatchObject({status:422,message:'Request failed (422)'})
    fetchMock.mockResolvedValueOnce(new Response('upstream unavailable',{status:502}))
    await expect(api('/auth/me')).rejects.toMatchObject({status:502,message:expect.stringContaining('temporarily unavailable (HTTP 502)')})
  })
})
