import {describe,expect,it} from 'vitest'
import {clearInviteFragment,invitationLink,parseInviteFragment} from './connectionInvite'
const token='A'.repeat(43)
describe('connection invitation links',()=>{
 it('accepts exactly a URL-safe 32-byte encoded token in the fragment',()=>{
  expect(token).toHaveLength(43)
  expect(parseInviteFragment(`#connect=${token}`)).toEqual({kind:'valid',token})
  expect(parseInviteFragment('#connect=bad.token')).toEqual({kind:'invalid'})
  expect(parseInviteFragment('#other=value')).toEqual({kind:'none'})
 })
 it('keeps the bearer token in the fragment only and adds no personal information',()=>{
  const link=invitationLink('https://khata.example/',token),url=new URL(link)
  expect(url.hash).toBe(`#connect=${token}`)
  expect(url.search).toBe('')
  expect(url.pathname).toBe('/')
  expect(link).not.toContain('@')
 })
 it('removes an invite without navigating when safely clearing its fragment',()=>{
  let replaced=''
  clearInviteFragment({replaceState:(_data:unknown,_title:string,url?:string|URL|null)=>{replaced=String(url)} } as any,{pathname:'/app',search:'?lang=en'})
  expect(replaced).toBe('/app?lang=en')
 })
})
