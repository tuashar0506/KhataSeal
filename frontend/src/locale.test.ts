import {describe,it,expect} from 'vitest'
import {createInstance} from 'i18next'
import {initializeI18n,resources} from './i18n'
describe('English and Nepali interface parity',()=>{
 it('has the same translation keys for both languages',()=>{
  expect(Object.keys(resources.en.translation).sort()).toEqual(Object.keys(resources.ne.translation).sort())
 })
  it('provides every bill and recent-activity label in both locales',()=>{
  const required=['privateEntry','encryptedEntry','openBill','closeBill','downloadReceipt','verifiedReceipt','verifiedBalances','shopUnavailable','untitledEntry','entryAmount','balanceBefore','balanceAfter','reference','sequence','billDisclaimer','technicalDetails','billShopMetadataNote','recordHash','signatureStatus','signaturesVerified','close','noActivityYet','connectForActivity']
  for(const locale of ['en','ne'] as const){
   for(const key of required){
    expect(resources[locale].translation[key as keyof typeof resources.en.translation],`${locale}.${key}`).toEqual(expect.any(String))
    expect(resources[locale].translation[key as keyof typeof resources.en.translation].trim(),`${locale}.${key}`).not.toBe('')
   }
  }
  })
 it('provides profile and connection-invitation labels in both locales',()=>{
  const required=['profileTitle','profileSubtitle','profileName','profileNameHint','profileEmail','profileEmailHint','profileNameError','profileSaved','saveProfile','profile','retry','inviteLinkTitle','inviteSignInHelp','inviteCancel','inviteInvalid','inviteExpired','inviteUsed','inviteCustomerOnly','inviteOwner','invitePreviewCaution','inviteAlreadyConnected','inviteConfirm','inviteConnected','inviteCreateHelp','inviteGenerate','inviteGenerateAnother','inviteQrAlt','inviteBearerNotice','inviteShareLink','inviteCopy','inviteCopied','inviteCopyFallback','inviteOpen','createShopBeforeInvite','connectByEmail','emailInviteHelp','acceptConnection']
  for(const locale of ['en','ne'] as const){
   for(const key of required){
    expect(resources[locale].translation[key as keyof typeof resources.en.translation],`${locale}.${key}`).toEqual(expect.any(String))
    expect(resources[locale].translation[key as keyof typeof resources.en.translation].trim(),`${locale}.${key}`).not.toBe('')
   }
  }
 })
})
describe('locale reload initialization',()=>{
 it('restores stored Nepali before rendering and keeps html lang in sync',async()=>{
  const values=new Map([['ks-language','ne']]),storage={getItem:(key:string)=>values.get(key)||null,setItem:(key:string,value:string)=>{values.set(key,value)}},doc={documentElement:{lang:'en'}}
  const instance=createInstance()
  await initializeI18n(instance,storage,doc)
  expect(instance.resolvedLanguage).toBe('ne')
  expect(doc.documentElement.lang).toBe('ne')
  expect(values.get('ks-language')).toBe('ne')
 })
 it('normalizes unsupported saved locale values to English',async()=>{
  const values=new Map([['ks-language','xx']]),storage={getItem:(key:string)=>values.get(key)||null,setItem:(key:string,value:string)=>{values.set(key,value)}},doc={documentElement:{lang:'ne'}}
  await initializeI18n(createInstance(),storage,doc)
  expect(doc.documentElement.lang).toBe('en')
  expect(values.get('ks-language')).toBe('en')
 })
})
