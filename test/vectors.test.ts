import { describe, expect, it } from 'vitest'
import { parseAcl } from '../src/acl'
import { computerIdFor, fromB64url, verifyEd25519 } from '../src/codec'
import { registry } from './harness'
import { publicAuthority, verifyCodyncSig } from '../src/sig'
import { vectors } from './harness'

describe('protocol vectors', () => {
  it('verifies the vector computer id, request signature and ACL bytes', async () => {
    const pub = fromB64url(vectors.keys.hostSignPub, 32)!
    expect(await computerIdFor(pub)).toBe(vectors.keys.computerId)
    const header = vectors.requestSig.header.replace(/^Codync-Sig:\s*/, '')
    const signed = await verifyCodyncSig(
      header,
      'GET',
      vectors.requestSig.authority,
      '/v1/relay/device/NHUPmL1Z_PyUbaRaqr6TOw?v=1',
      new Uint8Array(),
      vectors.requestSig.ts,
    )
    expect(signed?.kid).toBe(vectors.keys.deviceSignPub)
    expect(await verifyCodyncSig(header, 'GET', vectors.requestSig.authority, '/v1/relay/device/NHUPmL1Z_PyUbaRaqr6TOw?v=1', new Uint8Array(), vectors.requestSig.ts + 300_001)).toBeNull()

    expect(await registry().rememberNonce(signed!.kid, signed!.nonce, vectors.requestSig.ts)).toBe(true)
    expect(await registry().rememberNonce(signed!.kid, signed!.nonce, vectors.requestSig.ts)).toBe(false)

    const d = fromB64url(vectors.acl.d)!
    expect(await verifyEd25519(pub, fromB64url(vectors.acl.sig, 64)!, d)).toBe(true)
    const acl = parseAcl(d)
    expect(acl?.computerId).toBe(vectors.keys.computerId)
    expect(acl?.ver).toBe(1)
    expect(acl?.devices[0]?.dk).toBe(vectors.keys.deviceSignPub)
  })

  it('keeps a real port in the signed authority and drops the defaults', () => {
    expect(publicAuthority('https://Example.COM:8443')).toBe('example.com:8443')
    expect(publicAuthority('https://relay.example.com:443/')).toBe('relay.example.com')
    expect(publicAuthority('http://127.0.0.1:80')).toBe('127.0.0.1')
    expect(publicAuthority('http://127.0.0.1:443')).toBe('127.0.0.1:443')
    expect(publicAuthority('https://relay.example.com:80')).toBe('relay.example.com:80')
    expect(publicAuthority('http://[::1]:8788')).toBe('[::1]:8788')
    expect(() => publicAuthority('https://relay.example.com/path')).toThrow()
  })
})
