// Hardening: nonce accounting, replay, enrollment rationing, silent sockets, and what the DO refuses.

import { runDurableObjectAlarm, runInDurableObject } from 'cloudflare:test'
import { beforeEach, describe, expect, it } from 'vitest'
import {
  AUTHORITY,
  ORIGIN,
  TOKEN,
  ageSockets,
  call,
  devicePath,
  freshKey,
  hostSign,
  newHost,
  ref,
  registry,
  resetRelay,
  room,
  socket,
  upgrade,
  vectors,
} from './harness'
import { SELF } from 'cloudflare:test'

beforeEach(async () => {
  await resetRelay()
})

const nonceRows = () => runInDurableObject(registry(), (_, state) => state.storage.sql.exec('SELECT COUNT(*) AS n FROM nonces').one().n as number)

describe('signatures', () => {
  it('refuses an unknown key without storing its nonces, and refuses a replay', async () => {
    const outsider = freshKey()
    const body = { boxKey: ref.b64url(ref.boxKey().pub), name: 'Other', platform: 'linux', version: '2.24.0' }
    for (let i = 0; i < 3; i++) {
      expect((await call('GET', '/v1/host/state', { key: outsider })).status).toBe(404)
      expect((await call('POST', '/v1/host/register', { key: outsider, body })).status).toBe(403)
      expect((await upgrade('/v1/relay/host?v=1', outsider)).status).toBe(404)
    }
    expect(await nonceRows()).toBe(0)

    const host = await newHost()
    const state = await call('GET', '/v1/host/state', { key: host.sign, nonce: ref.b64url(ref.random(16)) })
    expect(state.status).toBe(200)
    // Same nonce again.
    const nonce = ref.b64url(ref.random(16))
    expect((await call('GET', '/v1/host/state', { key: host.sign, nonce })).status).toBe(200)
    expect((await call('GET', '/v1/host/state', { key: host.sign, nonce })).status).toBe(401)
  })

  it('forgets a nonce once its window passes', async () => {
    const host = await newHost()
    const nonce = ref.b64url(ref.random(16))
    const at = Date.now()
    expect(await registry().rememberNonce(vectors.keys.hostSignPub, nonce, at)).toBe(true)
    expect(await registry().rememberNonce(vectors.keys.hostSignPub, nonce, at)).toBe(false)
    expect(await registry().rememberNonce(vectors.keys.hostSignPub, nonce, at + 600_001)).toBe(true)
  })

  it('does not verify a signature made for another relay address', async () => {
    const key = freshKey()
    const body = { boxKey: ref.b64url(ref.boxKey().pub), name: 'Other', platform: 'linux', version: '2.24.0' }
    // A signature made for another relay never verifies here, whatever `Host` the request carried.
    expect((await call('POST', '/v1/host/register', { key, body, token: TOKEN, authority: 'other.example' })).status).toBe(401)
    expect((await call('POST', '/v1/host/register', { key, body, token: TOKEN })).status).toBe(200)
  })
  it('accepts an address configured as an alias, and names the ones it accepts', async () => {
    const key = freshKey()
    const body = { boxKey: ref.b64url(ref.boxKey().pub), name: 'Other', platform: 'linux', version: '2.24.0' }
    expect((await call('POST', '/v1/host/register', { key, body, token: TOKEN, authority: 'relay-alias.test' })).status).toBe(200)
    const refused = await call('POST', '/v1/host/register', { key: freshKey(), body, token: TOKEN, authority: 'other.example' })
    expect(refused.status).toBe(401)
    // A silent reconnect loop is worse than a 401: say which addresses would verify.
    expect(refused.body.error.message).toContain('relay.test')
    expect(refused.body.error.message).toContain('relay-alias.test')
  })

  it('spends a nonce only on the room that accepts the socket', async () => {
    const host = await newHost()
    const nonce = ref.b64url(ref.random(16))
    const first = await upgrade('/v1/relay/host?v=1', host.sign, { nonce })
    expect(first.status).toBe(101)
    expect((await upgrade('/v1/relay/host?v=1', host.sign, { nonce })).status).toBe(401)
    first.sock!.ws.close()
  })
})

describe('enrollment rationing', () => {
  it('counts wrong-token attempts apart from new enrollments', async () => {
    const key = ref.signKey(ref.unb64url(vectors.keys.hostSignSeed))
    await newHost(key)
    const body = { boxKey: ref.b64url(ref.boxKey().pub), name: 'x', platform: 'linux', version: '1' }
    // A known computer refreshes with no token, however many wrong ones arrived.
    for (let i = 0; i < 30; i++) expect((await call('POST', '/v1/host/register', { key: freshKey(), body, token: 'nope' })).status).toBe(403)
    expect((await call('POST', '/v1/host/register', { key: freshKey(), body, token: 'nope' })).status).toBe(429)
    expect((await call('POST', '/v1/host/register', { key, body })).status).toBe(200)
    // The right token still enrolls: wrong-token attempts used only their own window.
    expect((await call('POST', '/v1/host/register', { key: freshKey(), body, token: TOKEN })).status).toBe(200)
  })

  it('disables and forgets a computer through the operator route', async () => {
    const host = await newHost()
    const call2 = (body: unknown, token = TOKEN) => call('POST', `/v1/admin/computers/${host.cid}`, { body, token })
    expect((await call2({ status: 'disabled' }, 'nope')).status).toBe(403)
    const listed = await call('GET', '/v1/admin/computers', { token: TOKEN })
    expect(listed.body.computers.map((c: { id: string }) => c.id)).toEqual([host.cid])
    expect((await call('GET', '/v1/admin/computers')).status).toBe(403)
    expect((await call2({ status: 'paused' })).status).toBe(400)
    expect((await call('POST', '/v1/admin/computers/NOPE', { body: { status: 'disabled' }, token: TOKEN })).status).toBe(404)
    expect((await call2({ status: 'disabled' })).status).toBe(200)
    expect((await upgrade('/v1/relay/host?v=1', host.sign)).status).toBe(403)
    expect((await call2({ status: 'active' })).status).toBe(200)
    expect((await upgrade('/v1/relay/host?v=1', host.sign)).status).toBe(101)
    expect((await call2({ forget: true })).status).toBe(200)
    expect((await call('GET', '/v1/host/state', { key: host.sign })).status).toBe(404)
  })

  it('keeps a disabled computer out for good', async () => {
    const host = await newHost()
    expect(await registry().setStatus(host.cid, 'disabled')).toBe(true)
    expect((await call('GET', '/v1/host/state', { key: host.sign })).status).toBe(404)
    expect((await upgrade('/v1/relay/host?v=1', host.sign)).status).toBe(403)
    expect((await upgrade(devicePath(host), freshKey())).status).toBe(404)
    const body = { boxKey: ref.b64url(host.box.pub), name: 'Mac', platform: 'macos', version: '2.24.0' }
    expect((await call('POST', '/v1/host/register', { key: host.sign, body, token: TOKEN })).status).toBe(403)
  })
})

describe('the room refuses anything the Worker did not build', () => {
  it('is 404 without the internal header, and on an unknown path', async () => {
    const host = await newHost()
    const stub = room(host.cid)
    expect((await stub.fetch('https://do/relay/host', { headers: { Upgrade: 'websocket' } })).status).toBe(404)
    const key = ref.b64url(ref.random(32))
    const headers = { 'X-Codync-Internal': '1', 'X-Codync-Key': key, 'X-Codync-Nonce': ref.b64url(ref.random(16)) }
    expect((await stub.fetch('https://do/other', { headers })).status).toBe(404)
    expect((await stub.fetch('https://do/relay/other', { headers })).status).toBe(404)
  })

  it('keeps /internal/* and /relay unreachable from outside', async () => {
    for (const path of ['/internal/block', '/v1/relay/internal/block', '/relay']) {
      const res = await SELF.fetch(`${ORIGIN}${path}`, { method: 'POST', headers: { 'X-Codync-Internal': '1' }, body: '{}' })
      expect(res.status, path).not.toBe(200)
    }
  })
})

describe('silent sockets', () => {
  it('retires a silent host: devices see it offline and the socket closes', async () => {
    const host = await newHost()
    const device = ref.signKey()
    const hostWs = await socket('/v1/relay/host?v=1', host.sign)
    hostWs.send(ref.aclMessage(host.sign, { v: 1, computerId: host.cid, ver: 1, devices: [{ dk: ref.b64url(device.pub), grant: null }], offers: [] }))
    await hostWs.nextT('acl.ok')
    hostWs.send({ t: 'ready' })
    const dev = await socket(devicePath(host), device)
    expect(await dev.nextT('presence')).toMatchObject({ online: true })
    await ageSockets(host.cid, 'host')
    await runDurableObjectAlarm(room(host.cid))
    expect(await dev.nextT('presence')).toMatchObject({ online: false })
    await runDurableObjectAlarm(room(host.cid))
    expect(await hostWs.closed()).toBe(1011)
  })

  it('keeps a device socket that answers a ping', async () => {
    const host = await newHost()
    const device = ref.signKey()
    const hostWs = await socket('/v1/relay/host?v=1', host.sign)
    hostWs.send(ref.aclMessage(host.sign, { v: 1, computerId: host.cid, ver: 1, devices: [{ dk: ref.b64url(device.pub), grant: null }], offers: [] }))
    await hostWs.nextT('acl.ok')
    hostWs.send({ t: 'ready' })
    const dev = await socket(devicePath(host), device)
    await dev.nextT('presence')
    await ageSockets(host.cid)
    // The exact ping string: the runtime answers it and stamps the socket, so it is not silent.
    dev.send('{"t":"ping"}')
    expect(await dev.nextT('pong')).toEqual({ t: 'pong' })
    await runDurableObjectAlarm(room(host.cid))
    dev.send('{"t":"ping"}')
    expect(await dev.nextT('pong')).toEqual({ t: 'pong' })
    hostWs.ws.close()
  })

  it('closes a pairing socket once its offer expires', async () => {
    const host = await newHost()
    const offer = ref.b64url(ref.random(16))
    const hostWs = await socket('/v1/relay/host?v=1', host.sign)
    hostWs.send(ref.aclMessage(host.sign, { v: 1, computerId: host.cid, ver: 1, devices: [], offers: [{ id: offer, exp: Date.now() + 60_000 }] }))
    await hostWs.nextT('acl.ok')
    const pairing = await socket(devicePath(host, offer), freshKey())
    // The offer's expiry (or the 120 s window) is the pairing socket's deadline; backdate it.
    await runInDurableObject(room(host.cid), (_, state) => {
      for (const ws of state.getWebSockets('device')) ws.serializeAttachment({ ...ws.deserializeAttachment(), until: Date.now() - 1 })
    })
    await runDurableObjectAlarm(room(host.cid))
    expect(await pairing.closed()).toBe(4410)
    hostWs.ws.close()
  })
})
