// The Worker routes and the room DO: enrollment, admission, ACL, presence, forwarding, mailbox, limits.

import { runDurableObjectAlarm, runInDurableObject, SELF } from 'cloudflare:test'
import { beforeEach, describe, expect, it } from 'vitest'
import { PING } from '../src/room'
import {
  AUTHORITY,
  ORIGIN,
  TOKEN,
  acl,
  ageSockets,
  call,
  devicePath,
  freshKey,
  hostSocket,
  hostSign,
  newHost,
  ref,
  registry,
  resetRelay,
  room,
  sleep,
  socket,
  upgrade,
  vectors,
  type TestHost,
} from './harness'
beforeEach(async () => {
  await resetRelay()
})

const dkOf = (k: ref.SignKey) => ref.b64url(k.pub)
const blob = (host: TestHost, device: ref.SignKey, nonce: string) =>
  ref.b64url(
    ref.sealMailbox(device, host.sign.pub, host.box.pub, nonce, JSON.stringify({ m: 'send', b: { botId: 'b1', text: 'hi', clientNonce: nonce }, ts: Date.now() })),
  )

/** A host with one authorized (local) device, both connected; the host is ready unless told otherwise. */
async function pair(o: { ready?: boolean } = {}) {
  const host = await newHost()
  const device = ref.signKey()
  const hostWs = await hostSocket(host, [{ dk: dkOf(device), grant: null }], o)
  const dev = await socket(devicePath(host), device)
  return { host, device, hostWs, dev }
}

describe('routing', () => {
  it('serves /health and the routes a private relay does not have', async () => {
    expect((await call('GET', '/health')).body).toEqual({ ok: true })
    for (const [method, route] of [
      ['POST', '/v1/host/screen-ice'],
      ['POST', '/v1/host/unclaim'],
      ['POST', '/v1/host/grants/g/revoke'],
      ['POST', `/v1/hooks/${vectors.keys.computerId}/h`],
      ['GET', '/v1/me'],
    ]) {
      const res = await call(method!, route!)
      expect(res.status, route).toBe(404)
      expect(res.body.error.code).toBe('notFound')
    }
  })

  it('validates version, computerId and pair before touching a room', async () => {
    const key = freshKey()
    const host = await newHost()
    expect((await upgrade(`/v1/relay/device/${host.cid}?v=2`, key)).status).toBe(426)
    expect((await upgrade(`/v1/relay/device/${host.cid}`, key)).body.error.code).toBe('upgradeRequired')
    expect((await upgrade('/v1/relay/device/short?v=1', key)).status).toBe(400)
    expect((await upgrade('/v1/relay/host?v=1', key)).status).toBe(404)
  })

  it('requires registration for the host and a known, active computer for devices', async () => {
    const stranger = freshKey()
    expect((await upgrade('/v1/relay/host?v=1', stranger)).status).toBe(404)
    expect((await upgrade(`/v1/relay/device/${ref.computerId(stranger.pub)}?v=1`, freshKey())).status).toBe(404)
    // Registered but never connected: no ACL yet.
    const host = await newHost()
    const d = await upgrade(devicePath(host), freshKey())
    expect(d.status).toBe(404)
    expect(d.body.error.code).toBe('unknownComputer')
    await registry().setStatus(host.cid, 'disabled')
    expect((await upgrade('/v1/relay/host?v=1', host.sign)).status).toBe(403)
    expect((await upgrade(devicePath(host), freshKey())).status).toBe(404)
  })

  it('rejects a replayed upgrade signature and one made for another relay', async () => {
    const host = await newHost()
    const nonce = ref.b64url(ref.random(16))
    const first = await upgrade('/v1/relay/host?v=1', host.sign, { nonce })
    expect(first.status).toBe(101)
    expect((await upgrade('/v1/relay/host?v=1', host.sign, { nonce })).status).toBe(401)
    expect((await upgrade('/v1/relay/host?v=1', host.sign, { authority: 'other.example' })).status).toBe(401)
    first.sock!.ws.close()
  })
})

describe('enrollment', () => {
  it('registers with the token, refreshes without it, and serves an empty state', async () => {
    const host = await newHost()
    expect(host.cid).toBe(ref.computerId(host.sign.pub))
    const body = { boxKey: ref.b64url(host.box.pub), name: 'Studio', platform: 'macos', version: '2.24.0' }
    const refresh = await call('POST', '/v1/host/register', { key: host.sign, body })
    expect(refresh.status).toBe(200)
    expect(refresh.body).toEqual({ computerId: host.cid, owned: false })
    expect(await registry().countComputers()).toBe(1)
    expect((await call('GET', '/v1/host/state', { key: host.sign })).body).toEqual({ owner: null, grants: [], requests: [] })
  })

  it('needs the token for a new key, and refuses a bad signature', async () => {
    const outsider = freshKey()
    const body = { boxKey: ref.b64url(ref.boxKey().pub), name: 'Other', platform: 'linux', version: '2.24.0' }
    expect((await call('POST', '/v1/host/register', { key: outsider, body })).status).toBe(403)
    expect((await call('POST', '/v1/host/register', { key: outsider, body, token: 'not-the-token' })).status).toBe(403)
    expect(await registry().countComputers()).toBe(0)
    expect((await call('POST', '/v1/host/register', { key: outsider, body, token: TOKEN })).status).toBe(200)
    expect(await registry().countComputers()).toBe(1)
    // No signature at all, and a signature over a different body.
    expect((await call('POST', '/v1/host/register', { body, token: TOKEN })).status).toBe(401)
    const signed = ref.signRequest(outsider, { method: 'POST', authority: AUTHORITY, pathAndQuery: '/v1/host/register', body: ref.enc.encode(JSON.stringify({ ...body, name: 'Mac' })) })
    expect((await call('POST', '/v1/host/register', { body, token: TOKEN, headers: { 'Codync-Sig': signed } })).status).toBe(401)
    expect((await call('GET', '/v1/host/state', { key: outsider, nonce: 'A'.repeat(20) })).status).toBe(401)
  })

  it('rejects a body over the limit and a bad platform', async () => {
    const key = freshKey()
    const over = await call('POST', '/v1/host/register', { key, token: TOKEN, body: 'a'.repeat(64 * 1024 + 1), headers: { 'Content-Type': 'application/json' } })
    expect(over.status).toBe(400)
    expect(over.body).toEqual({ error: { code: 'badRequest', message: 'Body too large' } })
    const bad = await call('POST', '/v1/host/register', { key, token: TOKEN, body: { boxKey: ref.b64url(ref.boxKey().pub), name: 'x', platform: 'beos', version: '1' } })
    expect(bad.status).toBe(400)
  })

  it('stops new enrollments at the cap and at the per-minute limit', async () => {
    const keys = Array.from({ length: 5 }, () => freshKey())
    const body = { boxKey: ref.b64url(ref.boxKey().pub), name: 'x', platform: 'linux', version: '1' }
    // The test config caps this relay at 4 computers.
    for (const key of keys.slice(0, 4)) expect((await call('POST', '/v1/host/register', { key, body, token: TOKEN })).status).toBe(200)
    expect((await call('POST', '/v1/host/register', { key: keys[4]!, body, token: TOKEN })).status).toBe(403)
    // Six more attempts in the same minute: the wrong-token window (30) has room, the new-enrollment one is full.
    for (const key of keys.slice(0, 4)) expect((await call('POST', '/v1/host/register', { key, body })).status).toBe(200)
    expect((await call('POST', '/v1/host/register', { key: freshKey(), body, token: 'nope' })).status).toBe(403)
  })
})

describe('ACL', () => {
  it('accepts the vector ACL and enforces monotonic versions', async () => {
    const host = await newHost(hostSign(), ref.boxKey(ref.unb64url('AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI')))
    const ws = await socket('/v1/relay/host?v=1', host.sign)
    ws.send({ t: 'acl', d: vectors.acl.d, sig: vectors.acl.sig })
    expect(await ws.nextT('acl.ok')).toEqual({ t: 'acl.ok', ver: 1 })
    ws.send({ t: 'acl', d: vectors.acl.d, sig: vectors.acl.sig })
    expect(await ws.next()).toEqual({ t: 'error', code: 'staleVersion', ver: 1 })
    ws.send({ t: 'acl', d: vectors.acl.d, sig: ref.b64url(ref.random(64)) })
    expect(await ws.next()).toEqual({ t: 'error', code: 'badAcl', ver: 1 })
    // Signed by the host but for another computer.
    ws.send(ref.aclMessage(host.sign, { v: 1, computerId: 'A'.repeat(22), ver: 5, devices: [], offers: [] }))
    expect(await ws.next()).toEqual({ t: 'error', code: 'badAcl', ver: 1 })
    // Signed by someone else.
    ws.send(ref.aclMessage(ref.signKey(), { v: 1, computerId: host.cid, ver: 5, devices: [], offers: [] }))
    expect(await ws.next()).toEqual({ t: 'error', code: 'badAcl', ver: 1 })
    ws.ws.close()
  })

  it('closes sockets the new ACL drops', async () => {
    const { host, device, hostWs, dev } = await pair()
    await dev.nextT('presence')
    hostWs.send(acl(host, []))
    await hostWs.nextT('acl.ok')
    expect(await dev.closed()).toBe(4003)
    expect((await upgrade(devicePath(host), device)).status).toBe(403)
    hostWs.ws.close()
  })

  it('closes a pairing socket whose offer is gone', async () => {
    const host = await newHost()
    const offer = ref.b64url(ref.random(16))
    const hostWs = await hostSocket(host, [], { offers: [{ id: offer, exp: Date.now() + 60_000 }] })
    const pairing = await socket(devicePath(host, offer), ref.signKey())
    await hostWs.nextT('open')
    pairing.send({ t: 'mbox.list' })
    expect(await pairing.nextT('mbox.err')).toEqual({ t: 'mbox.err', nonce: null, code: 'pairing' })
    hostWs.send(acl(host, [], []))
    await hostWs.nextT('acl.ok')
    expect(await pairing.closed()).toBe(4410)
    hostWs.ws.close()
  })
})

describe('admission', () => {
  it('admits only devices in the ACL', async () => {
    const host = await newHost()
    await hostSocket(host, [{ dk: dkOf(ref.signKey()), grant: null }])
    expect((await upgrade(devicePath(host), freshKey())).status).toBe(403)
    // A pair that is not 16 bytes never creates a computer.
    expect((await upgrade(`/v1/relay/device/${host.cid}?v=1&pair=abc`, freshKey())).status).toBe(400)
  })

  it('caps pairing sockets at two and limits their messages', async () => {
    const host = await newHost()
    const offer = ref.b64url(ref.random(16))
    await hostSocket(host, [], { offers: [{ id: offer, exp: Date.now() + 60_000 }] })
    expect((await upgrade(devicePath(host, ref.b64url(ref.random(16))), freshKey())).status).toBe(403)
    const a = await socket(devicePath(host, offer), freshKey())
    await socket(devicePath(host, offer), freshKey())
    expect((await upgrade(devicePath(host, offer), freshKey())).status).toBe(429)
    // The exact ping string is answered by the runtime's auto-response; this one counts.
    for (let i = 0; i < 17; i++) a.send('{"t":"ping","n":1}')
    expect(await a.closed()).toBe(4008)
  })

  it('caps device sockets per computer at 16', async () => {
    const host = await newHost()
    const keys = Array.from({ length: 17 }, () => ref.signKey())
    await hostSocket(host, keys.map((k) => ({ dk: dkOf(k), grant: null })))
    for (const k of keys.slice(0, 16)) expect((await upgrade(devicePath(host), k)).status).toBe(101)
    expect((await upgrade(devicePath(host), keys[16]!)).status).toBe(429)
  })
})

describe('presence and forwarding', () => {
  it('before ready: devices see offline, channel messages are dropped, mailbox is open', async () => {
    const { host, device, hostWs, dev } = await pair({ ready: false })
    expect(await dev.nextT('presence')).toMatchObject({ online: false })
    dev.send({ t: 'hello', v: 1 })
    expect(await dev.nextT('presence')).toMatchObject({ online: false })
    await hostWs.none((m) => m.t === 'data' || m.t === 'open')
    dev.send({ t: 'mbox.put', nonce: 'n1', d: blob(host, device, 'n1') })
    expect(await dev.nextT('mbox.ok')).toEqual({ t: 'mbox.ok', nonce: 'n1', state: 'queued' })

    hostWs.send({ t: 'ready' })
    expect(await dev.nextT('presence')).toMatchObject({ online: true })
    expect(await hostWs.nextT('open')).toMatchObject({ dk: dkOf(device), pair: false })
    expect(await hostWs.nextT('mbox.item')).toMatchObject({ from: dkOf(device), nonce: 'n1' })
    // After ready a new device socket is announced at once.
    const late = await socket(devicePath(host), device)
    expect(await late.nextT('presence')).toMatchObject({ online: true })
    expect(await hostWs.nextT('open')).toMatchObject({ dk: dkOf(device) })
    // And the mailbox is closed while the host is online.
    late.send({ t: 'mbox.put', nonce: 'n2', d: blob(host, device, 'n2') })
    expect(await late.nextT('mbox.err')).toMatchObject({ code: 'hostOnline' })
    hostWs.ws.close()
  })

  it('carries a full E2E handshake and frames without reading them', async () => {
    const { host, device, hostWs, dev } = await pair()
    const { link } = await hostWs.nextT('open')
    await dev.nextT('presence')
    const d = ref.deviceHello(device, host.sign.pub)
    dev.send(d.hello)
    const data = await hostWs.nextT('data')
    expect(data.link).toBe(link)
    expect(data.m).toEqual(d.hello)
    const h = ref.hostWelcome(host.sign, data.m)
    hostWs.send({ t: 'data', link, m: h.welcome })
    const keys = d.finish(await dev.nextT('welcome'))
    const phone = new ref.FrameCodec(keys.d2h, keys.h2d)
    const computer = new ref.FrameCodec(h.keys.h2d, h.keys.d2h)
    for (const f of phone.seal({ id: 1, m: 'hello', b: {} })) dev.send(f)
    expect(computer.open((await hostWs.nextT('data')).m)).toEqual({ id: 1, m: 'hello', b: {} })
    for (const f of computer.seal({ id: 1, ok: { name: 'Mac' } })) hostWs.send({ t: 'data', link, m: f })
    expect(phone.open(await dev.nextT('f'))).toEqual({ id: 1, ok: { name: 'Mac' } })

    // The host closes a link with a code the device sees (4100 after pairing).
    hostWs.send({ t: 'close', link, code: 4100, reason: 'paired' })
    expect(await dev.closed()).toBe(4100)
    expect(await hostWs.nextT('close')).toEqual({ t: 'close', link })
    hostWs.ws.close()
  })

  it('answers the exact ping string', async () => {
    const { hostWs, dev } = await pair()
    dev.send('{"t":"ping"}')
    expect(await dev.nextT('pong')).toEqual({ t: 'pong' })
    hostWs.send('{"t":"ping"}')
    expect(await hostWs.nextT('pong')).toEqual({ t: 'pong' })
    hostWs.ws.close()
  })

  it('a new host socket replaces the old: offline → online, 4009 to the old one', async () => {
    const { host, device, hostWs, dev } = await pair()
    expect(await dev.nextT('presence')).toMatchObject({ online: true })
    const next = await socket('/v1/relay/host?v=1', host.sign)
    expect(await dev.nextT('presence')).toMatchObject({ online: false })
    expect(await hostWs.closed()).toBe(4009)
    next.send(acl(host, [{ dk: dkOf(device), grant: null }], []))
    await next.nextT('acl.ok')
    next.send({ t: 'ready' })
    expect(await dev.nextT('presence')).toMatchObject({ online: true })
    expect(await next.nextT('open')).toBeTruthy()
    next.ws.close()
  })

  it('marks the host offline when its socket closes or goes silent', async () => {
    const { host, hostWs, dev } = await pair()
    await dev.nextT('presence')
    hostWs.ws.close(1000, 'bye')
    const off = await dev.nextT('presence')
    expect(off.online).toBe(false)
    expect(typeof off.lastSeenAt).toBe('number')

    const again = await hostSocket(host, [{ dk: dkOf(ref.signKey()), grant: null }])
    expect(await dev.closed()).toBe(4003) // not in the new ACL
    await ageSockets(host.cid)
    await runDurableObjectAlarm(room(host.cid))
    expect(await again.closed()).toBe(1011)
  })

  it('a null message closes only the socket that sent it', async () => {
    const { host, device, hostWs, dev } = await pair()
    await dev.nextT('presence')
    dev.send('null')
    expect(await dev.closed()).toBe(4002)
    // The device key is still authorized; only the closed socket is gone.
    const other = await socket(devicePath(host), device)
    // A host frame that is not an object is refused too.
    hostWs.send('true')
    expect(await hostWs.closed()).toBe(4002)
    expect((await call('GET', '/health')).status).toBe(200)
    other.ws.close()
  })

  it('a device sending more than 200 messages in 10 seconds is closed', async () => {
    const { hostWs, dev } = await pair()
    for (let i = 0; i < 201; i++) dev.send('{"t":"ping","n":1}')
    expect(await dev.closed()).toBe(4008)
    hostWs.ws.close()
  })
})

describe('mailbox', () => {
  it('is idempotent, cancellable, listable and validated', async () => {
    const { host, device, hostWs, dev } = await pair({ ready: false })
    await dev.nextT('presence')
    const put = (nonce: string, extra: object = {}) => dev.send({ t: 'mbox.put', nonce, d: blob(host, device, nonce), ...extra })
    put('a')
    expect(await dev.nextT('mbox.ok')).toEqual({ t: 'mbox.ok', nonce: 'a', state: 'queued' })
    put('a')
    expect(await dev.nextT('mbox.ok')).toEqual({ t: 'mbox.ok', nonce: 'a', state: 'queued' })
    put('b', { exp: Date.now() + 60_000 })
    await dev.nextT('mbox.ok')
    dev.send({ t: 'mbox.list' })
    const list = await dev.nextT('mbox.items')
    expect(list.items.map((i: { nonce: string; state: string }) => [i.nonce, i.state])).toEqual([
      ['a', 'queued'],
      ['b', 'queued'],
    ])

    dev.send({ t: 'mbox.cancel', nonce: 'b' })
    expect(await dev.nextT('mbox.cancelled')).toEqual({ t: 'mbox.cancelled', nonce: 'b' })
    dev.send({ t: 'mbox.cancel', nonce: 'zzz' })
    expect(await dev.nextT('mbox.gone')).toEqual({ t: 'mbox.gone', nonce: 'zzz', state: 'unknown' })

    put('late', { exp: Date.now() + 25 * 3600_000 })
    expect(await dev.nextT('mbox.err')).toMatchObject({ nonce: 'late', code: 'invalid' })
    dev.send({ t: 'mbox.put', nonce: 'junk', d: 'AAAA' })
    expect(await dev.nextT('mbox.err')).toMatchObject({ code: 'invalid' })
    dev.send({ t: 'mbox.put', nonce: 'big', d: ref.b64url(new Uint8Array(64 * 1024 + 1).fill(7)) })
    expect(await dev.nextT('mbox.err')).toMatchObject({ nonce: 'big', code: 'tooLarge' })

    // Delivery: one at a time in seq order; a delivering item can't be cancelled.
    hostWs.send({ t: 'ready' })
    const item = await hostWs.nextT('mbox.item')
    expect(item).toMatchObject({ from: dkOf(device), nonce: 'a' })
    expect(ref.openMailbox(host.sign.pub, host.box, device.pub, 'a', ref.unb64url(item.d))).toContain('"clientNonce":"a"')
    dev.send({ t: 'mbox.cancel', nonce: 'a' })
    expect(await dev.nextT('mbox.gone')).toEqual({ t: 'mbox.gone', nonce: 'a', state: 'delivering' })
    hostWs.send({ t: 'mbox.ack', seq: item.seq, ok: true })
    expect(await dev.nextT('mbox.delivered')).toEqual({ t: 'mbox.delivered', nonce: 'a' })
    hostWs.ws.close()
  })

  it('delivers in order, requeues on host disconnect, and reports failures', async () => {
    const { host, device, hostWs, dev } = await pair({ ready: false })
    await dev.nextT('presence')
    for (const n of ['1', '2', '3']) {
      dev.send({ t: 'mbox.put', nonce: n, d: blob(host, device, n) })
      await dev.nextT('mbox.ok')
    }
    hostWs.send({ t: 'ready' })
    const first = await hostWs.nextT('mbox.item')
    expect(first.nonce).toBe('1')
    await hostWs.none((m) => m.t === 'mbox.item')
    hostWs.send({ t: 'mbox.ack', seq: first.seq, ok: false, code: 'unknownBot' })
    expect(await dev.nextT('mbox.failed')).toEqual({ t: 'mbox.failed', nonce: '1', code: 'unknownBot' })
    const second = await hostWs.nextT('mbox.item')
    expect(second.nonce).toBe('2')
    // Host drops before acking: "2" goes back to the queue and comes again, same seq.
    hostWs.ws.close(1000)
    await dev.nextT('presence')
    const back = await hostSocket(host, [{ dk: dkOf(device), grant: null }])
    const again = await back.nextT('mbox.item')
    expect(again).toMatchObject({ seq: second.seq, nonce: '2' })
    back.send({ t: 'mbox.ack', seq: again.seq, ok: true })
    expect((await back.nextT('mbox.item')).nonce).toBe('3')
    back.ws.close()
  })

  it('enforces the per-device limit and expires items on the alarm', async () => {
    const { host, device, dev } = await pair({ ready: false })
    await dev.nextT('presence')
    const tiny = ref.b64url(ref.random(128))
    for (let i = 0; i < 50; i++) dev.send({ t: 'mbox.put', nonce: `n${i}`, d: tiny })
    for (let i = 0; i < 50; i++) await dev.nextT('mbox.ok')
    dev.send({ t: 'mbox.put', nonce: 'n50', d: tiny })
    expect(await dev.nextT('mbox.err')).toEqual({ t: 'mbox.err', nonce: 'n50', code: 'full' })

    await runInDurableObject(room(host.cid), (_, state) => {
      state.storage.sql.exec("UPDATE mailbox SET exp = ? WHERE nonce = 'n0'", Date.now() - 1)
    })
    await runDurableObjectAlarm(room(host.cid))
    expect(await dev.nextT('mbox.expired')).toEqual({ t: 'mbox.expired', nonce: 'n0' })
    dev.send({ t: 'mbox.put', nonce: 'n50', d: blob(host, device, 'n50') })
    expect(await dev.nextT('mbox.ok')).toMatchObject({ nonce: 'n50' })
    dev.ws.close()
  })

  it('keeps queued mail while no room is open and drops it once it expires', async () => {
    const host = await newHost()
    const device = ref.signKey()
    const hostWs = await hostSocket(host, [{ dk: dkOf(device), grant: null }], { ready: false })
    const dev = await socket(devicePath(host), device)
    await dev.nextT('presence')
    dev.send({ t: 'mbox.put', nonce: 'q', d: blob(host, device, 'q') })
    await dev.nextT('mbox.ok')
    dev.ws.close()
    hostWs.ws.close()
    await sleep(50)
    // Only the alarm sweeps: a queued row lives until its expiry.
    await runInDurableObject(room(host.cid), (_, state) => {
      state.storage.sql.exec("UPDATE mailbox SET exp = ? WHERE nonce = 'q'", Date.now() - 1)
    })
    await runDurableObjectAlarm(room(host.cid))
    const left = await runInDurableObject(room(host.cid), (_, state) => state.storage.sql.exec('SELECT COUNT(*) AS n FROM mailbox').one())
    expect(left.n).toBe(0)
  })
})

describe('oauth bounce', () => {
  it('returns the connector sign-in to the app with its query', async () => {
    for (const [path, scheme] of [
      ['/v1/oauth/callback', 'codync'],
      ['/v1/oauth/callback/dev', 'codync-dev'],
    ]) {
      const res = await SELF.fetch(`${ORIGIN}${path}?code=c&state=s`, { redirect: 'manual' })
      expect(res.status).toBe(302)
      expect(res.headers.get('location')).toBe(`${scheme}://oauth?code=c&state=s`)
      expect(res.headers.get('cache-control')).toBe('no-store')
    }
  })
})
