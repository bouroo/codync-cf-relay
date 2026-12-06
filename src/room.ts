/**
 * One room per computer: the host socket, device sockets, presence and forwarding.
 * ACL and mailbox live in this Durable Object's SQLite so they survive hibernation and restarts.
 * This process never decrypts a frame.
 */

import { DurableObject } from 'cloudflare:workers'
import { parseAcl, type Acl } from './acl.ts'
import { fromB64url, randomId, utf8, verifyEd25519 } from './codec.ts'
import type { Env } from './env.ts'
import { Mailbox, type MailboxNote } from './mailbox.ts'

const MAX_DEVICE_SOCKETS = 16
const MAX_PAIRING_SOCKETS = 2
const PAIRING_TTL_MS = 120_000
const PAIRING_MAX_MESSAGES = 16
const RATE_WINDOW_MS = 10_000
const RATE_MAX_MESSAGES = 200
const RATE_MAX_BYTES = 8 * 1024 * 1024
const SILENT_TIMEOUT_MS = 90_000
/** The mailbox sweep, and the silence and pairing deadlines it enforces. */
const ALARM_MS = 30_000

export const PING = '{"t":"ping"}'
export const PONG = '{"t":"pong"}'

interface HostAtt {
  role: 'host'
  kid: string
  ready: boolean
  /** When the socket was accepted; the alarm falls back to it, and to the runtime's ping time. */
  at: number
  left?: boolean
}

interface DeviceAtt {
  role: 'device'
  dk: string
  link: string
  pair: boolean
  offer?: string
  /** Pairing sockets close when `now` reaches this (offer expiry or the 120s window). */
  until: number
  at: number
  msgs: number
  left?: boolean
}

type Att = HostAtt | DeviceAtt
type Msg = Record<string, unknown> & { t?: unknown }

const readMessage = (raw: string): Msg | null => {
  try {
    const value: unknown = JSON.parse(raw)
    if (!value || typeof value !== 'object' || Array.isArray(value)) return null
    return value as Msg
  } catch {
    return null
  }
}

const send = (ws: WebSocket | undefined, text: string): void => {
  if (!ws) return
  try {
    ws.send(text)
  } catch {
    // Closed underneath us. The close handler does the bookkeeping.
  }
}

const validClose = (c: unknown): c is number => typeof c === 'number' && Number.isInteger(c) && (c === 1000 || (c >= 3000 && c <= 4999))

const errorResponse = (status: number, code: string) => Response.json({ error: { code } }, { status })

export class RelayRoom extends DurableObject<Env> {
  private readonly sql: SqlStorage
  private readonly mailbox: Mailbox
  /** Per-link rate windows. Lost on hibernation, which is acceptable (§7.6). */
  private readonly rates = new Map<string, { start: number; msgs: number; bytes: number }>()

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env)
    this.sql = ctx.storage.sql
    this.sql.exec('CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)')
    this.sql.exec('CREATE TABLE IF NOT EXISTS nonces(kid TEXT NOT NULL, nonce TEXT NOT NULL, exp INTEGER NOT NULL, PRIMARY KEY(kid, nonce))')
    this.mailbox = new Mailbox(this.sql)
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair(PING, PONG))
  }

  /** The Worker only: it has already checked the signature and the enrollment. */
  override async fetch(req: Request): Promise<Response> {
    if (req.headers.get('X-Codync-Internal') !== '1') return errorResponse(404, 'notFound')
    const { pathname } = new URL(req.url)
    if (pathname !== '/relay/host' && pathname !== '/relay/device') return errorResponse(404, 'notFound')
    const kid = req.headers.get('X-Codync-Key') ?? ''
    const nonce = req.headers.get('X-Codync-Nonce') ?? ''
    if (!fromB64url(kid, 32) || !fromB64url(nonce, 16)) return errorResponse(400, 'badRequest')
    const now = Date.now()
    if (this.sql.exec('SELECT 1 FROM nonces WHERE kid = ? AND nonce = ?', kid, nonce).toArray().length) return errorResponse(401, 'badSignature')
    this.sql.exec('DELETE FROM nonces WHERE exp <= ?', now)
    this.sql.exec('INSERT INTO nonces(kid, nonce, exp) VALUES (?, ?, ?)', kid, nonce, now + 600_000)
    if (pathname === '/relay/host') return this.acceptHost(kid, now)
    return this.acceptDevice(kid, req.headers.get('X-Codync-Pair') ?? '', now)
  }

  private async acceptHost(kid: string, now: number): Promise<Response> {
    // A new host socket replaces the old one (§7.2).
    for (const old of this.ctx.getWebSockets('host')) {
      const a = old.deserializeAttachment() as HostAtt
      this.drop(old, a, 4009, 'replaced')
    }
    const { 0: client, 1: server } = new WebSocketPair()
    this.ctx.acceptWebSocket(server, ['host'])
    server.serializeAttachment({ role: 'host', kid, ready: false, at: now } satisfies HostAtt)
    await this.ensureAlarm(now + ALARM_MS)
    return new Response(null, { status: 101, webSocket: client })
  }

  private async acceptDevice(dk: string, pair: string, now: number): Promise<Response> {
    const acl = this.readAcl()
    if (!acl) return errorResponse(404, 'unknownComputer')
    const sockets = this.devices()
    if (sockets.length >= MAX_DEVICE_SOCKETS) return errorResponse(429, 'rateLimited')
    let until = Number.POSITIVE_INFINITY
    if (pair) {
      const offer = acl.offers.find((o) => o.id === pair && o.exp > now)
      if (!offer) return errorResponse(403, 'forbidden')
      if (sockets.filter(([, a]) => a.pair).length >= MAX_PAIRING_SOCKETS) return errorResponse(429, 'rateLimited')
      until = Math.min(now + PAIRING_TTL_MS, offer.exp)
    }
    if (!pair && !acl.devices.some((d) => d.dk === dk)) return errorResponse(403, 'forbidden')
    const { 0: client, 1: server } = new WebSocketPair()
    this.ctx.acceptWebSocket(server, ['device'])
    const a: DeviceAtt = { role: 'device', dk, link: randomId(12), pair: !!pair, until, at: now, msgs: 0 }
    if (pair) a.offer = pair
    server.serializeAttachment(a)
    send(server, JSON.stringify(this.presence()))
    const host = this.readyHost()
    if (host) send(host, JSON.stringify({ t: 'open', link: a.link, dk, pair: a.pair }))
    await this.ensureAlarm(pair ? Math.min(now + ALARM_MS, until) : now + ALARM_MS)
    return new Response(null, { status: 101, webSocket: client })
  }

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const a = ws.deserializeAttachment() as Att
    if (a.left) return
    if (typeof message !== 'string') return this.drop(ws, a, 4002, 'protocolError')
    if (message === PING) return send(ws, PONG)
    const msg = readMessage(message)
    if (!msg) return this.drop(ws, a, 4002, 'protocolError')
    if (a.role === 'host') return this.onHost(ws, a, msg)
    return this.onDevice(ws, a, msg, message)
  }

  override async webSocketClose(ws: WebSocket): Promise<void> {
    const a = ws.deserializeAttachment() as Att
    if (!a.left) this.drop(ws, a, 1000, '')
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    const a = ws.deserializeAttachment() as Att
    if (!a.left) this.drop(ws, a, 1000, '')
  }

  /** Closes silent sockets, drops expired mailbox items, and arms the next sweep while the room is open. */
  override async alarm(): Promise<void> {
    const now = Date.now()
    for (const ws of this.ctx.getWebSockets()) {
      const a = ws.deserializeAttachment() as Att
      if (a.left) continue
      if (a.role === 'device' && a.pair && now >= a.until) this.drop(ws, a, 4410, 'pairingExpired')
      else if (now - this.lastHeard(ws, a) > SILENT_TIMEOUT_MS) this.drop(ws, a, 1011, 'timeout')
    }
    this.note(this.mailbox.expire(now))
    // A socket, or mail a device queued while the host was away, keeps the room awake for the next sweep.
    if (this.ctx.getWebSockets().length > 0 || this.mailbox.any()) await this.ctx.storage.setAlarm(now + ALARM_MS)
  }

  private onHost(ws: WebSocket, a: HostAtt, msg: Msg): Promise<void> | void {
    switch (msg.t) {
      case 'acl':
        return this.onAcl(ws, a, msg)
      case 'ready':
        return this.onReady(ws, a)
      case 'data': {
        if (!a.ready || !msg.m || typeof msg.m !== 'object') return
        const device = this.devices().find(([, d]) => d.link === msg.link)
        send(device?.[0], JSON.stringify(msg.m))
        return
      }
      case 'close': {
        if (!a.ready) return
        const device = this.devices().find(([, d]) => d.link === msg.link)
        if (!device) return
        const code = validClose(msg.code) ? msg.code : 1000
        const reason = typeof msg.reason === 'string' ? msg.reason.slice(0, 120) : ''
        this.drop(device[0], device[1], code, reason)
        return
      }
      case 'mbox.ack': {
        const note = this.mailbox.ack(msg)
        if (note) this.note([note])
        this.deliver(ws)
        return
      }
      case 'ping':
        return send(ws, PONG)
      case 'hooks':
        return send(ws, JSON.stringify({ t: 'hooks.ok' }))
    }
  }

  private async onAcl(ws: WebSocket, a: HostAtt, msg: Msg): Promise<void> {
    const d = fromB64url(msg.d)
    const sig = fromB64url(msg.sig, 64)
    const pub = fromB64url(a.kid, 32)
    const acl = d && sig && pub && (await verifyEd25519(pub, sig, d)) ? parseAcl(d) : null
    const current = this.aclVer()
    if (!acl || typeof msg.d !== 'string' || acl.computerId !== this.ctx.id.name) {
      send(ws, JSON.stringify({ t: 'error', code: 'badAcl', ver: current }))
      return
    }
    if (acl.ver <= current) {
      send(ws, JSON.stringify({ t: 'error', code: 'staleVersion', ver: current }))
      return
    }
    this.setMeta('aclVer', String(acl.ver))
    this.setMeta('aclD', msg.d)
    const now = Date.now()
    for (const [dws, device] of this.devices()) {
      if (device.pair) {
        if (!acl.offers.some((o) => o.id === device.offer && o.exp > now)) this.drop(dws, device, 4410, 'pairingExpired')
      } else if (!acl.devices.some((x) => x.dk === device.dk)) {
        this.drop(dws, device, 4003, 'revoked')
      }
    }
    send(ws, JSON.stringify({ t: 'acl.ok', ver: acl.ver }))
  }

  private onReady(ws: WebSocket, a: HostAtt): void {
    if (a.left || a.ready) return
    if (!this.readAcl()) {
      send(ws, JSON.stringify({ t: 'error', code: 'badAcl', ver: 0 }))
      return
    }
    a.ready = true
    ws.serializeAttachment(a)
    this.setMeta('lastSeenAt', String(Date.now()))
    const presence = JSON.stringify(this.presence())
    for (const [dws, device] of this.devices()) {
      send(dws, presence)
      send(ws, JSON.stringify({ t: 'open', link: device.link, dk: device.dk, pair: device.pair }))
    }
    this.deliver(ws)
  }

  private onDevice(ws: WebSocket, a: DeviceAtt, msg: Msg, raw: string): void {
    const now = Date.now()
    if (a.pair && now >= a.until) return this.drop(ws, a, 4410, 'pairingExpired')
    if (!this.charge(a.link, utf8(raw).length, now)) return this.drop(ws, a, 4008, 'rateLimited')
    if (a.pair) {
      a.msgs += 1
      ws.serializeAttachment(a)
      if (a.msgs > PAIRING_MAX_MESSAGES) return this.drop(ws, a, 4008, 'rateLimited')
    }
    switch (msg.t) {
      case 'ping':
        return send(ws, PONG)
      case 'hello':
      case 'f': {
        const host = this.readyHost()
        if (host) send(host, JSON.stringify({ t: 'data', link: a.link, m: msg }))
        else send(ws, JSON.stringify(this.presence()))
        return
      }
      case 'mbox.put':
      case 'mbox.cancel':
      case 'mbox.list':
        if (a.pair) return send(ws, JSON.stringify({ t: 'mbox.err', nonce: msg.nonce ?? null, code: 'pairing' }))
        if (msg.t === 'mbox.put') return send(ws, this.mailbox.put(a.dk, msg, !!this.readyHost(), now))
        if (msg.t === 'mbox.cancel') return send(ws, this.mailbox.cancel(a.dk, msg))
        return send(ws, this.mailbox.list(a.dk))
      default:
        return this.drop(ws, a, 4002, 'protocolError')
    }
  }

  /** Fixed 10 s window per device link: ≤ 200 messages and ≤ 8 MiB (§7.6). */
  private charge(link: string, bytes: number, now: number): boolean {
    let rate = this.rates.get(link)
    if (!rate || now - rate.start >= RATE_WINDOW_MS) {
      rate = { start: now, msgs: 0, bytes: 0 }
      this.rates.set(link, rate)
    }
    rate.msgs += 1
    rate.bytes += bytes
    return rate.msgs <= RATE_MAX_MESSAGES && rate.bytes <= RATE_MAX_BYTES
  }

  /** Both sides ping every 30 s with the exact string; the runtime answers those and stamps them. */
  private lastHeard(ws: WebSocket, a: Att): number {
    return Math.max(this.ctx.getWebSocketAutoResponseTimestamp(ws)?.getTime() ?? 0, a.at)
  }

  private deliver(host: WebSocket): void {
    const a = host.deserializeAttachment() as HostAtt
    if (!a.ready || a.left) return
    const text = this.mailbox.deliverNext(Date.now())
    if (text) send(host, text)
  }

  private note(notes: MailboxNote[]): void {
    for (const note of notes) for (const [ws, device] of this.devices()) if (device.dk === note.dk && !device.pair) send(ws, note.text)
  }

  /** Lets go of a socket: bookkeeping now, then the close. */
  private drop(ws: WebSocket, a: Att, code: number, reason: string): void {
    if (a.left) return
    a.left = true
    ws.serializeAttachment(a)
    if (a.role === 'host') this.hostOffline(a)
    else {
      this.rates.delete(a.link)
      send(this.readyHost(), JSON.stringify({ t: 'close', link: a.link }))
    }
    try {
      ws.close(code, reason.slice(0, 40))
    } catch {
      // Already gone.
    }
  }

  private hostOffline(a: HostAtt): void {
    if (a.role !== 'host' || !a.ready) return
    this.setMeta('lastSeenAt', String(Date.now()))
    this.mailbox.requeue()
    if (!this.readyHost()) {
      const presence = JSON.stringify(this.presence())
      for (const [ws] of this.devices()) send(ws, presence)
    }
  }

  private presence(): { t: 'presence'; online: boolean; lastSeenAt: number | null } {
    const last = this.meta('lastSeenAt')
    return { t: 'presence', online: !!this.readyHost(), lastSeenAt: last === null ? null : Number(last) }
  }

  private readAcl(): Acl | null {
    const d = this.meta('aclD')
    const bytes = d === null ? null : fromB64url(d)
    return bytes ? parseAcl(bytes) : null
  }

  private aclVer(): number {
    return Number(this.meta('aclVer') ?? 0)
  }

  private meta(k: string): string | null {
    return this.sql.exec<{ v: string }>('SELECT v FROM meta WHERE k = ?', k).toArray()[0]?.v ?? null
  }

  private setMeta(k: string, v: string): void {
    this.sql.exec('INSERT INTO meta(k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v', k, v)
  }

  private hosts(): [WebSocket, HostAtt][] {
    return this.ctx
      .getWebSockets('host')
      .map((ws): [WebSocket, HostAtt] => [ws, ws.deserializeAttachment() as HostAtt])
      .filter(([, a]) => !a.left)
  }

  private devices(): [WebSocket, DeviceAtt][] {
    return this.ctx
      .getWebSockets('device')
      .map((ws): [WebSocket, DeviceAtt] => [ws, ws.deserializeAttachment() as DeviceAtt])
      .filter(([, a]) => !a.left)
  }

  /** The single definition of "host online" (§7.2): a host socket whose attachment is `ready`. */
  private readyHost(): WebSocket | undefined {
    return this.hosts().find(([, a]) => a.ready)?.[0]
  }

  private async ensureAlarm(at: number): Promise<void> {
    const current = await this.ctx.storage.getAlarm()
    if (current === null || current > at) await this.ctx.storage.setAlarm(at)
  }
}
