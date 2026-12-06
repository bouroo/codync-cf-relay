// Shared test plumbing: signed requests, WebSocket wrappers, a registered computer, an ACL.

import { SELF, runInDurableObject } from 'cloudflare:test'
import { env as rawEnv } from 'cloudflare:workers'
import type { Env } from '../src/env'
import type { Registry } from '../src/registry'
import * as ref from './ref'
import vectorsJson from './fixtures/remote-relay-vectors.json'

export const TOKEN = 'test-relay-token-1'
export const AUTHORITY = 'relay.test'
export const ORIGIN = `https://${AUTHORITY}`
export const env = rawEnv as unknown as Env

export const vectors = vectorsJson as {
  keys: { hostSignSeed: string; hostSignPub: string; hostBoxPub: string; deviceSignSeed: string; deviceSignPub: string; computerId: string }
  requestSig: { header: string; ts: number; authority: string }
  acl: { d: string; sig: string; json: string }
  mailbox: { blob: string; clientNonce: string }
  pairing: { offerId: string }
}

export { ref }
export type { SignKey } from './ref'
export const freshKey = () => ref.signKey()
export const hostSign = () => ref.signKey(ref.unb64url(vectors.keys.hostSignSeed))
export const deviceSign = () => ref.signKey(ref.unb64url(vectors.keys.deviceSignSeed))

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Json = any

export async function call(
  method: string,
  path: string,
  o: { key?: ref.SignKey; body?: unknown; token?: string; authority?: string; nonce?: string; ts?: number; headers?: Record<string, string> } = {},
): Promise<{ status: number; body: Json }> {
  const bytes = o.body === undefined ? new Uint8Array() : ref.enc.encode(typeof o.body === 'string' ? o.body : JSON.stringify(o.body))
  const headers: Record<string, string> = { ...o.headers }
  if (o.body !== undefined) headers['Content-Type'] = 'application/json'
  if (o.token !== undefined) headers['Codync-Relay-Token'] = o.token
  if (o.key) headers['Codync-Sig'] = ref.signRequest(o.key, { method, authority: o.authority ?? AUTHORITY, pathAndQuery: path, body: bytes, ts: o.ts, nonce: o.nonce })
  const res = await SELF.fetch(ORIGIN + path, { method, headers, body: bytes.length ? bytes : undefined })
  const text = await res.text()
  let body: Json = text
  try {
    body = JSON.parse(text)
  } catch {
    // Not JSON: the raw text is the body.
  }
  return { status: res.status, body }
}

// ---- WebSockets ----

/** A client socket with a message queue, so tests can await specific messages. */
export class Sock {
  readonly msgs: Json[] = []
  close?: { code: number; reason: string }
  private wake: (() => void)[] = []

  constructor(readonly ws: WebSocket) {
    ws.accept()
    ws.addEventListener('message', (e) => {
      this.msgs.push(JSON.parse(e.data as string))
      this.notify()
    })
    ws.addEventListener('close', (e) => {
      this.close = { code: e.code, reason: e.reason }
      this.notify()
    })
  }

  private notify() {
    for (const w of this.wake.splice(0)) w()
  }

  private async until<T>(check: () => T | undefined, ms: number, what: string): Promise<T> {
    const deadline = Date.now() + ms
    for (;;) {
      const v = check()
      if (v !== undefined) return v
      const left = deadline - Date.now()
      if (left <= 0) throw new Error(`timed out waiting for ${what}; got ${JSON.stringify(this.msgs)} close=${JSON.stringify(this.close)}`)
      const timer = Promise.withResolvers<void>()
      const t = setTimeout(timer.resolve, left)
      this.wake.push(() => {
        clearTimeout(t)
        timer.resolve()
      })
      await timer.promise
    }
  }

  /** Removes and returns the first queued message matching `pred`. */
  next(pred: (m: Json) => boolean = () => true, ms = 3000): Promise<Json> {
    return this.until(
      () => {
        const i = this.msgs.findIndex(pred)
        return i < 0 ? undefined : this.msgs.splice(i, 1)[0]
      },
      ms,
      'a message',
    )
  }

  nextT(t: string, ms = 3000): Promise<Json> {
    return this.next((m) => m.t === t, ms)
  }

  closed(ms = 3000): Promise<number> {
    return this.until(() => this.close?.code, ms, 'close')
  }

  /** Asserts nothing matching `pred` arrives within `ms`. */
  async none(pred: (m: Json) => boolean, ms = 200): Promise<void> {
    await sleep(ms)
    const hit = this.msgs.find(pred)
    if (hit) throw new Error(`unexpected message ${JSON.stringify(hit)}`)
  }

  send(m: unknown) {
    this.ws.send(typeof m === 'string' ? m : JSON.stringify(m))
  }
}

export async function upgrade(
  path: string,
  key: ref.SignKey,
  o: { authority?: string; nonce?: string; headers?: Record<string, string> } = {},
): Promise<{ status: number; sock?: Sock; body?: Json }> {
  const res = await SELF.fetch(ORIGIN + path, {
    headers: {
      ...o.headers,
      Upgrade: 'websocket',
      'Codync-Sig': ref.signRequest(key, { method: 'GET', authority: o.authority ?? AUTHORITY, pathAndQuery: path, nonce: o.nonce }),
    },
  })
  if (res.status !== 101) return { status: res.status, body: await res.json() }
  return { status: 101, sock: new Sock(res.webSocket!) }
}

export async function socket(path: string, key: ref.SignKey, headers?: Record<string, string>): Promise<Sock> {
  const r = await upgrade(path, key, { headers })
  if (!r.sock) throw new Error(`upgrade ${path} failed: ${r.status} ${JSON.stringify(r.body)}`)
  return r.sock
}

// ---- a computer ----

export interface TestHost {
  sign: ref.SignKey
  box: ref.BoxKey
  cid: string
  ver: number
}

export async function newHost(sign = ref.signKey(), box = ref.boxKey(), token: string | undefined = TOKEN): Promise<TestHost> {
  const r = await call('POST', '/v1/host/register', {
    key: sign,
    token,
    body: { boxKey: ref.b64url(box.pub), name: 'Mac', platform: 'macos', device: 'laptop', version: '2.24.0' },
  })
  if (r.status !== 200) throw new Error(`register failed: ${JSON.stringify(r.body)}`)
  return { sign, box, cid: ref.computerId(sign.pub), ver: 0 }
}

export function acl(host: TestHost, devices: ref.AclBody['devices'] = [], offers: ref.AclBody['offers'] = []) {
  host.ver += 1
  return ref.aclMessage(host.sign, { v: 1, computerId: host.cid, ver: host.ver, devices, offers })
}

/** Connects the host, publishes an ACL and (unless `ready: false`) marks it ready. */
export async function hostSocket(
  host: TestHost,
  devices: ref.AclBody['devices'] = [],
  o: { offers?: ref.AclBody['offers']; ready?: boolean } = {},
): Promise<Sock> {
  const sock = await socket('/v1/relay/host?v=1', host.sign)
  sock.send(acl(host, devices, o.offers))
  await sock.nextT('acl.ok')
  if (o.ready !== false) sock.send({ t: 'ready' })
  return sock
}

export const devicePath = (host: TestHost, pair?: string) => `/v1/relay/device/${host.cid}?v=1${pair ? `&pair=${pair}` : ''}`

export function sleep(ms: number): Promise<void> {
  const done = Promise.withResolvers<void>()
  setTimeout(done.resolve, ms)
  return done.promise
}

/** Empties the enrollment table, nonces and rate windows: one test's enrollments never limit another's. */
export const resetRelay = () =>
  runInDurableObject(registry(), (_, state) => {
    for (const table of ['computers', 'nonces', 'attempts']) state.storage.sql.exec(`DELETE FROM ${table}`)
  })

export const registry = () => env.REGISTRY.get(env.REGISTRY.idFromName('registry')) as DurableObjectStub<Registry>
export const room = (cid: string) => env.ROOM.get(env.ROOM.idFromName(cid))

/** Backdates sockets' last-heard time past the silence timeout (all of them, or one tag's). */
export const ageSockets = (cid: string, tag?: 'host' | 'device') =>
  runInDurableObject(room(cid), (_, state) => {
    for (const ws of state.getWebSockets(tag)) ws.serializeAttachment({ ...ws.deserializeAttachment(), at: Date.now() - 91_000 })
  })

/** No silent socket is left holding the room. */
export const socketCount = (cid: string) => runInDurableObject(room(cid), (_, state) => state.getWebSockets().length)
