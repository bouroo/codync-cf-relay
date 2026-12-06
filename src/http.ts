/**
 * Worker routes: enrollment and state over HTTP, the WebSocket upgrades, and the connector bounce.
 * The relay never sees plaintext: frames pass through as text.
 */

import { COMPUTER_ID, computerIdFor, fromB64url } from './codec.ts'
import type { Env } from './env.ts'
import { publicAuthority, verifyCodyncSig } from './sig.ts'

const MAX_BODY = 64 * 1024
const MAX_COMPUTERS = 32
const REGISTER_LIMIT = 10
const REJECT_LIMIT = 30
const PLATFORMS: Record<string, true> = { macos: true, linux: true, windows: true }

const jsonError = (status: number, code: string, message?: string): Response =>
  Response.json({ error: { code, ...(message ? { message } : {}) } }, { status })

/** Equal-length compare. A length mismatch is a miss; the token is not a secret length. */
function sameToken(given: string, expected: string): boolean {
  if (given.length !== expected.length) return false
  let diff = 0
  for (let i = 0; i < given.length; i++) diff |= given.charCodeAt(i) ^ expected.charCodeAt(i)
  return diff === 0
}

/** A valid `Codync-Sig` and the computer its key derives. */
interface Signed {
  kid: string
  nonce: string
  computerId: string
}

interface Registration {
  boxPub: string
  name: string
  platform: string
  device: string | null
  version: string
}

const objectBody = (raw: Uint8Array): Record<string, unknown> => {
  if (!raw.length) return {}
  let value: unknown
  try {
    value = JSON.parse(new TextDecoder().decode(raw))
  } catch {
    throw jsonError(400, 'badRequest', 'Body is not JSON')
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw jsonError(400, 'badRequest', 'Body must be an object')
  return value as Record<string, unknown>
}

function parseRegister(body: Record<string, unknown>): Registration {
  const { boxKey, name, version, platform, device } = body
  if (!fromB64url(boxKey, 32) || typeof name !== 'string' || !name.trim() || name.length > 100) throw jsonError(400, 'badRequest', 'Invalid register')
  if (typeof version !== 'string' || !version.trim() || version.length > 32) throw jsonError(400, 'badRequest', 'Invalid register')
  if (typeof platform !== 'string' || PLATFORMS[platform] !== true) throw jsonError(400, 'badRequest', 'Invalid platform')
  if (device != null && (typeof device !== 'string' || device.length > 32)) throw jsonError(400, 'badRequest', 'Invalid device')
  return { boxPub: boxKey as string, name, platform, device: typeof device === 'string' ? device : null, version }
}

/** At most `MAX_BODY` bytes. A declared length over it is refused before the body is read. */
async function limitedBody(request: Request): Promise<Uint8Array> {
  const bytes = new Uint8Array(await request.arrayBuffer())
  if (bytes.length > MAX_BODY) throw jsonError(400, 'badRequest', 'Body too large')
  return bytes
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url)
    // A signature names the address the person typed, which may be an alias of this relay's public
    // one, so each accepted authority is tried in turn. The request's own `Host` is never trusted:
    // an attacker picks both it and the signature, so honouring it would accept a signature meant
    // for another relay.
    const { authorities, misconfigured } = authoritiesOf(env)
    if (misconfigured) return misconfigured

    /** Any key can sign, so a nonce is spent only once the request is otherwise allowed. */
    const verify = async (method: string, pathAndQuery: string, body: Uint8Array): Promise<Signed | null> => {
      const header = request.headers.get('codync-sig') ?? undefined
      for (const authority of authorities) {
        const signed = await verifyCodyncSig(header, method, authority, pathAndQuery, body, Date.now())
        if (signed) return { kid: signed.kid, nonce: signed.nonce, computerId: await computerIdFor(fromB64url(signed.kid, 32) as Uint8Array) }
      }
      return null
    }
    /** Names the accepted addresses, so a mismatch is not just a silent reconnect loop. */
    const badSignature = () => jsonError(401, 'badSignature', `A Codync-Sig must be signed for ${authorities.join(' or ')}.`)
    const registry = () => env.REGISTRY.get(env.REGISTRY.idFromName('registry'))

    try {
      if (url.pathname === '/health' && request.method === 'GET') return Response.json({ ok: true })

      // A connector's sign-in on the phone returns here; the code is useless without the PKCE verifier.
      if (url.pathname === '/v1/oauth/callback' || url.pathname === '/v1/oauth/callback/dev') {
        const scheme = url.pathname === '/v1/oauth/callback' ? 'codync' : 'codync-dev'
        return new Response(null, { status: 302, headers: { Location: `${scheme}://oauth${url.search}`, 'Cache-Control': 'no-store' } })
      }

      if (url.pathname === '/v1/host/register' && request.method === 'POST') {
        const raw = await limitedBody(request)
        const body = objectBody(raw)
        const signed = await verify('POST', url.pathname + url.search, raw)
        if (!signed) return badSignature()
        const fields = parseRegister(body)
        const at = Date.now()
        const existing = await registry().computer(signed.computerId)
        if (existing && existing.status !== 'active') return jsonError(403, 'forbidden')
        // A key this relay already accepted can refresh. Any other key needs the operator's token,
        // and the table stops growing once it is full.
        if (!existing) {
          const token = env.CODYNC_PRIVATE_RELAY_TOKEN ?? ''
          if (!token || !sameToken(request.headers.get('codync-relay-token') ?? '', token)) {
            if (!(await registry().attempt('reject', at, REJECT_LIMIT))) return jsonError(429, 'rateLimited')
            return jsonError(403, 'forbidden', 'This relay needs its relay token to add a new computer.')
          }
          if (!(await registry().attempt('enroll', at, REGISTER_LIMIT))) return jsonError(429, 'rateLimited')
          const cap = Number(env.CODYNC_PRIVATE_RELAY_MAX_COMPUTERS ?? MAX_COMPUTERS)
          if ((await registry().countComputers()) >= cap) return jsonError(403, 'forbidden', 'This relay already has as many computers as it keeps.')
        }
        if (!(await registry().rememberNonce(signed.kid, signed.nonce, at))) return jsonError(401, 'badSignature')
        await registry().register({ id: signed.computerId, signPub: signed.kid, ...fields, now: at })
        return Response.json({ computerId: signed.computerId, owned: false })
      }

      if (url.pathname === '/v1/host/state' && request.method === 'GET') {
        const signed = await verify('GET', url.pathname + url.search, new Uint8Array())
        if (!signed) return badSignature()
        const computer = await registry().computer(signed.computerId)
        if (!computer || computer.status !== 'active') return jsonError(404, 'unknownComputer')
        if (!(await registry().rememberNonce(signed.kid, signed.nonce, Date.now()))) return jsonError(401, 'badSignature')
        return Response.json({ owner: null, grants: [], requests: [] })
      }

      if (url.pathname === '/v1/relay/host' || url.pathname.startsWith('/v1/relay/device/')) return await relay(request, env, url, verify, badSignature)

      // The operator's own switch on the enrollment table: keep a lost computer out, or forget it.
      if (url.pathname === '/v1/admin/computers' && request.method === 'GET') {
        const token = env.CODYNC_PRIVATE_RELAY_TOKEN ?? ''
        if (!token || !sameToken(request.headers.get('codync-relay-token') ?? '', token)) return jsonError(403, 'forbidden')
        return Response.json({ computers: await registry().list() })
      }
      const admin = url.pathname.match(/^\/v1\/admin\/computers\/([^/]+)$/)
      if (admin && request.method === 'POST') {
        const token = env.CODYNC_PRIVATE_RELAY_TOKEN ?? ''
        if (!token || !sameToken(request.headers.get('codync-relay-token') ?? '', token)) return jsonError(403, 'forbidden')
        const body = objectBody(await limitedBody(request))
        const status = body.status === 'active' || body.status === 'disabled' ? body.status : null
        if (body.forget !== true && status === null) {
          return jsonError(400, 'badRequest', 'Body needs status "active"|"disabled" or forget: true')
        }
        const changed = body.forget === true ? await registry().forget(admin[1]!) : status !== null && (await registry().setStatus(admin[1]!, status))
        return changed ? Response.json({ ok: true }) : jsonError(404, 'unknownComputer')
      }

      // Accounts, screen TURN and public webhooks are not served here.
      return jsonError(404, 'notFound')
    } catch (e) {
      // `objectBody` and `limitedBody` end a malformed request with one of their own.
      if (e instanceof Response) return e
      throw e
    }
  },
} satisfies ExportedHandler<Env>

/**
 * Every authority a `Codync-Sig` may be signed for: the public address, then its aliases. Configuration
 * alone decides them, never the request's `Host` header.
 */
function authoritiesOf(env: Env): { authorities: string[]; misconfigured?: Response } {
  try {
    const list = [env.CODYNC_PRIVATE_RELAY_PUBLIC_URL, ...(env.CODYNC_PRIVATE_RELAY_ALIASES ?? '').split(',')].map((url) => url.trim()).filter(Boolean)
    return { authorities: [...new Set(list.map((url) => publicAuthority(url)))] }
  } catch {
    return {
      authorities: [],
      misconfigured: jsonError(500, 'misconfigured', 'CODYNC_PRIVATE_RELAY_PUBLIC_URL and its aliases must be http(s) addresses with no path.'),
    }
  }
}

/** Admits the socket to a room, or refuses it with an HTTP answer. */
async function relay(
  request: Request,
  env: Env,
  url: URL,
  verify: (method: string, pathAndQuery: string, body: Uint8Array) => Promise<Signed | null>,
  badSignature: () => Response,
): Promise<Response> {
  if (url.searchParams.get('v') !== '1') return jsonError(426, 'upgradeRequired')
  const signed = await verify('GET', url.pathname + url.search, new Uint8Array())
  if (!signed) return badSignature()

  const registry = env.REGISTRY.get(env.REGISTRY.idFromName('registry'))
  if (url.pathname === '/v1/relay/host') {
    const computer = await registry.computer(signed.computerId)
    if (!computer) return jsonError(404, 'unknownComputer')
    if (computer.status !== 'active' || computer.signPub !== signed.kid) return jsonError(403, 'forbidden')
    return forward(env, request, signed.computerId, 'host', signed, '')
  }

  const computerId = url.pathname.match(/^\/v1\/relay\/device\/([^/]+)$/)?.[1]
  if (!computerId) return jsonError(404, 'notFound')
  if (!COMPUTER_ID.test(computerId)) return jsonError(400, 'badRequest')
  const pair = url.searchParams.get('pair') ?? ''
  if (pair && !fromB64url(pair, 16)) return jsonError(400, 'badRequest')
  const computer = await registry.computer(computerId)
  if (!computer || computer.status !== 'active') return jsonError(404, 'unknownComputer')
  return forward(env, request, computerId, 'device', signed, pair)
}

/** The DO checks the nonce, so a replay never reaches a socket. */
async function forward(env: Env, request: Request, computerId: string, role: 'host' | 'device', s: Signed, pair: string): Promise<Response> {
  const headers = new Headers({
    'X-Codync-Internal': '1',
    'X-Codync-Key': s.kid,
    'X-Codync-Nonce': s.nonce,
    'X-Codync-Pair': pair,
  })
  for (const [name, value] of request.headers) if (name === 'upgrade' || name.startsWith('sec-websocket-')) headers.set(name, value)
  const res = await env.ROOM.get(env.ROOM.idFromName(computerId)).fetch(new Request(`https://do/relay/${role}`, { headers }))
  if (res.status === 101) return res
  const error = (await res.json().catch(() => null)) as { error?: { code?: string } } | null
  return jsonError(res.status, error?.error?.code ?? 'internal')
}
