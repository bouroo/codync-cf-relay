/** Offline mailbox (§7.7). The blob stays ciphertext. One item is in flight per computer. 
 *
 * Ported from `leepokai/Codync` `private-relay/` (Apache-2.0); see NOTICE.
 */

import { b64url, fromB64url } from './codec.ts'

export const MBOX_MAX_BLOB = 64 * 1024
export const MBOX_PER_DEVICE = 50
export const MBOX_PER_COMPUTER = 500
export const MBOX_MAX_BYTES = 8 * 1024 * 1024
export const MBOX_TTL_MS = 24 * 3600_000
export const MBOX_MIN_BLOB = 32 + 64 + 16
const FAIL_CODES: Record<string, true> = { unauthorized: true, unknownBot: true, invalid: true }

export interface MailboxNote {
  dk: string
  text: string
}

type Msg = Record<string, unknown>

const err = (nonce: unknown, code: string): string => JSON.stringify({ t: 'mbox.err', nonce: typeof nonce === 'string' ? nonce : null, code })

/** One computer's mailbox rows, in the computer's own Durable Object. */
export class Mailbox {
  private readonly sql: SqlStorage

  constructor(sql: SqlStorage) {
    this.sql = sql
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS mailbox(
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        dk TEXT NOT NULL,
        nonce TEXT NOT NULL,
        blob BLOB NOT NULL,
        size INTEGER NOT NULL,
        exp INTEGER NOT NULL,
        state TEXT NOT NULL,
        UNIQUE(dk, nonce)
      );
    `)
  }

  put(dk: string, msg: Msg, hostReady: boolean, now: number): string {
    const nonce = msg.nonce
    if (typeof nonce !== 'string' || !nonce || nonce.length > 128) return err(nonce, 'invalid')
    const existing = this.state(dk, nonce)
    if (existing) return JSON.stringify({ t: 'mbox.ok', nonce, state: existing })
    if (hostReady) return err(nonce, 'hostOnline')
    if (typeof msg.d === 'string' && msg.d.length > Math.ceil((MBOX_MAX_BLOB * 4) / 3) + 8) return err(nonce, 'tooLarge')
    const blob = fromB64url(msg.d)
    if (!blob || blob.length < MBOX_MIN_BLOB) return err(nonce, 'invalid')
    if (blob.length > MBOX_MAX_BLOB) return err(nonce, 'tooLarge')
    const exp = msg.exp === undefined ? now + MBOX_TTL_MS : msg.exp
    if (typeof exp !== 'number' || !Number.isSafeInteger(exp) || exp <= now || exp > now + MBOX_TTL_MS) return err(nonce, 'invalid')
    const mine = this.sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM mailbox WHERE dk = ?', dk).one().n
    const all = this.sql.exec<{ n: number; b: number }>('SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS b FROM mailbox').one()
    if (mine >= MBOX_PER_DEVICE || all.n >= MBOX_PER_COMPUTER || all.b + blob.length > MBOX_MAX_BYTES) return err(nonce, 'full')
    this.sql.exec(
      "INSERT INTO mailbox(dk, nonce, blob, size, exp, state) VALUES (?, ?, ?, ?, ?, 'queued')",
      dk,
      nonce,
      blob.slice().buffer,
      blob.length,
      exp,
    )
    return JSON.stringify({ t: 'mbox.ok', nonce, state: 'queued' })
  }

  cancel(dk: string, msg: Msg): string {
    const nonce = typeof msg.nonce === 'string' ? msg.nonce : ''
    const state = this.state(dk, nonce)
    if (state === 'queued') {
      this.sql.exec("DELETE FROM mailbox WHERE dk = ? AND nonce = ? AND state = 'queued'", dk, nonce)
      return JSON.stringify({ t: 'mbox.cancelled', nonce })
    }
    return JSON.stringify({ t: 'mbox.gone', nonce, state: state === 'delivering' ? 'delivering' : 'unknown' })
  }

  list(dk: string): string {
    const items = this.sql
      .exec<{ nonce: string; exp: number; state: string }>('SELECT nonce, exp, state FROM mailbox WHERE dk = ? ORDER BY seq', dk)
      .toArray()
    return JSON.stringify({ t: 'mbox.items', items })
  }

  /** The next queued item, marked delivering. `null` when one is already in flight or the queue is empty. */
  deliverNext(now: number): string | null {
    if (this.sql.exec("SELECT 1 FROM mailbox WHERE state = 'delivering'").toArray().length) return null
    const row = this.sql
      .exec<{ seq: number; dk: string; nonce: string; blob: ArrayBuffer; exp: number }>(
        "SELECT seq, dk, nonce, blob, exp FROM mailbox WHERE state = 'queued' AND exp > ? ORDER BY seq LIMIT 1",
        now,
      )
      .toArray()[0]
    if (!row) return null
    this.sql.exec("UPDATE mailbox SET state = 'delivering' WHERE seq = ?", row.seq)
    return JSON.stringify({
      t: 'mbox.item',
      seq: row.seq,
      from: row.dk,
      nonce: row.nonce,
      d: b64url(new Uint8Array(row.blob)),
      exp: row.exp,
    })
  }

  /** Applies the host's ack and returns the note for that device, if the seq was in flight. */
  ack(msg: Msg): MailboxNote | null {
    const seq = typeof msg.seq === 'number' ? msg.seq : Number(msg.seq)
    if (!Number.isSafeInteger(seq)) return null
    const row = this.sql
      .exec<{ dk: string; nonce: string }>("SELECT dk, nonce FROM mailbox WHERE seq = ? AND state = 'delivering'", seq)
      .toArray()[0]
    if (!row) return null
    this.sql.exec('DELETE FROM mailbox WHERE seq = ?', seq)
    const note =
      msg.ok === true
        ? { t: 'mbox.delivered', nonce: row.nonce }
        : { t: 'mbox.failed', nonce: row.nonce, code: FAIL_CODES[msg.code as string] === true ? msg.code : 'invalid' }
    return { dk: row.dk, text: JSON.stringify(note) }
  }

  expire(now: number): MailboxNote[] {
    const rows = this.sql.exec<{ dk: string; nonce: string }>('SELECT dk, nonce FROM mailbox WHERE exp <= ?', now).toArray()
    this.sql.exec('DELETE FROM mailbox WHERE exp <= ?', now)
    return rows.map((row) => ({ dk: row.dk, text: JSON.stringify({ t: 'mbox.expired', nonce: row.nonce }) }))
  }

  /** The host went away: what it didn't ack goes back to the queue. */
  requeue(): void {
    this.sql.exec("UPDATE mailbox SET state = 'queued' WHERE state = 'delivering'")
  }

  any(): boolean {
    return this.sql.exec('SELECT 1 FROM mailbox LIMIT 1').toArray().length > 0
  }

  private state(dk: string, nonce: string): string | null {
    return this.sql.exec<{ state: string }>('SELECT state FROM mailbox WHERE dk = ? AND nonce = ?', dk, nonce).toArray()[0]?.state ?? null
  }
}
