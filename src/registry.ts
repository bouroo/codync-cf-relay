/** The enrollment table, the nonce window for signed HTTP requests, and the register-rate windows. */

import { DurableObject } from 'cloudflare:workers'
import { NONCE_TTL_MS } from './sig.ts'
import type { Env } from './env.ts'

export const REGISTER_WINDOW_MS = 60_000

export interface ComputerRow {
  id: string
  signPub: string
  status: string
}

export interface Enrollment {
  id: string
  signPub: string
  boxPub: string
  name: string
  platform: string
  device: string | null
  version: string
  now: number
}

export class Registry extends DurableObject<Env> {
  private readonly sql: SqlStorage

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env)
    this.sql = ctx.storage.sql
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS computers(
        id TEXT PRIMARY KEY,
        sign_pub TEXT NOT NULL,
        box_pub TEXT NOT NULL,
        name TEXT NOT NULL,
        platform TEXT NOT NULL,
        device TEXT,
        version TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'active',
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS nonces(
        kid TEXT NOT NULL,
        nonce TEXT NOT NULL,
        exp INTEGER NOT NULL,
        PRIMARY KEY(kid, nonce)
      );
      CREATE TABLE IF NOT EXISTS attempts(kind TEXT NOT NULL, at INTEGER NOT NULL);
    `)
  }

  computer(id: string): ComputerRow | null {
    const row = this.sql.exec<{ id: string; sign_pub: string; status: string }>('SELECT id, sign_pub, status FROM computers WHERE id = ?', id).toArray()[0]
    return row ? { id: row.id, signPub: row.sign_pub, status: row.status } : null
  }

  /** The operator's view: every enrolled computer. */
  list(): { id: string; name: string; platform: string; status: string; updated_at: number }[] {
    return this.sql
      .exec<{ id: string; name: string; platform: string; status: string; updated_at: number }>(
        'SELECT id, name, platform, status, updated_at FROM computers ORDER BY created_at',
      )
      .toArray()
  }

  countComputers(): number {
    return this.sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM computers').one().n
  }

  /** Insert or refresh a computer. The id is derived from `signPub`, so the key does not change. */
  register(row: Enrollment): void {
    this.sql.exec(
      `INSERT INTO computers(id, sign_pub, box_pub, name, platform, device, version, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
       ON CONFLICT(id) DO UPDATE SET name = excluded.name, device = excluded.device, version = excluded.version,
         box_pub = excluded.box_pub, updated_at = excluded.updated_at`,
      row.id,
      row.signPub,
      row.boxPub,
      row.name,
      row.platform,
      row.device,
      row.version,
      row.now,
      row.now,
    )
  }

  /** `false` when this nonce was already seen and is still inside its 10-minute window. */
  rememberNonce(kid: string, nonce: string, now: number): boolean {
    this.sql.exec('DELETE FROM nonces WHERE exp <= ?', now)
    if (this.sql.exec('SELECT 1 FROM nonces WHERE kid = ? AND nonce = ?', kid, nonce).toArray().length) return false
    this.sql.exec('INSERT INTO nonces(kid, nonce, exp) VALUES (?, ?, ?)', kid, nonce, now + NONCE_TTL_MS)
    return true
  }

  /** Keeps a lost computer out: it can no longer register, connect, or be reached by its devices. */
  setStatus(id: string, status: 'active' | 'disabled'): boolean {
    return this.sql.exec('UPDATE computers SET status = ?, updated_at = ? WHERE id = ?', status, Date.now(), id).rowsWritten === 1
  }

  /** Forgets a computer and frees its place; it needs the token to enroll again. */
  forget(id: string): boolean {
    return this.sql.exec('DELETE FROM computers WHERE id = ?', id).rowsWritten === 1
  }

  /** Counts one attempt of `kind` at `at`, or `false` when the last minute already holds `limit` of them. */
  attempt(kind: string, at: number, limit: number): boolean {
    this.sql.exec('DELETE FROM attempts WHERE at <= ?', at - REGISTER_WINDOW_MS)
    if (this.sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM attempts WHERE kind = ?', kind).one().n >= limit) return false
    this.sql.exec('INSERT INTO attempts(kind, at) VALUES (?, ?)', kind, at)
    return true
  }
}
