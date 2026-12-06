# Codync relay on Cloudflare

A self-hosted [Codync](https://github.com/leepokai/Codync) relay that runs on a Cloudflare free account: a Worker in front of one Durable Object per computer. It speaks the same WebSocket subset the Codync host and phones already use ([`docs/reference/remote-relay.md`](https://github.com/leepokai/Codync/blob/main/docs/reference/remote-relay.md)), so no client change is needed. It never decrypts a chat frame, holds no account, and keeps only what routing needs: an enrollment table, each computer's signed ACL, and ciphertext mailbox items.

Ported from [`leepokai/Codync`](https://github.com/leepokai/Codync) `private-relay/` (Apache-2.0, see [NOTICE](NOTICE)). The Node version owns one SQLite file; this one keeps the same tables in the Durable Objects' SQLite, so a room survives hibernation and redeploys.


## Deploy

Needs a Cloudflare account and a zone it can serve (a `workers.dev` subdomain works if you drop the `routes` line).

```bash
npm ci
cp wrangler.toml wrangler.live.toml          # your own hostname and settings; git-ignored
npx wrangler secret put CODYNC_PRIVATE_RELAY_TOKEN   # 16–256 visible ASCII characters
npm run deploy                               # wrangler deploy -c wrangler.live.toml
```

`wrangler.toml` is the template that carries the two bindings, the `new_sqlite_classes` migration and these vars. The live settings live in `wrangler.live.toml`, which git ignores, so a fork never records a real hostname.

| var | meaning |
|---|---|
| `CODYNC_PRIVATE_RELAY_PUBLIC_URL` | the address computers put in their Relay address, e.g. `https://relay.example.com`. Every `Codync-Sig` must be signed for its host. |
| `CODYNC_PRIVATE_RELAY_ALIASES` | other addresses the relay answers to, comma-separated, e.g. `https://codync-cf-relay.example.workers.dev` — add one for every address a computer or phone may be pointed at. |
| `CODYNC_PRIVATE_RELAY_MAX_COMPUTERS` | places in the enrollment table (default 32). |

**The hostname must match exactly on all three.** A computer signs `Codync-Sig` for the address someone typed into its Relay address, and the phone signs for the address it dials; the Worker only accepts the authorities in the two vars above. Point a computer at `https://relay.x.workers.dev` while the var says `https://relay.example.com` and every request is `401 badSignature` — the host then reconnects forever. The 401 names the accepted addresses, so check it first. The request's own `Host` header is deliberately never trusted: an attacker chooses it along with the signature, so honouring it would let a signature made for another relay verify here.

`CODYNC_PRIVATE_RELAY_TOKEN` is a Worker secret: a computer this relay does not already know can enroll only by presenting it. One already enrolled refreshes and reconnects with its own key, without the token. Changing the token only stops new enrollments.

To serve it on your own hostname, set `routes = [{ pattern = "relay.example.com", custom_domain = true }]` in `wrangler.live.toml` (the zone must be in the same account) and keep `CODYNC_PRIVATE_RELAY_PUBLIC_URL` in step with it.

Free plan only: SQLite-backed Durable Objects, the hibernation API for sockets, one alarm per room for the 30-second mailbox sweep. No D1, no queue, no container.

## Point a computer at it

On the computer (not on the relay), in Codync's Computers settings turn on **Reach from anywhere** (choose *Use your own relay* if Codync asks you to add the computer to your account), set **Relay address** to `https://relay.example.com`, and paste the same value as `CODYNC_PRIVATE_RELAY_TOKEN` into **Relay token**. The token is sent only in the `Codync-Relay-Token` header, never in a URL, and phones never see it. Or:

```bash
codync-host cloud --url https://relay.example.com --token
```

`--token` reads the token without echo (or one line from stdin when piped). `--clear-url` forgets the saved address and token. Each computer keeps its own `identity.json`; do not copy it to a second machine — register the second one on its own. Both can share this relay; they are separate rooms.

Phones learn the address from the pairing code and from the next `hello`; they have no address field of their own.

## What it does not do

- **Accounts** (`/v1/me`, devices, claims, grants, access requests) — `404`.
- **Access requests** — `404`.
- **Public routine webhooks** (`POST /v1/hooks/{computerId}/{hookId}`) — `404`.
- **Remote screen over the relay** — needs TURN, which this does not issue (`POST /v1/host/screen-ice` is `404`). Direct Wi-Fi and Tailscale screen still work.
- **Push (APNs)** — untouched. The phone's APNs ticket is sealed with Codync's own `TICKET_KEY` and its topic is fixed to `com.pokai.Codync.ios`, so a self-hosted relay cannot send push; the official notification worker keeps doing it.
- It does bounce a connector sign-in on the phone back to the app (`GET /v1/oauth/callback`, `/v1/oauth/callback/dev` → `codync://oauth…`, `Cache-Control: no-store`), as Codync Cloud does.

Devices approved through a Codync account stay on the computer but cannot connect while it uses this relay; they can again once it goes back to Codync's relay. Devices paired with a QR code are unaffected.

## Manage computers

The relay's only state is the `Registry` Durable Object (one instance, name `"registry"`). With the relay token:

```bash
# List enrolled computers.
curl -s -H "Codync-Relay-Token: $TOKEN" https://relay.example.com/v1/admin/computers

# A lost machine: it can no longer register, connect, or be reached by its devices.
curl -s -H "Codync-Relay-Token: $TOKEN" -H 'content-type: application/json' \
  -d '{"status":"disabled"}' https://relay.example.com/v1/admin/computers/<computerId>

# Or forget it and free its place; it needs the token to enroll again.
curl -s -H "Codync-Relay-Token: $TOKEN" -H 'content-type: application/json' \
  -d '{"forget":true}' https://relay.example.com/v1/admin/computers/<computerId>
```

`{"status":"active"}` re-enables one. `computerId` is `b64url(SHA-256(hostSignPub)[0..16])` — the host prints it, and the QR pairing code carries it. Nothing needs a restart: the room reads the enrollment on every connect.

## Layout

| file | what |
|---|---|
| `src/http.ts` | Worker routes: `/health`, register, state, the two OAuth bounces, the WebSocket upgrades, the token-guarded admin route. |
| `src/registry.ts` | `Registry` DO: enrollment table, signed-request nonces, enrollment/rejection rate windows. |
| `src/room.ts` | `RelayRoom` DO, one per `computerId`: host and device sockets via `acceptWebSocket` + attachments, ACL, presence, forwarding, the mailbox alarm. |
| `src/mailbox.ts` | The offline mailbox (§7.7), unchanged but for `SqlStorage`. |
| `src/codec.ts`, `sig.ts`, `acl.ts` | Base64url, `Codync-Sig`, the signed ACL — unchanged. |
| `test/` | `vitest` on `@cloudflare/vitest-pool-workers`, the protocol vectors from Codync (unchanged), and a reference device/host implementation to drive a real encrypted handshake through the relay. |

## Verify

```bash
npm ci
npx tsc --noEmit
npm test
```

The tests cover enrollment and its rationing, ACL versions, admission (ACL, pairing offers, socket caps), presence and socket replacement, a full end-to-end handshake and frames, the mailbox, replay and silence, and the OAuth bounce.

`GET /health` returns `{"ok":true}`.

## License

Apache-2.0. Ported from `leepokai/Codync` `private-relay/`; see [NOTICE](NOTICE).
