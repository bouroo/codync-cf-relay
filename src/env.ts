import type { Registry } from './registry.ts'
import type { RelayRoom } from './room.ts'

export interface Env {
  REGISTRY: DurableObjectNamespace<Registry>
  ROOM: DurableObjectNamespace<RelayRoom>
  /** The address computers put in their Relay address; every `Codync-Sig` is signed for its host. */
  CODYNC_PRIVATE_RELAY_PUBLIC_URL: string
  /** Required to enroll a computer this relay does not already know. */
  CODYNC_PRIVATE_RELAY_TOKEN?: string
  /** Places in the enrollment table. */
  CODYNC_PRIVATE_RELAY_MAX_COMPUTERS?: string
}
