import type { Store } from "../db.js";

/**
 * In demo mode there is no manager sending keep-alives, so connected agents
 * would otherwise look stale as the process stays up. Refresh their presence
 * when the demo feed is read or synced. Disconnected agents keep their seeded
 * last-seen time.
 */
export function refreshDemoPresence(store: Store, now: Date = new Date()): void {
  store.db
    .prepare("UPDATE agents SET last_seen = ? WHERE status = 'connected'")
    .run(now.toISOString());
}
