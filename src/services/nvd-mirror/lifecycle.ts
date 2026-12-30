/**
 * @fileoverview HTTP-only incremental refresh. All sessions sharing the file share the two-hour floor.
 * @module services/nvd-mirror/lifecycle
 */
import { McpError } from '@cyanheads/mcp-ts-core/errors';
import type { Mirror } from '@cyanheads/mcp-ts-core/mirror';
import { schedulerService } from '@cyanheads/mcp-ts-core/utils';

const JOB = 'nvd-cves';
const INTERVAL_MS = 2 * 60 * 60 * 1000;
/** Tolerate cron wake-up and SQLite open jitter while still gating faster (even per-minute) crons. */
const JITTER_TOLERANCE_MS = 30_000;

/** Reserve a tick atomically across restarts. Scheduled work never starts an initial load. */
export async function refreshIfDue(mirror: Mirror, signal: AbortSignal) {
  if (signal.aborted || !(await mirror.ready())) return;
  const db = await mirror.raw();
  const now = Date.now();
  const reservation = db
    .prepare(
      'UPDATE nvd_metadata SET scheduled=? WHERE id=1 AND (scheduled IS NULL OR scheduled<=?)',
    )
    .run(now, now - (INTERVAL_MS - JITTER_TOLERANCE_MS));
  if (!reservation.changes) return;
  try {
    await mirror.runSync({ mode: 'refresh', signal });
  } catch (err) {
    if (signal.aborted || (err instanceof McpError && err.data?.reason === 'sync_locked')) return;
    throw err;
  }
}

/** The returned teardown drains a running job before releasing its store. */
export async function scheduleRefresh(mirror: Mirror, cron: string) {
  const controller = new AbortController();
  let active: Promise<void> | undefined;
  await schedulerService.schedule(
    JOB,
    cron,
    () => {
      active = refreshIfDue(mirror, controller.signal).finally(() => {
        active = undefined;
      });
      return active;
    },
    'Refresh NVD CVEs',
  );
  schedulerService.start(JOB);
  return async () => {
    schedulerService.remove(JOB);
    controller.abort();
    await active;
  };
}
