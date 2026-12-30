/**
 * @fileoverview Durable NVD page traversal. Publication order cannot serve as a modification cursor.
 * @module services/nvd-mirror/sync
 */
import { z } from '@cyanheads/mcp-ts-core';
import { serviceUnavailable } from '@cyanheads/mcp-ts-core/errors';
import {
  defineMirror,
  type MirrorRunOptions,
  type SyncContext,
  type SyncPage,
  sqliteMirrorStore,
} from '@cyanheads/mcp-ts-core/mirror';
import { logger, requestContextService } from '@cyanheads/mcp-ts-core/utils';
import { DAY_MS, MAX_WINDOW_DAYS, parseDateTime } from '../nvd-cve/dates.js';
import { type RawCveItem, rawCveItemSchema, rawCveResponseSchema } from '../nvd-cve/types.js';
import { getNvdHttpClient } from '../nvd-http/nvd-http-client.js';
import { parseNvdResponse } from '../nvd-http/parse-nvd-response.js';
import { indexSources, SOURCE_PAGE_SIZE } from '../nvd-source/nvd-source-service.js';
import { type RawNvdSource, rawNvdSourceResponseSchema } from '../nvd-source/types.js';

const cursorSchema = z.object({
  until: z.int(),
  from: z.int().optional(),
  offset: z.int().nonnegative(),
  total: z.int().nonnegative().optional(),
  done: z.boolean().optional(),
});

function incomplete() {
  return serviceUnavailable('NVD returned an incomplete catalog page. Retry the sync.', {
    reason: 'nvd_invalid_response',
    retryable: true,
  });
}

function request(signal: AbortSignal) {
  signal.throwIfAborted();
  const { requestId, timestamp } = requestContextService.createRequestContext({
    operation: 'nvd-mirror-sync',
  });
  return {
    requestId,
    signal,
    timestamp,
    log: { debug: (message: string) => logger.debug(message) },
  };
}

async function fetchNames(signal: AbortSignal) {
  const sources: RawNvdSource[] = [];
  let total: number;
  do {
    const page = parseNvdResponse(
      rawNvdSourceResponseSchema,
      await getNvdHttpClient().get(
        'source/2.0',
        { startIndex: sources.length, resultsPerPage: SOURCE_PAGE_SIZE },
        request(signal),
      ),
      'source/2.0',
    );
    if (
      !page.sources.length ||
      page.startIndex !== sources.length ||
      !Number.isSafeInteger(page.totalResults)
    )
      throw incomplete();
    sources.push(...page.sources);
    total = page.totalResults;
    if (sources.length > total) throw incomplete();
  } while (sources.length < total);
  return indexSources(sources);
}

const ISO_DATE = /^(\d{4})-(\d{2})-(\d{2})$/;
const MIGRATION_CHUNK_SIZE = 1000;
const EASTERN_PARTS = new Intl.DateTimeFormat('en-US', {
  timeZone: 'America/New_York',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hourCycle: 'h23',
});
const migrationPayloadSchema = rawCveItemSchema.pick({
  metrics: true,
  cisaExploitAdd: true,
});

const CVSS_BAND_KEYS = [
  ['cvssMetricV2', 'v2'],
  ['cvssMetricV30', 'v3'],
  ['cvssMetricV31', 'v3'],
  ['cvssMetricV40', 'v4'],
] as const;

/**
 * NVD's `cvssV{2,3,4}Severity` filters match only `Primary` metrics: outer `baseSeverity` on
 * v2 and `cvssData.baseSeverity` on v3.0/v3.1/v4.0. Deduplicate so repeated primaries store once.
 */
function extractBands(metrics: RawCveItem['metrics']): string[] {
  const bands = new Set<string>();
  for (const [key, version] of CVSS_BAND_KEYS) {
    for (const metric of metrics?.[key] ?? []) {
      if (metric.type !== 'Primary') continue;
      const band =
        key === 'cvssMetricV2'
          ? (metric.baseSeverity ?? metric.cvssData?.baseSeverity)
          : (metric.cvssData?.baseSeverity ?? metric.baseSeverity);
      if (band) bands.add(version + band);
    }
  }
  return [...bands];
}

/**
 * Convert an NVD `cisaExploitAdd` date (`YYYY-MM-DD`) to `00:00:00.000` in `America/New_York`
 * (`05:00Z` EST, `04:00Z` EDT), independent of host `TZ`. Probing `05:00:00Z` lands at `00:00` EST
 * or `01:00` EDT — always on that calendar date and before the `02:00` DST transition — so spring-
 * forward and fall-back days resolve cleanly. Returns `null` when absent or invalid.
 */
function easternMidnight(value: string | undefined): number | null {
  if (!value) return null;
  const match = ISO_DATE.exec(value);
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const target = new Date(0);
  target.setUTCFullYear(year, month - 1, day);
  if (
    target.getUTCFullYear() !== year ||
    target.getUTCMonth() !== month - 1 ||
    target.getUTCDate() !== day
  ) {
    return null;
  }
  const targetUtcMs = target.getTime();
  const probeMs = targetUtcMs + 5 * 60 * 60 * 1000;
  const parts = EASTERN_PARTS.formatToParts(new Date(probeMs));
  const part = (type: Intl.DateTimeFormatPartTypes) =>
    Number(parts.find((p) => p.type === type)?.value);
  const local = new Date(0);
  local.setUTCFullYear(part('year'), part('month') - 1, part('day'));
  local.setUTCHours(part('hour') % 24, part('minute'), part('second'), 0);
  return targetUtcMs + (probeMs - local.getTime());
}

function row(cve: RawCveItem) {
  const published = cve.published && parseDateTime(cve.published);
  const modified = cve.lastModified && parseDateTime(cve.lastModified);
  if (!cve.id || typeof published !== 'number' || typeof modified !== 'number') throw incomplete();
  return {
    id: cve.id,
    published,
    modified,
    kev: easternMidnight(cve.cisaExploitAdd),
    rejected: Number(/^reject(?:ed)?$/i.test(cve.vulnStatus ?? '')),
    descriptions: (cve.descriptions ?? []).map((d) => d.value).join('\n'),
    weaknesses: JSON.stringify(
      cve.weaknesses?.flatMap((w) => w.description?.map((d) => d.value) ?? []) ?? [],
    ),
    bands: JSON.stringify(extractBands(cve.metrics)),
    payload: JSON.stringify(cve),
  };
}

/** Open lazily. The source dictionary changes independently of CVEs, so refresh it once per run. */
export function createCveMirror(path: string) {
  const store = sqliteMirrorStore({
    path,
    table: 'cves',
    primaryKey: 'id',
    version: 2,
    columns: {
      id: 'TEXT',
      published: 'INTEGER',
      modified: 'INTEGER',
      kev: 'INTEGER',
      rejected: 'INTEGER',
      descriptions: 'TEXT',
      weaknesses: 'TEXT',
      bands: 'TEXT',
      payload: 'TEXT',
    },
    fts: ['descriptions'],
    indexes: [{ columns: ['published'] }, { columns: ['modified'] }, { columns: ['kev'] }],
    migrations: [
      {
        version: 1,
        up(db) {
          /**
           * The runner commits each cursor with its page and clears the final cursor
           * on success. Publish coverage only in that same fenced transaction.
           * Keep a window's IDs across process restarts until its offset resets.
           */
          db.exec(`CREATE TABLE IF NOT EXISTS nvd_metadata (id INTEGER PRIMARY KEY, names TEXT, scheduled INTEGER, through TEXT);
        INSERT OR IGNORE INTO nvd_metadata(id) VALUES(1);
        CREATE TABLE IF NOT EXISTS nvd_seen (id TEXT PRIMARY KEY);
        CREATE TRIGGER IF NOT EXISTS publish_coverage AFTER UPDATE ON mirror_sync_state
        WHEN new.status = 'complete' BEGIN
          UPDATE nvd_metadata SET through = strftime('%Y-%m-%dT%H:%M:%fZ',
            json_extract(old.cursor, '$.until') / 1000.0, 'unixepoch') WHERE id=1;
          DELETE FROM nvd_seen;
        END;
        CREATE TRIGGER IF NOT EXISTS remember_page AFTER UPDATE ON mirror_sync_state
        WHEN new.mode = 'refresh' AND new.cursor IS NOT NULL AND new.cursor IS NOT old.cursor BEGIN
          DELETE FROM nvd_seen WHERE json_extract(new.cursor, '$.reset') = 1;
          INSERT INTO nvd_seen SELECT value FROM json_each(new.cursor, '$.ids');
        END;
        CREATE TRIGGER IF NOT EXISTS keep_newer BEFORE UPDATE ON cves
        WHEN new.modified < old.modified BEGIN SELECT RAISE(IGNORE); END;`);
        },
      },
      {
        version: 2,
        up(db) {
          /**
           * Recompute `bands` (Primary-only, deduplicated) and `kev` (America/New_York midnight)
           * from `payload` in bounded rowid batches so a full catalog upgrades without loading
           * every payload into memory at once. Guarded FTS triggers skip unchanged descriptions.
           */
          const select = db.prepare<{
            rowid: number;
            bands: string | null;
            kev: number | null;
            payload: string;
          }>(
            `SELECT rowid, bands, kev, payload FROM cves WHERE rowid > ? ORDER BY rowid LIMIT ${MIGRATION_CHUNK_SIZE}`,
          );
          const update = db.prepare('UPDATE cves SET bands = ?, kev = ? WHERE rowid = ?');
          let lastRowId = Number.MIN_SAFE_INTEGER;
          for (;;) {
            const batch = select.all(lastRowId);
            if (batch.length === 0) break;
            for (const item of batch) {
              const parsed = migrationPayloadSchema.parse(JSON.parse(item.payload));
              const bands = JSON.stringify(extractBands(parsed.metrics));
              const kev = easternMidnight(parsed.cisaExploitAdd);
              if (bands !== item.bands || kev !== item.kev) update.run(bands, kev, item.rowid);
              lastRowId = item.rowid;
            }
          }
        },
      },
    ],
  });
  const mirror = defineMirror({
    name: 'nvd-cves',
    store,
    async *sync({ mode, signal, cursor, checkpoint }: SyncContext): AsyncGenerator<SyncPage> {
      const position: z.infer<typeof cursorSchema> = cursor
        ? cursorSchema.parse(JSON.parse(cursor))
        : {
            until: Date.now(),
            offset: 0,
            ...(mode === 'refresh' && checkpoint && { from: Date.parse(checkpoint) }),
          };
      const db = await store.raw();
      if (!position.done) {
        const names = await fetchNames(signal);
        signal.throwIfAborted();
        db.prepare('UPDATE nvd_metadata SET names=? WHERE id=1').run(JSON.stringify([...names]));
      }
      while (!position.done) {
        const { from, until, offset } = position;
        const end = from === undefined ? until : Math.min(until, from + MAX_WINDOW_DAYS * DAY_MS);
        const page = parseNvdResponse(
          rawCveResponseSchema,
          await getNvdHttpClient().get(
            'cves/2.0',
            {
              resultsPerPage: 2000,
              startIndex: offset,
              ...(from !== undefined && {
                lastModStartDate: new Date(from).toISOString(),
                lastModEndDate: new Date(end).toISOString(),
              }),
            },
            request(signal),
          ),
          'cves/2.0',
        );
        const total = page.totalResults;
        if (
          page.startIndex !== offset ||
          !Number.isSafeInteger(total) ||
          total < 0 ||
          (!total && mode === 'init')
        )
          throw incomplete();
        /**
         * A later edit can move an earlier publication out of this window. Restart it if
         * its size changed rather than trusting a now-shifted offset. Full loads have no
         * modified filter and append new publications at the tail.
         */
        if (offset && position.total !== total && (from !== undefined || total < offset)) {
          position.offset = 0;
          continue;
        }
        const records = page.vulnerabilities.map(({ cve }) => row(cve));
        const ids = records.map((record) => record.id);
        if (
          new Set(ids).size !== ids.length ||
          ((mode === 'init' || offset > 0) &&
            db
              .prepare(
                `SELECT 1 FROM ${mode === 'init' ? 'cves' : 'nvd_seen'} WHERE id IN (SELECT value FROM json_each(?)) LIMIT 1`,
              )
              .get(JSON.stringify(ids)))
        )
          throw incomplete();
        position.offset += records.length;
        if (position.offset > total || (!records.length && position.offset < total))
          throw incomplete();
        position.total = total;
        /**
         * Ignore stamps after init started for checkpoint purposes. The first refresh
         * must include edits made to pages we already read during a long initial crawl.
         */
        for (const record of records) {
          if (record.modified > until) continue;
          const stamp = new Date(record.modified).toISOString();
          if (!checkpoint || stamp > checkpoint) checkpoint = stamp;
        }
        if (position.offset === total) {
          if (end === until) {
            position.done = true;
            if (mode === 'init' && !checkpoint) throw incomplete();
          } else {
            position.offset = 0;
            position.from = end;
          }
        }
        const next = mode === 'refresh' ? { ...position, reset: offset === 0, ids } : position;
        yield { records, cursor: JSON.stringify(next), checkpoint };
      }
    },
  });
  return {
    ...mirror,
    async runSync(options: MirrorRunOptions) {
      const status = await mirror.status();
      if (options.mode === 'refresh' && (!status.ready || !status.checkpoint)) {
        throw serviceUnavailable('Initialize the NVD snapshot before refreshing it.', {
          reason: 'nvd_mirror_unavailable',
        });
      }
      if (options.mode === 'init' && status.ready) {
        throw serviceUnavailable('The snapshot already exists. Use refresh to update it.');
      }
      return mirror.runSync(options);
    },
  };
}
