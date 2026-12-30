/**
 * @fileoverview Read CVE pages and contributor names in a single SQLite snapshot.
 * @module services/nvd-mirror/read
 */
import { type Context, z } from '@cyanheads/mcp-ts-core';
import {
  JsonRpcErrorCode,
  McpError,
  requestCancelled,
  serviceUnavailable,
  validationError,
} from '@cyanheads/mcp-ts-core/errors';
import type { Mirror, SqliteHandle, SqlValue } from '@cyanheads/mcp-ts-core/mirror';
import type { ServerConfig } from '../../config/server-config.js';
import { DAY_MS, parseDateTime } from '../nvd-cve/dates.js';
import type { SearchCvesParams } from '../nvd-cve/nvd-cve-service.js';
import { rawCveItemSchema } from '../nvd-cve/types.js';

/** Mirror coverage failures apply only when the operator disallows a live read. */
export const mirrorUnavailable = {
  reason: 'nvd_mirror_unavailable',
  code: JsonRpcErrorCode.ServiceUnavailable,
  when: 'The server requires a local CVE snapshot but cannot read a completed one.',
  retryable: true,
  thrownBy: 'service',
  recovery:
    'Ask the server operator to initialize or verify the NVD snapshot, or enable live fallback.',
} as const;

/** Date of the last completed sync. A failed or ongoing refresh can also have committed pages. */
export function snapshotNotice(snapshot: SnapshotTime) {
  return `Local NVD snapshot through ${snapshot.snapshotThrough}. Last successful sync completed at ${snapshot.snapshotCompletedAt}. Newer changes may be missing.`;
}

/** The requested cutoff stays fixed across restarts, independently of the completion clock. */
export type SnapshotTime = { snapshotThrough: string; snapshotCompletedAt: string };

function unavailable(cause?: unknown) {
  return serviceUnavailable(
    'A completed NVD snapshot is unavailable.',
    { reason: mirrorUnavailable.reason },
    { cause },
  );
}

function instant(value: string) {
  const result = parseDateTime(value);
  if (result === undefined)
    throw validationError('Invalid NVD date.', { reason: 'invalid_date_format' });
  return result;
}

const namesSchema = z.array(z.tuple([z.string(), z.string()]));

function rows(db: SqliteHandle, where: string, values: SqlValue[], limit: number, offset: number) {
  const total = db
    .prepare<{ total: number }>(`SELECT count(*) AS total FROM cves ${where}`)
    .get(...values);
  if (!total) throw unavailable();
  const page = db
    .prepare<{ payload: string }>(
      `SELECT payload FROM cves ${where} ORDER BY published, rowid LIMIT ? OFFSET ?`,
    )
    .all(...values, limit, offset);
  return {
    items: page.map(({ payload }) => rawCveItemSchema.parse(JSON.parse(payload))),
    totalResults: total.total,
  };
}

function query(db: SqliteHandle, params: SearchCvesParams) {
  const clauses: string[] = [];
  const values: SqlValue[] = [];
  if (params.keyword) {
    // Quote each word so caller punctuation cannot introduce MATCH syntax or SQLite operators.
    const words = params.keyword.match(/[\p{L}\p{N}]+/gu);
    if (!words)
      throw validationError('Enter a keyword containing a word or number.', {
        reason: 'nvd_request_rejected',
        recovery: { hint: 'Use a keyword with at least one letter or number.' },
      });
    const terms = params.exactPhrase
      ? [`"${words.join(' ')}"`]
      : [...new Set(words)].map((word) => `"${word}"*`);
    // Keep each prefix conjunction small for SQLite's parser. Every group must match the same CVE.
    const groups = [];
    for (let i = 0; i < terms.length; i += 32) groups.push(terms.slice(i, i + 32).join(' '));
    clauses.push(`rowid IN (SELECT cves_fts.rowid FROM json_each(?) AS terms CROSS JOIN cves_fts
      WHERE cves_fts MATCH terms.value GROUP BY cves_fts.rowid HAVING count(*) = ?)`);
    values.push(JSON.stringify(groups), groups.length);
  }
  if (params.cweId) {
    if (!/^(?:CWE-\d+|NVD-CWE-(?:Other|noinfo))$/.test(params.cweId))
      throw validationError('Invalid NVD weakness identifier.', { reason: 'nvd_request_rejected' });
    clauses.push('EXISTS (SELECT 1 FROM json_each(weaknesses) WHERE value = ?)');
    values.push(params.cweId);
  }
  if (params.severityParam) {
    clauses.push('EXISTS (SELECT 1 FROM json_each(bands) WHERE value = ?)');
    values.push((params.severityVersion ?? 'v3') + params.severityParam);
  }
  if (params.noRejected) clauses.push('rejected = 0');
  if (params.kevOnly) clauses.push('kev IS NOT NULL');
  for (const [column, start, end] of [
    ['published', params.pubStartDate, params.pubEndDate],
    ['modified', params.lastModStartDate, params.lastModEndDate],
    ['kev', params.kevStartDate, params.kevEndDate],
  ] as const) {
    if (start && end) {
      clauses.push(`${column} BETWEEN ? AND ?`);
      values.push(instant(start), instant(end));
    }
  }
  return rows(
    db,
    clauses.length ? `WHERE ${clauses.join(' AND ')}` : '',
    values,
    Math.min(params.limit ?? 20, 2000),
    params.offset ?? 0,
  );
}

/** Undefined selects the live route, which retains the original tool context and deadline. */
export function createSnapshotReader(
  mirror: Mirror,
  config: Pick<ServerConfig, 'mirrorFallbackLive' | 'mirrorRecentDaysLive'>,
) {
  const { mirrorFallbackLive: fallback, mirrorRecentDaysLive: days } = config;
  async function read<T>(
    ctx: Context,
    lookup: (db: SqliteHandle, throughMs: number) => T | undefined,
  ) {
    if (ctx.signal.aborted) throw requestCancelled('NVD lookup cancelled.');
    try {
      const db = await mirror.raw();
      if (ctx.signal.aborted) throw requestCancelled('NVD lookup cancelled.');
      return db.transaction(() => {
        const meta = db
          .prepare<{ through: string; completed_at: string }>(
            'SELECT through, completed_at FROM nvd_metadata JOIN mirror_sync_state USING(id) WHERE id=1',
          )
          .get();
        const throughMs = meta?.through ? parseDateTime(meta.through) : undefined;
        if (
          throughMs === undefined ||
          !meta?.completed_at ||
          !db.prepare('SELECT 1 FROM cves LIMIT 1').get()
        )
          throw unavailable();
        const data = lookup(db, throughMs);
        if (!data) return;
        return {
          ...data,
          snapshot: { snapshotThrough: meta.through, snapshotCompletedAt: meta.completed_at },
        };
      });
    } catch (cause) {
      if (ctx.signal.aborted || (cause instanceof Error && cause.name === 'AbortError'))
        throw cause;
      const operational =
        (cause instanceof McpError &&
          (cause.code === JsonRpcErrorCode.DatabaseError ||
            cause.data?.reason === mirrorUnavailable.reason)) ||
        cause instanceof SyntaxError ||
        cause instanceof z.ZodError ||
        (cause instanceof Error && 'code' in cause && String(cause.code).startsWith('SQLITE_'));
      if (!operational) throw cause;
      if (!fallback) throw unavailable(cause);
      ctx.log.warning('Local NVD snapshot unavailable. Querying NVD directly.');
      return;
    }
  }
  return {
    search(params: SearchCvesParams, ctx: Context) {
      const ends = [params.pubEndDate, params.lastModEndDate, params.kevEndDate]
        .filter((end): end is string => Boolean(end))
        .map(instant);
      if (fallback && days && ends.some((end) => end >= Date.now() - days * DAY_MS)) return;
      return read(ctx, (db, throughMs) => {
        const pastCutoff = ends.some((end) => end > throughMs);
        if (pastCutoff && fallback) return;
        return { ...query(db, params), ...(pastCutoff && { pastCutoff }) };
      });
    },
    async byId(ids: string[], resolveSources: boolean, ctx: Context) {
      const data = await read(ctx, (db) => {
        const result = rows(
          db,
          'WHERE id IN (SELECT value FROM json_each(?))',
          [JSON.stringify(ids)],
          ids.length,
          0,
        );
        const names = resolveSources && result.items.length ? readNames(db) : undefined;
        return { ...result, resolveSource: (id: string) => names?.get(id) ?? id };
      });
      if (fallback && data && data.items.length < new Set(ids).size) return;
      return data;
    },
  };
}

/** Contributor names are part of the snapshot. A missing dictionary cannot stand in for an empty one. */
export function readNames(db: SqliteHandle) {
  const metadata = db.prepare<{ names: string }>('SELECT names FROM nvd_metadata WHERE id=1').get();
  if (!metadata?.names) throw unavailable();
  return new Map(namesSchema.parse(JSON.parse(metadata.names)));
}
