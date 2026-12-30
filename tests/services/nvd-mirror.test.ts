/**
 * @fileoverview Live and local CVE reads against the same catalog fixtures.
 * @module tests/services/nvd-mirror.test
 */

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sqliteMirrorStore } from '@cyanheads/mcp-ts-core/mirror';
import { createMockContext, runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as config from '@/config/server-config.js';
import { nvdCveResource } from '@/mcp-server/resources/definitions/nvd-cve.resource.js';
import { nvdGetCve } from '@/mcp-server/tools/definitions/nvd-get-cve.tool.js';
import { nvdGetCveHistory } from '@/mcp-server/tools/definitions/nvd-get-cve-history.tool.js';
import { nvdSearchCves } from '@/mcp-server/tools/definitions/nvd-search-cves.tool.js';
import { getNvdCveService, initNvdCveService } from '@/services/nvd-cve/nvd-cve-service.js';
import { getNvdHttpClient, initNvdHttpClient } from '@/services/nvd-http/nvd-http-client.js';
import { refreshIfDue, scheduleRefresh } from '@/services/nvd-mirror/lifecycle.js';
import { createSnapshotReader } from '@/services/nvd-mirror/read.js';
import { createCveMirror } from '@/services/nvd-mirror/sync.js';
import { inZone } from '../support/time-zone.js';

const first = {
  id: 'CVE-2020-9999',
  published: '2020-01-01T00:00:00.000',
  lastModified: '2025-01-05T00:00:00.000',
  descriptions: [{ lang: 'en', value: 'Blue red' }],
  vulnStatus: 'Analyzed',
};

beforeEach(() => {
  initNvdHttpClient(undefined, 1000);
  initNvdCveService({} as never, {} as never);
});
afterEach(() => vi.restoreAllMocks());

it('keeps a live page in upstream order with the unpaged count', async () => {
  const get = vi.spyOn(getNvdHttpClient(), 'get').mockResolvedValue({
    totalResults: 3,
    vulnerabilities: [{ cve: first }, { cve: { ...first, id: 'CVE-2020-1111' } }],
  });
  const result = await runToolContract(nvdSearchCves, { limit: 2 });
  expect(get).toHaveBeenCalledExactlyOnceWith(
    'cves/2.0',
    { resultsPerPage: 2, startIndex: 0, noRejected: true },
    expect.anything(),
  );
  expect(result.structuredContent).toMatchObject({
    cves: [{ cveId: 'CVE-2020-9999' }, { cveId: 'CVE-2020-1111' }],
  });
  expect(JSON.stringify(result.content)).toContain('Blue red');
});

const second = {
  ...first,
  id: 'CVE-2020-1111',
  published: '2020-01-03T00:00:00.000',
  lastModified: '2025-01-01T00:00:00.000',
  sourceIdentifier: 'id',
  descriptions: [
    { lang: 'en', value: 'Blue green red' },
    { lang: 'es', value: 'Azul' },
  ],
  metrics: {
    cvssMetricV31: [{ type: 'Primary', cvssData: { baseSeverity: 'HIGH', baseScore: 8 } }],
  },
  cisaExploitAdd: '2021-01-01',
  weaknesses: [{ source: 'id', description: [{ lang: 'en', value: 'CWE-79' }] }],
};
const third = { ...first, id: 'CVE-2020-2222', vulnStatus: 'Rejected' };
const sources = {
  startIndex: 0,
  totalResults: 1,
  sources: [{ name: 'Contributor', sourceIdentifiers: ['id'] }],
};
const page = (startIndex: number, totalResults: number, ...items: (typeof first)[]) => ({
  startIndex,
  totalResults,
  vulnerabilities: items.map((cve) => ({ cve })),
});
describe('snapshot', () => {
  let directory: string;
  let mirror: ReturnType<typeof createCveMirror>;
  function serve(mirrorFallbackLive = false, mirrorRecentDaysLive = 2) {
    initNvdCveService(
      {} as never,
      {} as never,
      createSnapshotReader(mirror, { mirrorFallbackLive, mirrorRecentDaysLive }),
    );
  }
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2025-01-06T00:00:00Z'));
    directory = mkdtempSync(join(tmpdir(), 'nvd-test-'));
    mirror = createCveMirror(join(directory, 'test.sqlite'));
    serve();
  });
  afterEach(async () => {
    await mirror.close();
    vi.useRealTimers();
    rmSync(directory, { recursive: true });
  });
  async function seed() {
    const get = vi
      .spyOn(getNvdHttpClient(), 'get')
      .mockRejectedValue(new Error('unexpected request'))
      .mockResolvedValueOnce(sources)
      .mockResolvedValueOnce(page(0, 3, first, third))
      .mockResolvedValueOnce(page(2, 3, second));
    await mirror.runSync({ mode: 'init' });
    expect(await mirror.status()).toMatchObject({
      ready: true,
      total: 3,
      checkpoint: '2025-01-05T00:00:00.000Z',
    });
    return get.mockClear();
  }
  it('keeps full counts past the end, distinguishes absence, and filters before slicing', async () => {
    const get = await seed();
    for (const [input, ids, total] of [
      [{ keyword: 'blue red', exactPhrase: true }, [first.id], 1],
      [{ keyword: '"blu" - red', offset: 1, limit: 1 }, [second.id], 2],
      [{ keyword: 'blue OR red' }, [], 0],
      [{ keyword: 'blue_red', offset: 2 }, [], 2],
      [{ noRejected: false }, [first.id, third.id, second.id], 3],
      [
        {
          severity: 'HIGH',
          cweId: 'CWE-79',
          kevOnly: true,
          kevStartDate: '2021-01-01T00:00-05:00',
          kevEndDate: '2021-01-01T05:00Z',
        },
        [second.id],
        1,
      ],
      [
        {
          lastModStartDate: '2025-01-04T00:00',
          lastModEndDate: '2025-01-06T00:00',
          pubStartDate: '2019-12-31T00:00',
          pubEndDate: '2020-01-02T00:00',
        },
        [first.id],
        1,
      ],
      [{ severity: 'HIGH', severityVersion: 'v4' }, [], 0],
      [{ severity: 'HIGH', severityVersion: 'v2' }, [], 0],
      [{ cweId: 'NVD-CWE-Other' }, [], 0],
      [{ keyword: `${'%'.repeat(5000)}blue`, limit: 2001 }, [first.id, second.id], 2],
    ] as const) {
      const result = await runToolContract(nvdSearchCves, input);
      expect(result.structuredContent).toMatchObject({
        totalCount: total,
        cves: ids.map((cveId) => ({ cveId })),
        returned: ids.length,
        notice: expect.stringContaining('snapshot'),
      });
      expect(JSON.stringify(result.content)).toContain('snapshot');
      for (const id of ids) expect(JSON.stringify(result.content)).toContain(id);
    }
    for (const input of [{ keyword: '"%' }, { cweId: 'bad' }]) {
      const failure = await runToolContract(nvdSearchCves, input);
      expect(failure.structuredContent).toMatchObject({
        error: { data: { reason: 'nvd_request_rejected', recovery: { hint: expect.any(String) } } },
      });
    }
    expect(get).not.toHaveBeenCalled();
  });

  it('retains projection, partial IDs, and snapshot context for a single miss', async () => {
    const get = await seed();
    const missing = 'CVE-2020-4444';
    const brief = await runToolContract(nvdGetCve, {
      cveIds: [second.id, missing, first.id],
      brief: true,
    });
    expect(brief.structuredContent).toMatchObject({
      brief: true,
      missingIds: [missing],
      cves: [{ cveId: first.id }, { cveId: second.id }],
      notice: expect.stringContaining('snapshot'),
    });
    expect(JSON.stringify(brief.content)).toContain(missing);
    expect(JSON.stringify(brief.content)).toContain('Missing IDs refer only to this snapshot.');
    expect(brief.structuredContent).toHaveProperty(
      'notice',
      expect.stringContaining('Missing IDs refer only to this snapshot.'),
    );
    const full = await runToolContract(nvdGetCve, {
      cveIds: second.id,
      includeConfigurations: false,
      includeReferences: false,
      includeAffected: false,
    });
    expect(JSON.stringify(full.structuredContent)).not.toMatch(
      /configurationNodes|references|affectedProducts|Azul/,
    );
    expect(JSON.stringify(full.content)).not.toContain('Azul');
    await expect(
      nvdCveResource.handler(
        { cveId: missing },
        createMockContext({ errors: nvdCveResource.errors }),
      ),
    ).rejects.toMatchObject({
      data: { reason: 'cve_not_found', snapshotThrough: '2025-01-06T00:00:00.000Z' },
    });
    expect(get).not.toHaveBeenCalled();
  });

  it('qualifies the lookup that follows an empty live history when fallback is off', async () => {
    vi.spyOn(config, 'getServerConfig').mockReturnValue({
      ...config.getServerConfig(),
      mirrorEnabled: true,
      mirrorFallbackLive: false,
    });
    const get = await seed();
    const missing = 'CVE-2020-4444';
    get.mockResolvedValueOnce({ totalResults: 0, cveChanges: [] });
    const history = await runToolContract(nvdGetCveHistory, { cveId: missing });
    expect(history.structuredContent).toMatchObject({
      totalCount: 0,
      notice: expect.stringContaining('snapshot'),
    });
    expect(JSON.stringify(history.content)).toContain('snapshot');
    const miss = await runToolContract(nvdGetCve, { cveIds: missing });
    const hint = expect.stringContaining('refresh the snapshot');
    expect(miss.structuredContent).toMatchObject({
      error: { data: { reason: 'cve_not_found', recovery: { hint } } },
    });
    expect(JSON.stringify(miss.content)).toContain('refresh the snapshot');
    const batch = await runToolContract(nvdGetCve, { cveIds: [first.id, missing], brief: true });
    expect(batch.structuredContent).toMatchObject({ missingIds: [missing] });
    expect(JSON.stringify(batch.content)).toContain('**Missing IDs:** CVE-2020-4444');
    expect(get).toHaveBeenCalledExactlyOnceWith(
      'cvehistory/2.0',
      expect.objectContaining({ cveId: missing }),
      expect.anything(),
    );
  });

  it('distinguishes missing coverage from an empty page on all three routes', async () => {
    const get = vi.spyOn(getNvdHttpClient(), 'get').mockResolvedValue(page(0, 1, first));
    const failure = {
      error: {
        data: {
          reason: 'nvd_mirror_unavailable',
          recovery: { hint: expect.stringContaining('initialize') },
        },
      },
    };
    expect((await runToolContract(nvdSearchCves, {})).structuredContent).toMatchObject(failure);
    expect(
      (await runToolContract(nvdGetCve, { cveIds: first.id })).structuredContent,
    ).toMatchObject(failure);
    await expect(
      nvdCveResource.handler(
        { cveId: first.id },
        createMockContext({ errors: nvdCveResource.errors }),
      ),
    ).rejects.toMatchObject({ data: { reason: 'nvd_mirror_unavailable' } });
    expect(get).not.toHaveBeenCalled();
    serve(true);
    expect((await runToolContract(nvdSearchCves, {})).structuredContent).toMatchObject({
      totalCount: 1,
    });
    expect(
      (await runToolContract(nvdGetCve, { cveIds: first.id, brief: true })).structuredContent,
    ).toMatchObject({ returned: 1 });
    expect(get).toHaveBeenCalledTimes(2);
  });

  it('routes recent windows and missing IDs live only when allowed', async () => {
    const get = await seed();
    serve(true);
    get.mockResolvedValue(page(0, 0));
    for (const key of ['pubDays', 'lastModDays', 'kevDays']) {
      expect((await runToolContract(nvdSearchCves, { [key]: 1 })).structuredContent).toMatchObject({
        totalCount: 0,
      });
    }
    expect(
      (await runToolContract(nvdGetCve, { cveIds: [first.id, 'CVE-2024-9999'], brief: true }))
        .structuredContent,
    ).toMatchObject({ returned: 0 });
    expect(get).toHaveBeenCalledTimes(4);
    expect(
      (await runToolContract(nvdSearchCves, { keyword: 'blue' })).structuredContent,
    ).toMatchObject({ totalCount: 2 });
    serve(true, 0);
    expect(
      (await runToolContract(nvdSearchCves, { lastModDays: 1 })).structuredContent,
    ).toMatchObject({ totalCount: 1 });
    expect(get).toHaveBeenCalledTimes(4);
  });

  it('retains the init cursor through cancellation, process restart and a forbidden refresh', async () => {
    const get = vi
      .spyOn(getNvdHttpClient(), 'get')
      .mockRejectedValue(new Error('unexpected request'))
      .mockResolvedValueOnce(sources)
      .mockResolvedValueOnce(page(0, 2, first));
    const controller = new AbortController();
    await expect(
      mirror.runSync({
        mode: 'init',
        signal: controller.signal,
        onProgress: () => controller.abort(),
      }),
    ).rejects.toBeDefined();
    await mirror.close();
    mirror = createCveMirror(join(directory, 'test.sqlite'));
    await expect(mirror.runSync({ mode: 'refresh' })).rejects.toMatchObject({
      data: { reason: 'nvd_mirror_unavailable' },
    });
    get.mockResolvedValueOnce(sources).mockResolvedValueOnce(page(1, 2, second));
    vi.setSystemTime(new Date('2025-01-07T00:00:00Z'));
    await mirror.runSync({ mode: 'init' });
    expect(get).toHaveBeenLastCalledWith(
      'cves/2.0',
      { startIndex: 1, resultsPerPage: 2000 },
      expect.anything(),
    );
    expect(await mirror.status()).toMatchObject({
      ready: true,
      total: 2,
      checkpoint: '2025-01-05T00:00:00.000Z',
    });
    serve();
    expect(
      await nvdCveResource.handler(
        { cveId: first.id },
        createMockContext({ errors: nvdCveResource.errors }),
      ),
    ).toMatchObject({
      snapshotThrough: '2025-01-06T00:00:00.000Z',
      snapshotCompletedAt: '2025-01-07T00:00:00.000Z',
    });
  });

  it('resumes the exact interrupted window despite a later checkpoint and crosses 120-day gaps', async () => {
    const get = await seed();
    vi.setSystemTime(new Date('2025-06-06T00:00:00Z'));
    const changed = {
      ...first,
      lastModified: '2025-03-05T00:00:00.000',
      descriptions: [{ lang: 'en', value: 'Changed' }],
    };
    const older = { ...second, lastModified: '2025-02-01T00:00:00.000' };
    get
      .mockResolvedValueOnce(sources)
      .mockResolvedValueOnce(page(0, 2, changed))
      .mockRejectedValueOnce(new Error('stop'));
    await expect(mirror.runSync({ mode: 'refresh' })).rejects.toThrow('stop');
    expect(await mirror.status()).toMatchObject({
      ready: true,
      checkpoint: '2025-03-05T00:00:00.000Z',
    });
    vi.setSystemTime(new Date('2025-06-09T00:00:00Z'));
    get
      .mockResolvedValueOnce(sources)
      .mockResolvedValueOnce(page(1, 2, older))
      .mockResolvedValueOnce(page(0, 0));
    await mirror.runSync({ mode: 'refresh' });
    expect(get.mock.calls[4]?.[1]).toEqual({
      resultsPerPage: 2000,
      startIndex: 1,
      lastModStartDate: '2025-01-05T00:00:00.000Z',
      lastModEndDate: '2025-05-05T00:00:00.000Z',
    });
    expect(get.mock.calls[5]?.[1]).toEqual({
      resultsPerPage: 2000,
      startIndex: 0,
      lastModStartDate: '2025-05-05T00:00:00.000Z',
      lastModEndDate: '2025-06-06T00:00:00.000Z',
    });
    get.mockResolvedValueOnce(sources).mockResolvedValueOnce(page(0, 1, changed));
    await mirror.runSync({ mode: 'refresh' });
    expect(await mirror.status()).toMatchObject({
      ready: true,
      total: 3,
      checkpoint: '2025-03-05T00:00:00.000Z',
    });
    expect(
      (await runToolContract(nvdSearchCves, { keyword: 'Changed' })).structuredContent,
    ).toMatchObject({ totalCount: 1 });
    expect(
      (await runToolContract(nvdSearchCves, { keyword: 'blue' })).structuredContent,
    ).toMatchObject({ totalCount: 1 });
    expect((await mirror.store.integrityCheck()).ok).toBe(true);
  });
  it('rejects refresh of an incomplete snapshot without going online', async () => {
    const get = vi
      .spyOn(getNvdHttpClient(), 'get')
      .mockRejectedValue(new Error('unexpected request'));
    await expect(mirror.runSync({ mode: 'refresh' })).rejects.toMatchObject({
      data: { reason: 'nvd_mirror_unavailable' },
    });
    expect(get).not.toHaveBeenCalled();
  });
  it('applies all distinct keyword prefixes even when they refer to the same word', async () => {
    const value = 'a'.repeat(150);
    vi.spyOn(getNvdHttpClient(), 'get')
      .mockResolvedValueOnce(sources)
      .mockResolvedValueOnce(page(0, 1, { ...first, descriptions: [{ lang: 'en', value }] }));
    await mirror.runSync({ mode: 'init' });
    const keyword = Array.from({ length: 150 }, (_, i) => value.slice(i)).join(' ');
    expect((await runToolContract(nvdSearchCves, { keyword })).structuredContent).toMatchObject({
      totalCount: 1,
    });
    expect(
      (await runToolContract(nvdSearchCves, { keyword: `${keyword} impossible` }))
        .structuredContent,
    ).toMatchObject({ totalCount: 0 });
  });
  it('does not present an unexpectedly empty store as a valid result', async () => {
    await seed();
    (await mirror.raw()).exec('DELETE FROM cves');
    expect((await runToolContract(nvdSearchCves, {})).structuredContent).toMatchObject({
      error: { data: { reason: 'nvd_mirror_unavailable' } },
    });
  });
  it('gates scheduled refresh on readiness and two hours elapsed across restarts', async () => {
    const signal = new AbortController().signal;
    await refreshIfDue(mirror, signal);
    const get = await seed();
    get
      .mockResolvedValueOnce(sources)
      .mockResolvedValueOnce(page(0, 0))
      .mockResolvedValueOnce(sources)
      .mockResolvedValueOnce(page(0, 0));
    await refreshIfDue(mirror, signal);
    await mirror.close();
    mirror = createCveMirror(join(directory, 'test.sqlite'));
    vi.setSystemTime(new Date('2025-01-06T01:59:29.999Z'));
    await refreshIfDue(mirror, signal);
    expect(get).toHaveBeenCalledTimes(2);
    vi.setSystemTime(new Date('2025-01-06T02:00:00.000Z'));
    await refreshIfDue(mirror, signal);
    expect(get).toHaveBeenCalledTimes(4);
  });
  it('never publishes an incomplete catalog with duplicate records across pages', async () => {
    vi.spyOn(getNvdHttpClient(), 'get')
      .mockResolvedValueOnce(sources)
      .mockResolvedValueOnce(page(0, 2, first))
      .mockResolvedValueOnce(page(1, 2, first));
    await expect(mirror.runSync({ mode: 'init' })).rejects.toMatchObject({
      data: { reason: 'nvd_invalid_response' },
    });
    expect(await mirror.ready()).toBe(false);
  });
  it('returns matching page boundaries and offline source names on both surfaces', async () => {
    const get = await seed();
    const result = await runToolContract(nvdSearchCves, { keyword: 'Blu red', limit: 1 });
    expect(result.structuredContent).toMatchObject({
      totalCount: 2,
      cves: [{ cveId: first.id }],
      notice: expect.stringContaining('snapshot'),
    });
    expect(JSON.stringify(result.content)).toContain('2025-01-06');
    const full = await runToolContract(nvdGetCve, { cveIds: second.id, allLanguages: true });
    expect(full.structuredContent).toMatchObject({
      cves: [{ sourceIdentifier: 'Contributor' }],
      notice: expect.stringContaining('snapshot'),
    });
    expect(JSON.stringify(full.content)).toContain('Azul');
    expect(JSON.stringify(full.content)).toContain('Contributor');
    expect(
      await nvdCveResource.handler(
        { cveId: second.id },
        createMockContext({ errors: nvdCveResource.errors }),
      ),
    ).toMatchObject({
      sourceIdentifier: 'Contributor',
      snapshotCompletedAt: '2025-01-06T00:00:00.000Z',
    });
    expect(get).not.toHaveBeenCalled();
  });

  it('runs audit and history live with an offline snapshot, and cancels local reads', async () => {
    const get = await seed();
    get
      .mockResolvedValueOnce(page(0, 0))
      .mockResolvedValueOnce({ totalResults: 0, cveChanges: [] });
    const service = getNvdCveService();
    await service.auditCpe(
      { cpeName: 'cpe:2.3:a:example:app:1.0:*:*:*:*:*:*:*' },
      createMockContext(),
    );
    await service.getCveHistory(
      { cveId: first.id, limit: 10, offset: 0, order: 'oldest' },
      createMockContext(),
    );
    expect(get.mock.calls.map((call) => call[0])).toEqual(['cves/2.0', 'cvehistory/2.0']);
    const signal = AbortSignal.abort();
    await expect(service.searchCves({}, createMockContext({ signal }))).rejects.toThrow(
      'cancelled',
    );
    expect(get).toHaveBeenCalledTimes(2);
  });

  it('resolves a second source page, preserves email identifiers and keeps completed data during a failed refresh', async () => {
    const item = {
      ...second,
      references: [{ source: 'a@example.com', url: 'https://example.com' }],
    };
    const get = vi
      .spyOn(getNvdHttpClient(), 'get')
      .mockResolvedValueOnce({
        startIndex: 0,
        totalResults: 2,
        sources: [{ name: 'One', sourceIdentifiers: ['a@example.com'] }],
      })
      .mockResolvedValueOnce({ ...sources, startIndex: 1, totalResults: 2 })
      .mockResolvedValueOnce(page(0, 1, item))
      .mockResolvedValueOnce(sources)
      .mockResolvedValueOnce(page(0, 1));
    await mirror.runSync({ mode: 'init' });
    expect(get.mock.calls[1]?.[1]).toEqual({ startIndex: 1, resultsPerPage: 1000 });
    expect(
      (await runToolContract(nvdGetCve, { cveIds: second.id })).structuredContent,
    ).toMatchObject({
      cves: [{ sourceIdentifier: 'Contributor', references: [{ source: 'a@example.com' }] }],
    });
    await expect(mirror.runSync({ mode: 'refresh' })).rejects.toMatchObject({
      data: { reason: 'nvd_invalid_response' },
    });
    expect(
      (await runToolContract(nvdGetCve, { cveIds: second.id })).structuredContent,
    ).toMatchObject({ cves: [{ sourceIdentifier: 'Contributor' }] });
    expect(get).toHaveBeenCalledTimes(5);
  });

  it('refuses missing contributor metadata without querying NVD, then falls back when allowed', async () => {
    const get = await seed();
    (await mirror.raw()).exec('UPDATE nvd_metadata SET names=NULL');
    const ctx = createMockContext({ errors: nvdCveResource.errors });
    await expect(nvdCveResource.handler({ cveId: second.id }, ctx)).rejects.toMatchObject({
      data: { reason: 'nvd_mirror_unavailable' },
    });
    expect(get).not.toHaveBeenCalled();
    serve(true);
    get.mockResolvedValueOnce(page(0, 0));
    await expect(nvdCveResource.handler({ cveId: second.id }, ctx)).rejects.toMatchObject({
      data: { reason: 'cve_not_found' },
    });
    expect(get).toHaveBeenCalledOnce();
  });

  it('rejects invalid schedules, starts and removes a valid job without a bootstrap request', async () => {
    const get = vi
      .spyOn(getNvdHttpClient(), 'get')
      .mockRejectedValue(new Error('unexpected request'));
    await expect(scheduleRefresh(mirror, 'invalid')).rejects.toThrow();
    const stop = await scheduleRefresh(mirror, '0 */2 * * *');
    await stop();
    expect(get).not.toHaveBeenCalled();
  });

  it('publishes both snapshot timestamps only when a refresh completes', async () => {
    const get = await seed();
    vi.setSystemTime(new Date('2025-01-07T00:00:00Z'));
    get.mockResolvedValueOnce(sources).mockResolvedValueOnce(page(0, 0));
    const stop = new AbortController();
    await expect(
      mirror.runSync({ mode: 'refresh', signal: stop.signal, onProgress: () => stop.abort() }),
    ).rejects.toMatchObject({ name: 'AbortError' });
    const before = await runToolContract(nvdSearchCves, {});
    const old =
      'through 2025-01-06T00:00:00.000Z. Last successful sync completed at 2025-01-06T00:00:00.000Z';
    expect(before.structuredContent).toMatchObject({ notice: expect.stringContaining(old) });
    expect(JSON.stringify(before.content)).toContain(old);
    vi.setSystemTime(new Date('2025-01-08T00:00:00Z'));
    await mirror.runSync({ mode: 'refresh' });
    const after = await runToolContract(nvdSearchCves, {});
    const current =
      'through 2025-01-07T00:00:00.000Z. Last successful sync completed at 2025-01-08T00:00:00.000Z';
    expect(after.structuredContent).toMatchObject({ notice: expect.stringContaining(current) });
    expect(JSON.stringify(after.content)).toContain(current);
    expect(get).toHaveBeenCalledTimes(2);
  });

  it('rejects repeated refresh pages even after a restart and resumes at the missing page', async () => {
    const get = await seed();
    get
      .mockResolvedValueOnce(sources)
      .mockResolvedValueOnce(page(0, 2, first))
      .mockRejectedValueOnce(new Error('stop'));
    await expect(mirror.runSync({ mode: 'refresh' })).rejects.toThrow('stop');
    await mirror.close();
    mirror = createCveMirror(join(directory, 'test.sqlite'));
    get.mockResolvedValueOnce(sources).mockResolvedValueOnce(page(1, 2, first));
    await expect(mirror.runSync({ mode: 'refresh' })).rejects.toMatchObject({
      data: { reason: 'nvd_invalid_response' },
    });
    const newer = { ...second, lastModified: '2025-01-05T12:00:00.000Z' };
    get.mockResolvedValueOnce(sources).mockResolvedValueOnce(page(1, 2, newer));
    await mirror.runSync({ mode: 'refresh' });
    expect((await mirror.status()).checkpoint).toBe('2025-01-05T12:00:00.000Z');
  });

  it('restarts a changed refresh window when an edit shifts the offset', async () => {
    const get = await seed();
    const newer = { ...second, lastModified: '2025-01-05T12:00:00.000Z' };
    get
      .mockResolvedValueOnce(sources)
      .mockResolvedValueOnce(page(0, 2, first))
      .mockResolvedValueOnce(page(1, 1))
      .mockResolvedValueOnce(page(0, 1, newer));
    await mirror.runSync({ mode: 'refresh' });
    expect(get.mock.calls.slice(1).map((call) => call[1].startIndex)).toEqual([0, 1, 0]);
    expect((await mirror.status()).checkpoint).toBe('2025-01-05T12:00:00.000Z');
  });

  it('keeps undated and exact-cutoff searches on the local snapshot and warns on unavailable fallback', async () => {
    const get = await seed();
    vi.setSystemTime(new Date('2025-02-15T00:00:00Z'));
    serve(true, 2);
    const undated = await runToolContract(nvdSearchCves, { keyword: 'blue' });
    expect(undated.structuredContent).toMatchObject({
      totalCount: 2,
      notice: expect.stringContaining('Local NVD snapshot through 2025-01-06T00:00:00.000Z'),
    });
    serve(true, 0);
    for (const input of [
      { pubStartDate: '2025-01-01T00:00:00Z', pubEndDate: '2025-01-06T00:00:00.000Z' },
      { lastModStartDate: '2025-01-01T00:00:00Z', lastModEndDate: '2025-01-05T19:00:00-05:00' },
      { kevStartDate: '2025-01-01T00:00:00Z', kevEndDate: '2025-01-06T00:00:00.000Z' },
    ]) {
      const exact = await runToolContract(nvdSearchCves, input);
      expect(exact.structuredContent).toMatchObject({
        notice: expect.stringContaining('Local NVD snapshot through 2025-01-06T00:00:00.000Z'),
      });
    }
    expect(get).not.toHaveBeenCalled();

    // Unavailable snapshot with fallback=false throws nvd_mirror_unavailable even on a past-cutoff window.
    (await mirror.raw()).exec('DELETE FROM cves');
    serve(false, 2);
    const unavailable = await runToolContract(nvdSearchCves, {
      pubStartDate: '2025-01-10T00:00:00Z',
      pubEndDate: '2025-01-20T00:00:00Z',
    });
    expect(unavailable.structuredContent).toMatchObject({
      error: { data: { reason: 'nvd_mirror_unavailable' } },
    });

    // Unavailable snapshot with fallback=true logs a warning and queries NVD live.
    serve(true, 2);
    get.mockResolvedValueOnce(page(0, 1, first));
    const ctx = createMockContext({ errors: nvdSearchCves.errors });
    const warn = vi.spyOn(ctx.log, 'warning');
    await nvdSearchCves.handler(
      nvdSearchCves.input.parse({
        pubStartDate: '2025-01-10T00:00:00Z',
        pubEndDate: '2025-01-20T00:00:00Z',
      }),
      ctx,
    );
    expect(warn).toHaveBeenCalledWith('Local NVD snapshot unavailable. Querying NVD directly.');
    expect(get).toHaveBeenCalledOnce();
  });

  it('indexes only Primary deduplicated CVSS bands across v2/v3.0/v3.1/v4.0 (#78)', async () => {
    const items = [
      {
        ...first,
        id: 'CVE-2024-2021',
        published: '2024-03-01T01:00:00.000',
        metrics: {
          cvssMetricV2: [
            { type: 'Secondary', baseSeverity: 'MEDIUM', cvssData: { baseScore: 6.5 } },
          ],
          cvssMetricV31: [
            {
              type: 'Secondary',
              cvssData: { version: '3.1', baseSeverity: 'MEDIUM', baseScore: 6.3 },
            },
            {
              type: 'Primary',
              cvssData: { version: '3.1', baseSeverity: 'CRITICAL', baseScore: 9.8 },
            },
          ],
        },
      },
      {
        ...first,
        id: 'CVE-2023-49543',
        published: '2024-03-01T02:00:00.000',
        metrics: {
          cvssMetricV31: [
            {
              type: 'Secondary',
              cvssData: { version: '3.1', baseSeverity: 'CRITICAL', baseScore: 9.8 },
            },
          ],
        },
      },
      {
        ...first,
        id: 'CVE-2023-52515',
        published: '2024-03-01T03:00:00.000',
        metrics: {
          cvssMetricV31: [
            {
              type: 'Secondary',
              cvssData: { version: '3.1', baseSeverity: 'CRITICAL', baseScore: 9.8 },
            },
            {
              type: 'Primary',
              cvssData: { version: '3.1', baseSeverity: 'HIGH', baseScore: 7.8 },
            },
          ],
        },
      },
      {
        ...first,
        id: 'CVE-2018-11646',
        published: '2018-06-01T01:00:00.000',
        metrics: {
          cvssMetricV30: [
            {
              type: 'Primary',
              cvssData: { version: '3.0', baseSeverity: 'HIGH', baseScore: 7.5 },
            },
          ],
        },
      },
      {
        ...first,
        id: 'CVE-2019-11898',
        published: '2019-09-10T01:00:00.000',
        metrics: {
          cvssMetricV2: [{ type: 'Primary', baseSeverity: 'MEDIUM', cvssData: { baseScore: 6.5 } }],
          cvssMetricV30: [
            {
              type: 'Secondary',
              cvssData: { version: '3.0', baseSeverity: 'CRITICAL', baseScore: 9.9 },
            },
          ],
          cvssMetricV31: [
            {
              type: 'Primary',
              cvssData: { version: '3.1', baseSeverity: 'CRITICAL', baseScore: 9.9 },
            },
          ],
        },
      },
      {
        ...first,
        id: 'CVE-2025-1804',
        published: '2025-01-01T01:00:00.000',
        metrics: {
          cvssMetricV40: [
            {
              type: 'Secondary',
              cvssData: { version: '4.0', baseSeverity: 'HIGH', baseScore: 7.3 },
            },
          ],
        },
      },
      {
        ...first,
        id: 'CVE-2024-7450',
        published: '2024-08-01T01:00:00.000',
        metrics: {
          cvssMetricV2: [
            { type: 'Secondary', baseSeverity: 'MEDIUM', cvssData: { baseScore: 6.0 } },
          ],
          cvssMetricV30: [
            {
              type: 'Primary',
              cvssData: { version: '3.0', baseSeverity: 'HIGH', baseScore: 8.8 },
            },
          ],
          cvssMetricV31: [
            {
              type: 'Primary',
              cvssData: { version: '3.1', baseSeverity: 'HIGH', baseScore: 8.8 },
            },
          ],
          cvssMetricV40: [
            {
              type: 'Secondary',
              cvssData: { version: '4.0', baseSeverity: 'MEDIUM', baseScore: 5.3 },
            },
            {
              type: 'Primary',
              cvssData: { version: '4.0', baseSeverity: 'HIGH', baseScore: 8.7 },
            },
          ],
        },
      },
      {
        ...first,
        id: 'CVE-2024-9990',
        published: '2024-08-02T01:00:00.000',
        vulnStatus: 'Rejected',
      },
    ];
    vi.spyOn(getNvdHttpClient(), 'get')
      .mockResolvedValueOnce(sources)
      .mockResolvedValueOnce(page(0, items.length, ...items));
    await mirror.runSync({ mode: 'init' });

    const idsFor = async (input: Record<string, unknown>) => {
      const res = await runToolContract(nvdSearchCves, input);
      return (res.structuredContent as { cves: Array<{ cveId: string }> }).cves.map((c) => c.cveId);
    };

    expect(await idsFor({ severity: 'CRITICAL', severityVersion: 'v3' })).toEqual([
      'CVE-2019-11898',
      'CVE-2024-2021',
    ]);
    const v3High = await runToolContract(nvdSearchCves, {
      severity: 'HIGH',
      severityVersion: 'v3',
    });
    expect(
      (v3High.structuredContent as { cves: Array<{ cveId: string }> }).cves.map((c) => c.cveId),
    ).toEqual(['CVE-2018-11646', 'CVE-2023-52515', 'CVE-2024-7450']);
    // Mixed Primary HIGH + Secondary CRITICAL surfaces Primary HIGH in filteredSeverity on both surfaces.
    expect(v3High.structuredContent).toMatchObject({
      cves: expect.arrayContaining([
        expect.objectContaining({
          cveId: 'CVE-2023-52515',
          severity: { label: 'CRITICAL', score: 9.8, fromVersion: '3.1' },
          filteredSeverity: { label: 'HIGH', score: 7.8, fromVersion: '3.1' },
        }),
      ]),
    });
    expect(JSON.stringify(v3High.content)).toContain('HIGH (7.8) from CVSS 3.1');

    expect(await idsFor({ severity: 'MEDIUM', severityVersion: 'v2' })).toEqual(['CVE-2019-11898']);
    expect(await idsFor({ severity: 'HIGH', severityVersion: 'v4' })).toEqual(['CVE-2024-7450']);
    expect(await idsFor({ severity: 'MEDIUM', severityVersion: 'v4' })).toEqual([]);

    // Stored bands are deduplicated (CVE-2024-7450 had Primary v3.0 HIGH and v3.1 HIGH).
    const db = await mirror.raw();
    const bandsOf = db.prepare<{ bands: string }>('SELECT bands FROM cves WHERE id = ?');
    expect(bandsOf.get('CVE-2024-7450')).toEqual({ bands: JSON.stringify(['v3HIGH', 'v4HIGH']) });
    expect(bandsOf.get('CVE-2024-9990')).toEqual({ bands: JSON.stringify([]) });
  });

  it('indexes KEV dates at America/New_York midnight across EST, EDT, DST transitions, and host time zones (#78)', async () => {
    const kevFixtures = [
      { ...first, id: 'CVE-2021-1001', cisaExploitAdd: '2021-12-10' },
      { ...first, id: 'CVE-2024-1002', cisaExploitAdd: '2024-07-09' },
      { ...first, id: 'CVE-2024-1003', cisaExploitAdd: '2024-03-10' },
      { ...first, id: 'CVE-2024-1004', cisaExploitAdd: '2024-03-11' },
      { ...first, id: 'CVE-2024-1005', cisaExploitAdd: '2024-11-03' },
      { ...first, id: 'CVE-2024-1006', cisaExploitAdd: '2024-11-04' },
      { ...first, id: 'CVE-2024-1007', cisaExploitAdd: '2024-02-29' },
      { ...first, id: 'CVE-2024-1008', cisaExploitAdd: '2024-02-30' },
      { ...first, id: 'CVE-2024-1009', cisaExploitAdd: 'not-a-date' },
      { ...first, id: 'CVE-2024-1010' },
    ];

    for (const zone of ['America/Los_Angeles', 'Asia/Tokyo', 'America/New_York']) {
      await inZone(zone, async () => {
        const subDir = mkdtempSync(join(tmpdir(), 'nvd-kev-tz-'));
        const tzMirror = createCveMirror(join(subDir, 'tz.sqlite'));
        try {
          vi.spyOn(getNvdHttpClient(), 'get')
            .mockResolvedValueOnce(sources)
            .mockResolvedValueOnce(page(0, kevFixtures.length, ...kevFixtures));
          await tzMirror.runSync({ mode: 'init' });
          initNvdCveService(
            {} as never,
            {} as never,
            createSnapshotReader(tzMirror, { mirrorFallbackLive: false, mirrorRecentDaysLive: 2 }),
          );

          const exactCheck = async (start: string, end: string, expected: string[]) => {
            const res = await runToolContract(nvdSearchCves, {
              kevStartDate: start,
              kevEndDate: end,
            });
            expect(
              (res.structuredContent as { cves: Array<{ cveId: string }> }).cves.map(
                (c) => c.cveId,
              ),
            ).toEqual(expected);
          };

          // Winter EST (2021-12-10 -> 05:00:00.000Z)
          await exactCheck('2021-12-10T04:59:59.000Z', '2021-12-10T04:59:59.999Z', []);
          await exactCheck('2021-12-10T05:00:00.000Z', '2021-12-10T05:00:00.000Z', [
            'CVE-2021-1001',
          ]);
          await exactCheck('2021-12-10T05:00:00.001Z', '2021-12-10T05:00:01.000Z', []);

          // Summer EDT (2024-07-09 -> 04:00:00.000Z)
          await exactCheck('2024-07-09T03:59:59.000Z', '2024-07-09T03:59:59.999Z', []);
          await exactCheck('2024-07-09T04:00:00.000Z', '2024-07-09T04:00:00.000Z', [
            'CVE-2024-1002',
          ]);
          await exactCheck('2024-07-09T04:00:00.001Z', '2024-07-09T05:00:00.000Z', []);

          // Spring-forward (2024-03-10 -> 05:00Z, 2024-03-11 -> 04:00Z)
          await exactCheck('2024-03-10T05:00:00.000Z', '2024-03-10T05:00:00.000Z', [
            'CVE-2024-1003',
          ]);
          await exactCheck('2024-03-11T04:00:00.000Z', '2024-03-11T04:00:00.000Z', [
            'CVE-2024-1004',
          ]);

          // Fall-back (2024-11-03 -> 04:00Z, 2024-11-04 -> 05:00Z)
          await exactCheck('2024-11-03T04:00:00.000Z', '2024-11-03T04:00:00.000Z', [
            'CVE-2024-1005',
          ]);
          await exactCheck('2024-11-04T05:00:00.000Z', '2024-11-04T05:00:00.000Z', [
            'CVE-2024-1006',
          ]);

          // Leap day (2024-02-29 -> 05:00Z)
          await exactCheck('2024-02-29T05:00:00.000Z', '2024-02-29T05:00:00.000Z', [
            'CVE-2024-1007',
          ]);

          // Invalid and absent dates store NULL and are excluded from kevOnly.
          const kevAll = await runToolContract(nvdSearchCves, { kevOnly: true, limit: 20 });
          expect(kevAll.structuredContent).toMatchObject({ totalCount: 7 });
        } finally {
          await tzMirror.close();
          rmSync(subDir, { recursive: true });
        }
      });
    }
  });

  it('migrates a v1 database past the 1000-row chunk boundary to v2 while preserving metadata and FTS integrity (#78)', async () => {
    const dbPath = join(directory, 'v1-upgrade.sqlite');
    const v1Store = sqliteMirrorStore({
      path: dbPath,
      table: 'cves',
      primaryKey: 'id',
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
      version: 1,
      migrations: [
        {
          version: 1,
          up(db) {
            db.exec(`CREATE TABLE IF NOT EXISTS nvd_metadata (id INTEGER PRIMARY KEY, names TEXT, scheduled INTEGER, through TEXT);
              INSERT OR IGNORE INTO nvd_metadata(id) VALUES(1);
              CREATE TABLE IF NOT EXISTS nvd_seen (id TEXT PRIMARY KEY);
              CREATE TRIGGER IF NOT EXISTS keep_newer BEFORE UPDATE ON cves
              WHEN new.modified < old.modified BEGIN SELECT RAISE(IGNORE); END;`);
          },
        },
      ],
    });

    const totalRows = 1050;
    const db1 = await v1Store.raw();
    db1.transaction(() => {
      const insert = db1.prepare(
        'INSERT INTO cves (id, published, modified, kev, rejected, descriptions, weaknesses, bands, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      );
      for (let i = 1; i <= totalRows; i++) {
        const id = `CVE-2024-${String(10_000 + i)}`;
        const isSummerKev = i === 1 || i === 1001 || i === totalRows;
        const isWinterKev = i === 500 || i === 1000;
        const cve = {
          id,
          published: '2024-03-01T00:00:00.000',
          lastModified: '2025-01-05T00:00:00.000',
          vulnStatus: 'Analyzed',
          descriptions: [{ lang: 'en', value: `Migration sentinel token${i}` }],
          metrics:
            i === 1 || i === 1001 || i === totalRows
              ? {
                  cvssMetricV31: [
                    {
                      type: 'Secondary',
                      cvssData: { version: '3.1', baseSeverity: 'CRITICAL', baseScore: 9.8 },
                    },
                    {
                      type: 'Primary',
                      cvssData: { version: '3.1', baseSeverity: 'HIGH', baseScore: 7.8 },
                    },
                  ],
                }
              : {
                  cvssMetricV2: [
                    { type: 'Secondary', baseSeverity: 'MEDIUM', cvssData: { baseScore: 6.5 } },
                  ],
                  cvssMetricV31: [
                    {
                      type: 'Secondary',
                      cvssData: { version: '3.1', baseSeverity: 'CRITICAL', baseScore: 9.8 },
                    },
                  ],
                },
          ...(isSummerKev && { cisaExploitAdd: '2024-07-09' }),
          ...(isWinterKev && { cisaExploitAdd: '2021-12-10' }),
        };
        const v1Bands = JSON.stringify(['v3CRITICAL', 'v3CRITICAL', 'v2MEDIUM']);
        const v1Kev = isSummerKev
          ? Date.parse('2024-07-09')
          : isWinterKev
            ? Date.parse('2021-12-10')
            : null;
        insert.run(
          id,
          Date.parse('2024-03-01T00:00:00.000Z'),
          Date.parse('2025-01-05T00:00:00.000Z'),
          v1Kev,
          0,
          `Migration sentinel token${i}`,
          '[]',
          v1Bands,
          JSON.stringify(cve),
        );
      }
      db1
        .prepare('UPDATE nvd_metadata SET names = ?, scheduled = ?, through = ? WHERE id = 1')
        .run(JSON.stringify([['id', 'Contributor']]), 123_456, '2025-01-06T00:00:00.000Z');
      db1.prepare('INSERT INTO nvd_seen (id) VALUES (?)').run('CVE-2024-10001');
      db1
        .prepare(
          `UPDATE mirror_sync_state SET status = 'complete', checkpoint = ?, completed_at = ?, total = ? WHERE id = 1`,
        )
        .run('2025-01-05T00:00:00.000Z', '2025-01-06T00:00:00.000Z', totalRows);
    });
    await v1Store.close();

    const upgraded = createCveMirror(dbPath);
    try {
      const db2 = await upgraded.raw();
      expect(
        db2.prepare<{ version: number }>('SELECT MAX(version) AS version FROM schema_version').get()
          ?.version,
      ).toBe(2);

      const readRow = (id: string) =>
        db2
          .prepare<{ bands: string; kev: number | null }>(
            'SELECT bands, kev FROM cves WHERE id = ?',
          )
          .get(id);
      for (const id of ['CVE-2024-10001', 'CVE-2024-11001', 'CVE-2024-11050']) {
        expect(readRow(id)).toEqual({
          bands: JSON.stringify(['v3HIGH']),
          kev: Date.parse('2024-07-09T04:00:00.000Z'),
        });
      }
      for (const id of ['CVE-2024-10500', 'CVE-2024-11000']) {
        expect(readRow(id)).toEqual({
          bands: JSON.stringify([]),
          kev: Date.parse('2021-12-10T05:00:00.000Z'),
        });
      }

      expect(
        db2.prepare('SELECT names, scheduled, through FROM nvd_metadata WHERE id = 1').get(),
      ).toEqual({
        names: JSON.stringify([['id', 'Contributor']]),
        scheduled: 123_456,
        through: '2025-01-06T00:00:00.000Z',
      });
      expect(db2.prepare<{ id: string }>('SELECT id FROM nvd_seen').all()).toEqual([
        { id: 'CVE-2024-10001' },
      ]);
      expect(await upgraded.status()).toMatchObject({
        ready: true,
        status: 'complete',
        total: totalRows,
        checkpoint: '2025-01-05T00:00:00.000Z',
      });
      expect(await upgraded.store.integrityCheck()).toEqual({
        ok: true,
        results: ['integrity_check: ok', 'cves_fts integrity-check: ok'],
      });

      initNvdCveService(
        {} as never,
        {} as never,
        createSnapshotReader(upgraded, { mirrorFallbackLive: false, mirrorRecentDaysLive: 2 }),
      );
      expect(
        (await runToolContract(nvdSearchCves, { keyword: 'token1050', severity: 'HIGH' }))
          .structuredContent,
      ).toMatchObject({ totalCount: 1, cves: [{ cveId: 'CVE-2024-11050' }] });
      expect(
        (await runToolContract(nvdSearchCves, { severity: 'CRITICAL' })).structuredContent,
      ).toMatchObject({ totalCount: 0 });
    } finally {
      await upgraded.close();
    }
  });

  it('routes windows ending past snapshot through live without logging an unavailable warning (#79)', async () => {
    const get = await seed();
    vi.setSystemTime(new Date('2025-01-25T00:00:00Z'));
    serve(true, 2);
    get.mockResolvedValue(page(0, 1, first));

    const liveInputs = [
      { pubStartDate: '2025-01-10T00:00:00Z', pubEndDate: '2025-01-20T00:00:00Z' },
      { lastModStartDate: '2025-01-10T00:00:00Z', lastModEndDate: '2025-01-20T00:00:00Z' },
      { kevStartDate: '2025-01-10T00:00:00Z', kevEndDate: '2025-01-20T00:00:00Z' },
      { pubStartDate: '2024-12-01T00:00:00Z', pubEndDate: '2025-01-20T00:00:00Z' },
      {
        pubStartDate: '2025-01-01T00:00:00Z',
        pubEndDate: '2025-01-06T00:00:00Z',
        kevStartDate: '2025-01-01T00:00:00Z',
        kevEndDate: '2025-01-10T00:00:00Z',
      },
      {
        pubStartDate: '2025-01-01T00:00:00Z',
        pubEndDate: '2025-01-05T19:00:00.001-05:00',
      },
    ];
    for (const input of liveInputs) {
      const ctx = createMockContext({ errors: nvdSearchCves.errors });
      const warn = vi.spyOn(ctx.log, 'warning');
      await nvdSearchCves.handler(nvdSearchCves.input.parse(input), ctx);
      expect(warn).not.toHaveBeenCalled();
    }
    expect(get).toHaveBeenCalledTimes(liveInputs.length);

    serve(true, 0);
    const ctxZero = createMockContext({ errors: nvdSearchCves.errors });
    const warnZero = vi.spyOn(ctxZero.log, 'warning');
    await nvdSearchCves.handler(
      nvdSearchCves.input.parse({
        pubStartDate: '2025-01-01T00:00:00Z',
        pubEndDate: '2025-01-06T00:00:00.001Z',
      }),
      ctxZero,
    );
    expect(warnZero).not.toHaveBeenCalled();
    expect(get).toHaveBeenCalledTimes(liveInputs.length + 1);
  });

  it('discloses snapshot cutoff gaps on both surfaces when fallback is disabled (#79)', async () => {
    const get = await seed();
    vi.setSystemTime(new Date('2025-01-25T00:00:00Z'));
    serve(false, 2);

    const empty = await runToolContract(nvdSearchCves, {
      pubStartDate: '2025-01-10T00:00:00Z',
      pubEndDate: '2025-01-20T00:00:00Z',
    });
    const emptyNotice = (empty.structuredContent as { notice?: string }).notice ?? '';
    expect(emptyNotice).toContain('cutoff');
    expect(emptyNotice).toContain('2025-01-06T00:00:00.000Z');
    expect(emptyNotice).not.toContain('No CVEs matched');
    expect(emptyNotice).not.toContain('Try broadening');
    expect(JSON.stringify(empty.content)).toContain('cutoff');
    expect(JSON.stringify(empty.content)).not.toContain('No CVEs matched');

    const partial = await runToolContract(nvdSearchCves, {
      lastModStartDate: '2024-12-01T00:00:00Z',
      lastModEndDate: '2025-01-20T00:00:00Z',
    });
    expect(partial.structuredContent).toMatchObject({
      totalCount: 2,
      returned: 2,
      notice: expect.stringContaining('cutoff'),
    });
    expect(JSON.stringify(partial.content)).toContain('cutoff');
    expect(JSON.stringify(partial.content)).toContain('2025-01-06T00:00:00.000Z');

    const overrun = await runToolContract(nvdSearchCves, {
      pubStartDate: '2020-01-01T00:00:00Z',
      pubEndDate: '2020-01-10T00:00:00Z',
      lastModStartDate: '2024-12-01T00:00:00Z',
      lastModEndDate: '2025-01-20T00:00:00Z',
      offset: 5,
    });
    const overrunNotice = (overrun.structuredContent as { notice?: string }).notice ?? '';
    expect(overrunNotice).toContain('past the end');
    expect(overrunNotice).toContain('cutoff');
    expect(overrunNotice).toContain('2025-01-06T00:00:00.000Z');
    expect(JSON.stringify(overrun.content)).toContain('past the end');
    expect(JSON.stringify(overrun.content)).toContain('cutoff');

    expect(get).not.toHaveBeenCalled();
  });

  it('tolerates 30s cron jitter in refreshIfDue while still rejecting faster crons across restarts (#79)', async () => {
    const signal = new AbortController().signal;
    const get = await seed();
    get
      .mockResolvedValueOnce(sources)
      .mockResolvedValueOnce(page(0, 0))
      .mockResolvedValueOnce(sources)
      .mockResolvedValueOnce(page(0, 0));

    vi.setSystemTime(new Date('2025-01-06T00:00:00.012Z'));
    await refreshIfDue(mirror, signal);
    expect(get).toHaveBeenCalledTimes(2);

    await mirror.close();
    mirror = createCveMirror(join(directory, 'test.sqlite'));

    for (const stamp of [
      '2025-01-06T01:00:00.000Z',
      '2025-01-06T01:59:00.000Z',
      '2025-01-06T01:59:30.011Z',
    ]) {
      vi.setSystemTime(new Date(stamp));
      await refreshIfDue(mirror, signal);
    }
    expect(get).toHaveBeenCalledTimes(2);

    vi.setSystemTime(new Date('2025-01-06T02:00:00.005Z'));
    await refreshIfDue(mirror, signal);
    expect(get).toHaveBeenCalledTimes(4);
  });
});
