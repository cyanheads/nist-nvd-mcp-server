/**
 * @fileoverview Live and local CVE reads against the same catalog fixtures.
 * @module tests/services/nvd-mirror.test
 */

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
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
  metrics: { cvssMetricV31: [{ cvssData: { baseSeverity: 'HIGH', baseScore: 8 } }] },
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
          kevStartDate: '2020-12-31T16:00-08:00',
          kevEndDate: '2021-01-01T00:00Z',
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
    vi.setSystemTime(new Date('2025-01-06T01:59:59.999Z'));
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
});
