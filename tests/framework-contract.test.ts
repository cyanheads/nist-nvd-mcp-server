/**
 * @fileoverview Contract tests for the wire behavior the framework owns on this server's behalf,
 * exercised through `runToolContract` — the same path a real `tools/call` takes, including input
 * parsing, the handler, output parsing, `format()`, and the error envelope.
 *
 * These pin two properties that are invisible to a handler-level test: an argument key the schema
 * does not declare is rejected by name before the handler runs, and that rejection reaches the
 * caller as a tool result rather than a JSON-RPC error — so a client reading `content[]` can see
 * which key it got wrong.
 *
 * An argument rejection classifies `InvalidParams` (-32602) with `data.reason: 'invalid_arguments'`,
 * which is what separates it from a declared contract failure carrying the tool's own code and
 * reason. Both are asserted below so the two stay distinguishable to a client that branches on them.
 *
 * @module tests/framework-contract.test
 */

import { z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { escapeMarkdownInline } from '@cyanheads/mcp-ts-core/utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { nvdAuditCpe } from '@/mcp-server/tools/definitions/nvd-audit-cpe.tool.js';
import { nvdGetCve } from '@/mcp-server/tools/definitions/nvd-get-cve.tool.js';
import { nvdGetCveHistory } from '@/mcp-server/tools/definitions/nvd-get-cve-history.tool.js';
import { nvdSearchCpes } from '@/mcp-server/tools/definitions/nvd-search-cpes.tool.js';
import { nvdSearchCves } from '@/mcp-server/tools/definitions/nvd-search-cves.tool.js';
import * as nvdCpeServiceModule from '@/services/nvd-cpe/nvd-cpe-service.js';
import * as nvdCveServiceModule from '@/services/nvd-cve/nvd-cve-service.js';
import { at } from './support/at.js';

/** Text of the first content block, which is where a rejection names the offending key. */
function firstText(result: { content: Array<{ type: string; text?: unknown }> }): string {
  const block = at(result.content);
  if (block.type !== 'text' || typeof block.text !== 'string') {
    throw new Error(`expected a text content block, got ${block.type}`);
  }
  return block.text;
}

/**
 * Every tool with a valid minimal argument set, and the service call each one would make. The
 * services are stubbed so a rejected call is distinguishable from one that reached the handler.
 */
const cveServiceStub = () => ({
  searchCves: vi.fn().mockResolvedValue({ cves: [], totalResults: 0, returned: 0, offset: 0 }),
  fetchById: vi.fn().mockResolvedValue({ cves: [], returned: 0, requested: 1, missingIds: [] }),
  auditCpe: vi.fn().mockImplementation(async (params: Record<string, unknown> = {}) => ({
    cves: [],
    totalResults: 0,
    returned: 0,
    offset: (params.offset as number | undefined) ?? 0,
    filteredCount: 0,
    ...(typeof params.cpeName === 'string' ? { cpeName: params.cpeName } : {}),
    ...(typeof params.virtualMatchString === 'string'
      ? { virtualMatchString: params.virtualMatchString }
      : {}),
  })),
  getCveHistory: vi.fn().mockResolvedValue({
    cveId: 'CVE-2021-44228',
    changes: [],
    totalResults: 0,
    returned: 0,
    offset: 0,
  }),
});

const cpeServiceStub = () => ({
  searchCpes: vi.fn().mockImplementation(async (params: Record<string, unknown> = {}) => ({
    cpes: [
      {
        cpeName: 'cpe:2.3:a:f5:nginx:1.25.0:*:*:*:*:*:*:*',
        title: 'F5 NGINX 1.25.0',
        deprecated: false,
      },
    ],
    totalResults: 1,
    returned: 1,
    offset: (params.offset as number | undefined) ?? 0,
  })),
});

describe('tool inputs are strict at the wire boundary', () => {
  let cveService: ReturnType<typeof cveServiceStub>;
  let cpeService: ReturnType<typeof cpeServiceStub>;

  beforeEach(() => {
    cveService = cveServiceStub();
    cpeService = cpeServiceStub();
    vi.spyOn(nvdCveServiceModule, 'getNvdCveService').mockReturnValue(cveService as never);
    vi.spyOn(nvdCpeServiceModule, 'getNvdCpeService').mockReturnValue(cpeService as never);
  });

  const lookupAliases = ['cveId', 'cve_id', 'cve', 'id', 'ids', 'cve_ids'];
  const id = 'CVE-2021-44228';

  it('advertises only canonical keys', () => {
    const lookup = z.toJSONSchema(nvdGetCve.input).properties;
    expect(lookup).toHaveProperty('cveIds');
    for (const alias of lookupAliases) expect(lookup).not.toHaveProperty(alias);
    const search = z.toJSONSchema(nvdSearchCves.input).properties;
    for (const key of ['keyword', 'limit']) expect(search).toHaveProperty(key);
    for (const alias of ['keywordSearch', 'query', 'resultsPerPage'])
      expect(search).not.toHaveProperty(alias);
    const cpeSearch = z.toJSONSchema(nvdSearchCpes.input).properties ?? {};
    expect(Object.keys(cpeSearch)).toEqual(['keyword', 'cpeMatchString', 'limit', 'offset']);
    const audit = z.toJSONSchema(nvdAuditCpe.input).properties ?? {};
    for (const key of ['versionStart', 'versionStartType', 'versionEnd', 'versionEndType']) {
      expect(audit).toHaveProperty(key);
    }
    for (const alias of [
      'versionStartIncluding',
      'versionEndIncluding',
      'versionStartExcluding',
      'versionEndExcluding',
    ]) {
      expect(audit).not.toHaveProperty(alias);
    }
  });

  /** Characterization: pre-existing nvd_search_cpes & nvd_audit_cpe wire transforms stay intact. */
  it('preserves existing case-style, repair, and rejection behavior on CPE tools', async () => {
    const cpeRes = await runToolContract(nvdSearchCpes, {
      cpe_match_string: 'cpe:2.3:a:apache:http_server',
      limit: '5',
      offset: '2',
      toolName: 'nvd_search_cpes',
      intent: 'resolve cpe',
    } as never);
    expect(cpeRes.isError).toBeFalsy();
    expect(cpeService.searchCpes).toHaveBeenCalledWith(
      { cpeMatchString: 'cpe:2.3:a:apache:http_server', limit: 5, offset: 2 },
      expect.anything(),
    );

    const rejectedPerPage = await runToolContract(nvdSearchCpes, {
      keyword: 'nginx',
      resultsPerPage: 2,
    } as never);
    expect(rejectedPerPage.isError).toBe(true);
    expect(rejectedPerPage.structuredContent).toMatchObject({
      error: { code: JsonRpcErrorCode.InvalidParams, data: { reason: 'invalid_arguments' } },
    });

    const auditRes = await runToolContract(nvdAuditCpe, {
      virtual_match_string: 'cpe:2.3:a:apache:http_server',
      version_start: '2.4.49',
      version_start_type: 'EXCLUDING',
      version_end: '2.4.50',
      version_end_type: 'INCLUDING',
      toolName: 'nvd_audit_cpe',
      intent: 'audit range',
    } as never);
    expect(auditRes.isError).toBeFalsy();
    expect(cveService.auditCpe).toHaveBeenCalledWith(
      expect.objectContaining({
        virtualMatchString: 'cpe:2.3:a:apache:http_server',
        versionStart: '2.4.49',
        versionStartType: 'excluding',
        versionEnd: '2.4.50',
        versionEndType: 'including',
      }),
      expect.anything(),
    );

    for (const excludedKey of [
      'versionStartExcluding',
      'versionEndExcluding',
      'version_start_excluding',
      'version_end_excluding',
    ]) {
      const rejected = await runToolContract(nvdAuditCpe, {
        virtualMatchString: 'cpe:2.3:a:apache:http_server',
        [excludedKey]: '2.4.49',
      } as never);
      expect(rejected.isError).toBe(true);
      expect(rejected.structuredContent).toMatchObject({
        error: { code: JsonRpcErrorCode.InvalidParams, data: { reason: 'invalid_arguments' } },
      });
    }
    expect(cveService.auditCpe).toHaveBeenCalledTimes(1);
  });

  it.each(lookupAliases)('routes %s as cveIds for strings and arrays', async (alias) => {
    for (const value of [id, [id]]) {
      const result = await runToolContract(nvdGetCve, { [alias]: value } as never);
      expect(result.structuredContent).toMatchObject({ requested: 1 });
      expect(
        result.content.some(
          (block) => block.type === 'text' && block.text.includes('**Requested:** 1'),
        ),
      ).toBe(true);
    }
    expect(cveService.fetchById.mock.calls.map(([ids]) => ids)).toEqual([[id], [id]]);
  });

  it.each(['query', 'keywordSearch'])(
    'routes %s and resultsPerPage through search',
    async (alias) => {
      const result = await runToolContract(nvdSearchCves, {
        [alias]: ' sitecore ',
        resultsPerPage: 40,
      } as never);
      expect(result.structuredContent).toMatchObject({
        filtersApplied: { keyword: 'sitecore' },
        totalCount: 0,
      });
      expect(
        result.content.some((block) => block.type === 'text' && block.text.includes('sitecore')),
      ).toBe(true);
      expect(cveService.searchCves.mock.calls[0]?.[0]).toMatchObject({
        keyword: 'sitecore',
        limit: 40,
      });
    },
  );

  const cpeKeywordAliases = [
    'query',
    'keywordSearch',
    'product',
    'keyword_search',
    'KEYWORD_SEARCH',
    'keyword-search',
    'Product',
    'QUERY',
  ];

  it.each(cpeKeywordAliases)(
    'routes %s as keyword on nvd_search_cpes across both surfaces',
    async (alias) => {
      const result = await runToolContract(nvdSearchCpes, { [alias]: 'nginx', limit: 2 } as never);
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toMatchObject({
        cpes: [{ cpeName: 'cpe:2.3:a:f5:nginx:1.25.0:*:*:*:*:*:*:*', title: 'F5 NGINX 1.25.0' }],
        totalCount: 1,
        returned: 1,
        offset: 0,
      });
      const text = result.content
        .filter((block) => block.type === 'text')
        .map((block) => block.text)
        .join('\n');
      expect(text).toContain('F5 NGINX 1.25.0');
      expect(text).toContain(escapeMarkdownInline('cpe:2.3:a:f5:nginx:1.25.0:*:*:*:*:*:*:*'));
      expect(cpeService.searchCpes).toHaveBeenCalledWith(
        { keyword: 'nginx', limit: 2, offset: 0 },
        expect.anything(),
      );
    },
  );

  it('combines nvd_search_cpes keyword aliases with cpeMatchString, limit, and offset', async () => {
    const result = await runToolContract(nvdSearchCpes, {
      product: 'nginx',
      cpeMatchString: 'cpe:2.3:a:f5:nginx',
      limit: 5,
      offset: 10,
    } as never);
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toMatchObject({ totalCount: 1, returned: 1, offset: 10 });
    expect(cpeService.searchCpes).toHaveBeenCalledWith(
      {
        keyword: 'nginx',
        cpeMatchString: 'cpe:2.3:a:f5:nginx',
        limit: 5,
        offset: 10,
      },
      expect.anything(),
    );
  });

  it.each([
    ['versionStartIncluding', 'versionEndIncluding'],
    ['version_start_including', 'version_end_including'],
    ['VERSION_START_INCLUDING', 'version-end-including'],
  ] as const)(
    'routes %s and %s as inclusive version bounds on nvd_audit_cpe',
    async (startAlias, endAlias) => {
      const target = 'cpe:2.3:a:apache:http_server';
      const result = await runToolContract(nvdAuditCpe, {
        virtualMatchString: target,
        [startAlias]: '2.4.49',
        [endAlias]: '2.4.50',
        severity: 'CRITICAL',
        kevOnly: true,
        pubStartDate: '2021-10-01T00:00:00.000Z',
        pubEndDate: '2021-11-01T00:00:00.000Z',
        limit: 5,
        offset: 2,
      } as never);
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toMatchObject({
        auditTarget: target,
        totalCount: 0,
        returned: 0,
        offset: 2,
        filtersApplied: {
          severity: 'CRITICAL',
          severityVersion: 'v3',
          kevOnly: true,
          pubStartDate: '2021-10-01T00:00:00.000Z',
          pubEndDate: '2021-11-01T00:00:00.000Z',
        },
      });
      const text = result.content
        .filter((block) => block.type === 'text')
        .map((block) => block.text)
        .join('\n');
      expect(text).toContain(target);
      expect(text).toContain('severity=CRITICAL');
      expect(cveService.auditCpe).toHaveBeenCalledWith(
        expect.objectContaining({
          virtualMatchString: target,
          versionStart: '2.4.49',
          versionStartType: 'including',
          versionEnd: '2.4.50',
          versionEndType: 'including',
          severity: 'CRITICAL',
          severityVersion: 'v3',
          kevOnly: true,
          limit: 5,
          offset: 2,
        }),
        expect.anything(),
      );
    },
  );

  it.each([
    [
      'versionStartIncluding with cpeName',
      { cpeName: 'cpe:2.3:a:apache:http_server:2.4.49', versionStartIncluding: '2.4.49' },
      'version_range_without_match_string',
    ],
    [
      'versionEndIncluding with cpeName',
      { cpeName: 'cpe:2.3:a:apache:http_server:2.4.50', versionEndIncluding: '2.4.50' },
      'version_range_without_match_string',
    ],
    [
      'version_start_including with cpeName',
      { cpeName: 'cpe:2.3:a:apache:http_server:2.4.49', version_start_including: '2.4.49' },
      'version_range_without_match_string',
    ],
    [
      'versionStartIncluding without any CPE target',
      { versionStartIncluding: '2.4.49' },
      'missing_cpe_input',
    ],
  ] as const)(
    'enforces handler validation when nvd_audit_cpe receives %s',
    async (_label, args, reason) => {
      const result = await runToolContract(nvdAuditCpe, args as never);
      expect(result.isError).toBe(true);
      expect(result.structuredContent).toMatchObject({
        error: { code: JsonRpcErrorCode.ValidationError, data: { reason } },
      });
      expect(firstText(result as never)).toContain(reason);
      expect(cveService.auditCpe).not.toHaveBeenCalled();
    },
  );

  it.each([
    [nvdGetCve, { cveId: id, cveIds: id }],
    [nvdGetCve, { cve_id: id, ids: id }],
    [nvdGetCve, { cve_ids: id, id }],
    [nvdSearchCves, { query: 'x', keywordSearch: 'x' }],
    [nvdSearchCves, { keyword: 'x', query: 'y' }],
    [nvdSearchCves, { limit: 1, resultsPerPage: 2 }],
    [nvdSearchCves, { resultsPerPage: 0 }],
    [nvdGetCve, { ids: [] }],
    [nvdSearchCpes, { query: ['nginx'] }],
  ] as const)('rejects conflicting names or invalid values (%#)', async (definition, args) => {
    const result = await runToolContract(definition, args as never);
    expect(result.structuredContent).toMatchObject({
      error: { code: JsonRpcErrorCode.InvalidParams, data: { reason: 'invalid_arguments' } },
    });
    expect(firstText(result as never)).toContain('Invalid arguments');
    expect(cveService.fetchById).not.toHaveBeenCalled();
    expect(cveService.searchCves).not.toHaveBeenCalled();
    expect(cveService.auditCpe).not.toHaveBeenCalled();
    expect(cpeService.searchCpes).not.toHaveBeenCalled();
  });

  it.each([
    [nvdSearchCpes, { keyword: 'nginx', query: 'nginx' }, 'keyword'],
    [nvdSearchCpes, { keyword: 'nginx', product: 'nginx' }, 'keyword'],
    [nvdSearchCpes, { keyword: 'nginx', keywordSearch: 'nginx' }, 'keyword'],
    [nvdSearchCpes, { keyword: '', query: 'nginx' }, 'keyword'],
    [nvdSearchCpes, { keyword: null, query: 'nginx' }, 'keyword'],
    [nvdSearchCpes, { query: 'nginx', product: 'nginx' }, 'keyword'],
    [nvdSearchCpes, { query: 'nginx', keywordSearch: 'apache' }, 'keyword'],
    [nvdSearchCpes, { keyword_search: 'nginx', product: 'nginx' }, 'keyword'],
    [nvdSearchCpes, { keyword_search: 'nginx', keywordSearch: 'nginx' }, 'keyword'],
    [nvdSearchCpes, { QUERY: 'nginx', query: 'nginx' }, 'keyword'],
    [
      nvdAuditCpe,
      {
        virtualMatchString: 'cpe:2.3:a:apache:http_server',
        versionStart: '2.4.49',
        versionStartIncluding: '2.4.49',
      },
      'versionStart',
    ],
    [
      nvdAuditCpe,
      {
        virtualMatchString: 'cpe:2.3:a:apache:http_server',
        versionEnd: '2.4.50',
        versionEndIncluding: '2.4.50',
      },
      'versionEnd',
    ],
    [
      nvdAuditCpe,
      {
        virtualMatchString: 'cpe:2.3:a:apache:http_server',
        versionStart: '2.4.49',
        version_start_including: '2.4.49',
      },
      'versionStart',
    ],
    [
      nvdAuditCpe,
      {
        virtualMatchString: 'cpe:2.3:a:apache:http_server',
        versionStartIncluding: '2.4.49',
        version_start_including: '2.4.49',
      },
      'versionStart',
    ],
    [
      nvdAuditCpe,
      {
        virtualMatchString: 'cpe:2.3:a:apache:http_server',
        versionEndIncluding: '2.4.50',
        version_end_including: '2.4.50',
      },
      'versionEnd',
    ],
    [
      nvdAuditCpe,
      {
        virtualMatchString: 'cpe:2.3:a:apache:http_server',
        versionStart: '2.4.49',
        versionStartIncluding: '2.4.48',
      },
      'versionStart',
    ],
  ] as const)('rejects alias collisions on CPE tools (%#)', async (definition, args, target) => {
    const result = await runToolContract(definition, args as never);
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toMatchObject({
      error: { code: JsonRpcErrorCode.InvalidParams, data: { reason: 'invalid_arguments' } },
    });
    const text = firstText(result as never);
    expect(text).toMatch(new RegExp(`(is an alias of|are aliases of) ${target};`));
    expect(cveService.auditCpe).not.toHaveBeenCalled();
    expect(cpeService.searchCpes).not.toHaveBeenCalled();
  });

  /** Each tool with a minimally valid call, and the service method reaching the handler spends. */
  const cases = [
    { definition: nvdSearchCves, valid: { keyword: 'log4j' }, spends: () => cveService.searchCves },
    {
      definition: nvdGetCve,
      valid: { cveIds: ['CVE-2021-44228'] },
      spends: () => cveService.fetchById,
    },
    {
      definition: nvdSearchCpes,
      valid: { keyword: 'apache' },
      spends: () => cpeService.searchCpes,
    },
    {
      definition: nvdAuditCpe,
      valid: { cpeName: 'cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*' },
      spends: () => cveService.auditCpe,
    },
    {
      definition: nvdGetCveHistory,
      valid: { cveId: 'CVE-2021-44228' },
      spends: () => cveService.getCveHistory,
    },
  ] as const;

  for (const { definition, valid, spends } of cases) {
    it(`${definition.name} rejects an undeclared argument key by name`, async () => {
      const result = await runToolContract(definition, {
        ...valid,
        notAParameter: 'x',
      } as never);

      expect(result.isError).toBe(true);
      // The caller sees the offending key, so a model can correct the call rather than guess.
      expect(firstText(result as never)).toContain('notAParameter');
      // Rejected before the handler ran — no upstream request was spent on it.
      for (const call of Object.values(cveService)) expect(call).not.toHaveBeenCalled();
      for (const call of Object.values(cpeService)) expect(call).not.toHaveBeenCalled();
    });

    it(`${definition.name} reaches its handler once the undeclared key is dropped`, async () => {
      // Same arguments minus the stray key: the call now gets past input parsing and spends an
      // upstream request, which is what proves the rejection above was the key and nothing else.
      await runToolContract(definition, valid as never);
      expect(spends()).toHaveBeenCalledTimes(1);
    });
  }
});

describe('a rejection is a tool result, not a JSON-RPC error', () => {
  beforeEach(() => {
    vi.spyOn(nvdCveServiceModule, 'getNvdCveService').mockReturnValue(cveServiceStub() as never);
  });

  it('carries the failure in structuredContent.error rather than throwing', async () => {
    const result = await runToolContract(nvdSearchCves, {
      keyword: 'log4j',
      notAParameter: 'x',
    } as never);

    // 0.12.0 moved the error envelope into the advertised output schema — a client that parses
    // structuredContent against it must find the failure there, not as a transport-level error.
    expect(result.structuredContent).toMatchObject({
      error: {
        code: JsonRpcErrorCode.InvalidParams,
        message: expect.stringContaining('notAParameter'),
        data: { reason: 'invalid_arguments' },
      },
    });
  });

  it('surfaces a declared contract failure the same way', async () => {
    // `missing_search_input` is one of nvd_search_cpes' declared reasons.
    vi.spyOn(nvdCpeServiceModule, 'getNvdCpeService').mockReturnValue(cpeServiceStub() as never);
    const result = await runToolContract(nvdSearchCpes, {} as never);

    expect(result.isError).toBe(true);
    expect(result.structuredContent).toMatchObject({
      error: { data: { reason: 'missing_search_input' } },
    });
  });
});
