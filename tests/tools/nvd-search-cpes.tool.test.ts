/**
 * @fileoverview Tests for nvd_search_cpes tool.
 * @module tests/tools/nvd-search-cpes.tool.test
 */

import { JsonRpcErrorCode, McpError } from '@cyanheads/mcp-ts-core/errors';
import { createMockContext, getEnrichment, runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { escapeMarkdownInline } from '@cyanheads/mcp-ts-core/utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { nvdSearchCpes } from '@/mcp-server/tools/definitions/nvd-search-cpes.tool.js';
import * as nvdCpeServiceModule from '@/services/nvd-cpe/nvd-cpe-service.js';
import { NvdCpeService } from '@/services/nvd-cpe/nvd-cpe-service.js';
import type { CpeRecord } from '@/services/nvd-cpe/types.js';
import * as nvdHttpClientModule from '@/services/nvd-http/nvd-http-client.js';
import { at } from '../support/at.js';

const CPE_APACHE: CpeRecord = {
  cpeName: 'cpe:2.3:a:apache:http_server:2.4.51:*:*:*:*:*:*:*',
  title: 'Apache HTTP Server 2.4.51',
  deprecated: false,
  lastModified: '2023-01-01T00:00:00.000',
};

const CPE_DEPRECATED: CpeRecord = {
  cpeName: 'cpe:2.3:a:apache:http_server:2.4.0:*:*:*:*:*:*:*',
  title: 'Apache HTTP Server 2.4.0',
  deprecated: true,
  deprecatedBy: ['cpe:2.3:a:apache:http_server:2.4.51:*:*:*:*:*:*:*'],
  lastModified: '2022-01-01T00:00:00.000',
};

const CPE_NO_TITLE: CpeRecord = {
  cpeName: 'cpe:2.3:a:some_vendor:some_product:1.0:*:*:*:*:*:*:*',
  deprecated: false,
};

describe('nvdSearchCpes response and rendering contracts', () => {
  it.each([
    [
      'nvd_invalid_response',
      JsonRpcErrorCode.ServiceUnavailable,
      false,
      'Try again later; if the failure persists, report the failing tool call.',
    ],
    [
      'nvd_request_blocked',
      JsonRpcErrorCode.Forbidden,
      false,
      'Rephrase query text, or try again later or from another network.',
    ],
    [
      'rate_limited',
      JsonRpcErrorCode.RateLimited,
      true,
      'Wait for the NVD rate window to reset, then retry; a server operator can set NVD_API_KEY for higher limits.',
    ],
    [
      'nvd_unavailable',
      JsonRpcErrorCode.ServiceUnavailable,
      true,
      'NVD is failing or unreachable; wait a minute and retry the call.',
    ],
    [
      'nvd_timeout',
      JsonRpcErrorCode.Timeout,
      true,
      'NVD did not answer in time; retry in a minute. A server operator can raise NVD_REQUEST_TIMEOUT_MS.',
    ],
    [
      'nvd_invalid_api_key',
      JsonRpcErrorCode.ConfigurationError,
      false,
      "NVD refused this server's NVD_API_KEY, so no NVD call can succeed until a server operator fixes it: verify the key, request a replacement at https://nvd.nist.gov/developers/request-an-api-key, or unset NVD_API_KEY to run keyless at 5 req/30s.",
    ],
  ] as const)('fills %s recovery on both surfaces', async (reason, code, retryable, hint) => {
    vi.spyOn(nvdCpeServiceModule, 'getNvdCpeService').mockReturnValue({
      searchCpes: vi
        .fn()
        .mockRejectedValue(new McpError(code, 'NVD request failed.', { reason, retryable })),
    } as never);
    const result = await runToolContract(nvdSearchCpes, { keyword: 'test' });
    expect(result.structuredContent).toMatchObject({
      error: { code, data: { reason, retryable, recovery: { hint } } },
    });
    expect(result.content).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ type: 'text', text: expect.stringContaining(hint) }),
      ]),
    );
    expect(nvdSearchCpes.errors?.find((entry) => entry.reason === reason)).toMatchObject({
      retryable,
    });
  });

  it('keeps literal Markdown and every raw product field on both surfaces', async () => {
    const record = {
      cpeName: 'cpe:2.3:a:vendor:product:`x`',
      title: 'Product *literal* [title]',
      deprecated: true,
      deprecatedBy: ['replacement [literal]'],
      lastModified: 'date *literal*',
    };
    vi.spyOn(nvdCpeServiceModule, 'getNvdCpeService').mockReturnValue({
      searchCpes: vi
        .fn()
        .mockResolvedValue({ cpes: [record], totalResults: 1, returned: 1, offset: 0 }),
    } as never);
    const result = await runToolContract(nvdSearchCpes, { keyword: 'test' });
    expect(result.structuredContent).toMatchObject({ cpes: [record] });
    const text = result.content
      .filter((block) => block.type === 'text')
      .map((block) => block.text)
      .join('\n');
    expect(text).toContain('Product \\*literal\\* \\[title\\]');
    expect(text).toContain('cpe:2.3:a:vendor:product:\\`x\\`');
    expect(text).toContain('replacement \\[literal\\]');
    expect(text).toContain('date \\*literal\\*');
  });
});

function makeSearchResult(cpes: CpeRecord[] = [CPE_APACHE], total = 1, offset = 0) {
  return { cpes, totalResults: total, returned: cpes.length, offset };
}

describe('nvdSearchCpes', () => {
  const mockService = { searchCpes: vi.fn() };

  beforeEach(() => {
    vi.spyOn(nvdCpeServiceModule, 'getNvdCpeService').mockReturnValue(
      mockService as unknown as ReturnType<typeof nvdCpeServiceModule.getNvdCpeService>,
    );
    mockService.searchCpes.mockReset();
  });

  it('returns CPE entries and enrichment for a keyword search', async () => {
    mockService.searchCpes.mockResolvedValue(makeSearchResult());
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({ keyword: 'apache http server' });
    const result = await nvdSearchCpes.handler(input, ctx);

    expect(result.cpes).toHaveLength(1);
    expect(at(result.cpes, 0).cpeName).toBe('cpe:2.3:a:apache:http_server:2.4.51:*:*:*:*:*:*:*');
    expect(at(result.cpes, 0).deprecated).toBe(false);

    const enrichment = getEnrichment(ctx);
    expect(enrichment.totalCount).toBe(1);
    expect(enrichment.returned).toBe(1);
  });

  it('returns CPE entries for a cpeMatchString search', async () => {
    mockService.searchCpes.mockResolvedValue(makeSearchResult());
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({ cpeMatchString: 'cpe:2.3:a:apache:http_server' });
    const result = await nvdSearchCpes.handler(input, ctx);

    expect(result.cpes).toHaveLength(1);
    expect(at(result.cpes, 0).cpeName).toContain('apache:http_server');
  });

  it('throws missing_search_input when neither keyword nor cpeMatchString provided', async () => {
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({});
    await expect(nvdSearchCpes.handler(input, ctx)).rejects.toMatchObject({
      data: { reason: 'missing_search_input' },
    });
  });

  it('handles deprecated CPE with deprecatedBy list', async () => {
    mockService.searchCpes.mockResolvedValue(makeSearchResult([CPE_DEPRECATED], 1));
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({ keyword: 'apache' });
    const result = await nvdSearchCpes.handler(input, ctx);

    expect(at(result.cpes, 0).deprecated).toBe(true);
    expect(at(result.cpes, 0).deprecatedBy).toContain(
      'cpe:2.3:a:apache:http_server:2.4.51:*:*:*:*:*:*:*',
    );
  });

  it('handles CPE without title (sparse upstream payload)', async () => {
    mockService.searchCpes.mockResolvedValue(makeSearchResult([CPE_NO_TITLE], 1));
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({ keyword: 'some_vendor' });
    const result = await nvdSearchCpes.handler(input, ctx);

    expect(at(result.cpes, 0).title).toBeUndefined();
    expect(at(result.cpes, 0).cpeName).toBe('cpe:2.3:a:some_vendor:some_product:1.0:*:*:*:*:*:*:*');
  });

  it('handles empty search results with enriched notice', async () => {
    mockService.searchCpes.mockResolvedValue({
      cpes: [],
      totalResults: 0,
      returned: 0,
      offset: 0,
    });
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({ keyword: 'nonexistent_product_xyz' });
    const result = await nvdSearchCpes.handler(input, ctx);

    expect(result.cpes).toHaveLength(0);
    const enrichment = getEnrichment(ctx);
    expect(enrichment.totalCount).toBe(0);
    expect(enrichment.notice).toContain('No CPEs matched');
  });

  it('formats CPE results with name and title', () => {
    const output = {
      cpes: [{ cpeName: CPE_APACHE.cpeName, title: CPE_APACHE.title, deprecated: false }],
    };
    const blocks = nvdSearchCpes.format!(output);
    const text = (blocks[0] as { text: string }).text;
    expect(text).toContain('Apache HTTP Server 2.4.51');
    expect(text).toContain('cpe:2.3:a:apache:http_server:2.4.51');
  });

  it('formats deprecated CPE with deprecation marker', () => {
    const output = {
      cpes: [
        {
          cpeName: CPE_DEPRECATED.cpeName,
          title: CPE_DEPRECATED.title,
          deprecated: true,
          deprecatedBy: CPE_DEPRECATED.deprecatedBy,
        },
      ],
    };
    const blocks = nvdSearchCpes.format!(output);
    const text = (blocks[0] as { text: string }).text;
    expect(text).toContain('deprecated');
    expect(text).toContain('Deprecated By');
  });

  it('formats empty results with placeholder', () => {
    const output = { cpes: [] };
    const blocks = nvdSearchCpes.format!(output);
    const text = (blocks[0] as { text: string }).text;
    // format() renders domain payload; notices reach content[] via enrichment trailer
    expect(text).toBeTruthy();
  });

  it('formats CPE without title using cpeName as heading', () => {
    const output = {
      cpes: [{ cpeName: CPE_NO_TITLE.cpeName, deprecated: false }],
    };
    const blocks = nvdSearchCpes.format!(output);
    const text = (blocks[0] as { text: string }).text;
    expect(text).toContain('cpe:2.3:a:some_vendor:some_product:1.0');
  });

  it('enriches truncation notice when totalResults exceeds returned', async () => {
    mockService.searchCpes.mockResolvedValue({
      cpes: [CPE_APACHE],
      totalResults: 100,
      returned: 1,
      offset: 0,
    });
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({ keyword: 'apache' });
    await nvdSearchCpes.handler(input, ctx);

    const enrichment = getEnrichment(ctx);
    expect(enrichment.notice).toContain('truncated');
  });

  // Issue #31: startIndex was hardcoded to 0, so results past the first page were unreachable.
  it('threads offset through to the service and echoes it in enrichment', async () => {
    mockService.searchCpes.mockResolvedValue(makeSearchResult([CPE_APACHE], 21_178, 60));
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({ keyword: 'apache', limit: 3, offset: 60 });
    await nvdSearchCpes.handler(input, ctx);

    const params = mockService.searchCpes.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(params.offset).toBe(60);
    expect(params.limit).toBe(3);
    expect(getEnrichment(ctx).offset).toBe(60);
  });

  it('defaults offset to 0 when omitted', async () => {
    mockService.searchCpes.mockResolvedValue(makeSearchResult());
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({ keyword: 'apache' });
    await nvdSearchCpes.handler(input, ctx);

    const params = mockService.searchCpes.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(params.offset).toBe(0);
    expect(getEnrichment(ctx).offset).toBe(0);
  });

  // "Narrow the keyword" has no move behind it when the keyword is already the vendor — the
  // notice must name the offset that actually reaches the remainder.
  it('points the truncation notice at paging rather than at narrowing the keyword', async () => {
    mockService.searchCpes.mockResolvedValue(makeSearchResult([CPE_APACHE], 21_178, 60));
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({ keyword: 'apache', limit: 1, offset: 60 });
    await nvdSearchCpes.handler(input, ctx);

    const notice = getEnrichment(ctx).notice as string;
    expect(notice).toContain('offset');
    expect(notice).toContain('61');
    expect(notice).not.toContain('narrow the keyword');
  });

  it('omits the truncation notice when the page reaches the end of the result set', async () => {
    // offset 60 + 1 returned === totalResults 61: nothing is left, so no "more available" nudge.
    mockService.searchCpes.mockResolvedValue(makeSearchResult([CPE_APACHE], 61, 60));
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({ keyword: 'apache', limit: 1, offset: 60 });
    await nvdSearchCpes.handler(input, ctx);

    expect(getEnrichment(ctx).notice).toBeUndefined();
  });

  it('distinguishes an offset past the end from a keyword that matched nothing', async () => {
    mockService.searchCpes.mockResolvedValue({
      cpes: [],
      totalResults: 12,
      returned: 0,
      offset: 500,
    });
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({ keyword: 'apache', offset: 500 });
    await nvdSearchCpes.handler(input, ctx);

    const notice = getEnrichment(ctx).notice as string;
    expect(notice).toContain('past the end');
    expect(notice).toContain('12');
    // The keyword matched 12 entries — telling the caller to broaden it would be wrong.
    expect(notice).not.toContain('No CPEs matched');
  });

  // Issue #10: malformed CPE strings should fail locally before hitting NVD
  it('throws invalid_cpe_format when cpeMatchString does not start with cpe:2.3:', async () => {
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({ cpeMatchString: 'not-a-valid-cpe' });
    await expect(nvdSearchCpes.handler(input, ctx)).rejects.toMatchObject({
      data: { reason: 'invalid_cpe_format' },
    });
  });

  it('throws invalid_cpe_format for garbage cpeMatchString', async () => {
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({ cpeMatchString: 'garbage' });
    await expect(nvdSearchCpes.handler(input, ctx)).rejects.toMatchObject({
      data: { reason: 'invalid_cpe_format' },
    });
  });

  it('accepts a valid cpe:2.3: cpeMatchString', async () => {
    mockService.searchCpes.mockResolvedValue(makeSearchResult());
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({ cpeMatchString: 'cpe:2.3:a:apache:http_server' });
    const result = await nvdSearchCpes.handler(input, ctx);
    expect(result.cpes).toHaveLength(1);
  });

  // Issue #25: the advertised rate_limited code must match the client's thrown RateLimited.
  it('declares rate_limited with the RateLimited error code', () => {
    const entry = nvdSearchCpes.errors?.find((e) => e.reason === 'rate_limited');
    expect(entry?.code).toBe(JsonRpcErrorCode.RateLimited);
  });

  // Characterization: a malformed whitespace cpeMatchString beside a valid keyword still fails invalid_cpe_format.
  it('rejects a whitespace-only cpeMatchString alongside a valid keyword as invalid_cpe_format', async () => {
    const result = await runToolContract(nvdSearchCpes, {
      keyword: 'nginx',
      cpeMatchString: '   ',
    });
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toMatchObject({
      error: {
        code: JsonRpcErrorCode.ValidationError,
        data: { reason: 'invalid_cpe_format' },
      },
    });
    expect(mockService.searchCpes).not.toHaveBeenCalled();
  });
});

/**
 * Issue #34: an empty page was only checked against `totalResults > 0` before the offset guard
 * landed, and the fall-through still told a caller nothing matched when NVD said otherwise. All
 * three paginating tools now separate the overrun, the contradicted count, and the true no-match.
 */
describe('nvdSearchCpes — empty-page notices (issue #34)', () => {
  const mockService = { searchCpes: vi.fn() };

  beforeEach(() => {
    vi.spyOn(nvdCpeServiceModule, 'getNvdCpeService').mockReturnValue(
      mockService as unknown as ReturnType<typeof nvdCpeServiceModule.getNvdCpeService>,
    );
    mockService.searchCpes.mockReset();
  });

  /** Notice raised for an empty page at `offset` when NVD reports `totalResults` matches. */
  async function noticeFor(offset: number, totalResults: number): Promise<string | undefined> {
    mockService.searchCpes.mockResolvedValue({ cpes: [], totalResults, returned: 0, offset });
    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    await nvdSearchCpes.handler(nvdSearchCpes.input.parse({ keyword: 'apache', offset }), ctx);
    const { notice } = getEnrichment(ctx);
    return typeof notice === 'string' ? notice : undefined;
  }

  it('blames the offset only once it has reached totalCount', async () => {
    const notice = await noticeFor(21_178, 21_178);

    expect(notice).toContain('past the end');
    expect(notice).toContain('21178');
    expect(notice).not.toContain('Retry the query');
    expect(notice).not.toContain('No CPEs matched');
  });

  it('does not blame the offset for an empty page inside the result range', async () => {
    const notice = await noticeFor(60, 21_178);

    expect(notice).not.toContain('past the end');
    expect(notice).not.toContain('No CPEs matched');
    expect(notice).toContain('21178');
    expect(notice).toContain('60');
    expect(notice).toContain('Retry the query');
  });

  it('treats an offset one below totalCount as inside the range', async () => {
    const notice = await noticeFor(21_177, 21_178);

    expect(notice).not.toContain('past the end');
    expect(notice).toContain('Retry the query');
  });

  it('reports a genuinely unmatched keyword rather than either paging notice', async () => {
    const notice = await noticeFor(0, 0);

    expect(notice).toContain('No CPEs matched');
    expect(notice).not.toContain('past the end');
    expect(notice).not.toContain('Retry the query');
  });

  it('never fires the truncation notice alongside an empty-page notice', async () => {
    // A page can be empty or partial, never both — the truncation branch is the outer `else`.
    for (const [offset, total] of [
      [21_178, 21_178],
      [60, 21_178],
      [0, 0],
    ] as const) {
      const notice = await noticeFor(offset, total);
      expect(notice).not.toContain('truncated');
    }
  });
});

/**
 * Issue #45: a `cpeMatchString` NVD rejects outright used to surface as `nvd_request_rejected`,
 * a reason this tool never declares, with no `Recovery:` line on the rendered error.
 */
describe('nvdSearchCpes — NVD CPE rejection carries the declared contract (issue #45)', () => {
  beforeEach(() => {
    vi.spyOn(nvdCpeServiceModule, 'getNvdCpeService').mockReturnValue(
      new NvdCpeService({} as never, {} as never),
    );
  });

  it('surfaces a service-translated rejection as the declared invalid_cpe_format', async () => {
    vi.spyOn(nvdHttpClientModule, 'getNvdHttpClient').mockReturnValue({
      get: vi
        .fn()
        .mockRejectedValue(
          nvdHttpClientModule.nvdRequestRejected(
            'cpes/2.0',
            'Invalid cpeMatchstring parameter, see documentation.',
          ),
        ),
    } as unknown as ReturnType<typeof nvdHttpClientModule.getNvdHttpClient>);

    // Through the contract boundary: the declared recovery is filled there, not at the throw site.
    const result = await runToolContract(nvdSearchCpes, {
      cpeMatchString: 'cpe:2.3:a:zzz notavendor:%%%:',
    });

    expect(result.isError).toBe(true);
    expect(result.structuredContent).toMatchObject({
      error: {
        data: {
          reason: 'invalid_cpe_format',
          recovery: { hint: expect.stringContaining('cpe:2.3:') },
        },
      },
    });
  });

  /** A truncated prefix is a legitimate partial match — it must stay an empty page, not an error. */
  it('leaves a zero-result truncated pattern an empty page with a notice', async () => {
    vi.spyOn(nvdHttpClientModule, 'getNvdHttpClient').mockReturnValue({
      get: vi.fn().mockResolvedValue({ totalResults: 0, products: [] }),
    } as unknown as ReturnType<typeof nvdHttpClientModule.getNvdHttpClient>);

    const ctx = createMockContext({ errors: nvdSearchCpes.errors });
    const input = nvdSearchCpes.input.parse({ cpeMatchString: 'cpe:2.3:a:zzznotavendor' });
    const result = await nvdSearchCpes.handler(input, ctx);

    expect(result.cpes).toEqual([]);
    expect(getEnrichment(ctx).notice).toContain('No CPEs matched');
  });

  it('names both causes of invalid_cpe_format in the error contract', () => {
    const entry = nvdSearchCpes.errors?.find((e) => e.reason === 'invalid_cpe_format');
    expect(entry?.when).toContain('cpe:2.3:');
    expect(entry?.when).toContain('NVD rejected');
  });

  /**
   * A rejection NVD does not pin on the match string reaches the caller as the declared
   * `nvd_request_rejected`, carrying NVD's diagnosis and the declared recovery, whether or not a
   * match string was sent beside the keyword.
   */
  it.each([
    [
      'a keyword alone, NVD naming no parameter',
      { keyword: 'apache' },
      undefined,
      'NVD rejected the request parameters (HTTP 404).',
    ],
    [
      'a keyword beside a match string, NVD naming the keyword',
      { keyword: 'apache', cpeMatchString: 'cpe:2.3:a:apache:http_server' },
      'Invalid keywordSearch parameter, see documentation.',
      'Invalid keywordSearch parameter, see documentation.',
    ],
  ])(
    'surfaces a rejection of %s as the declared nvd_request_rejected',
    async (_case, input, detail, message) => {
      vi.spyOn(nvdHttpClientModule, 'getNvdHttpClient').mockReturnValue({
        get: vi.fn().mockRejectedValue(nvdHttpClientModule.nvdRequestRejected('cpes/2.0', detail)),
      } as unknown as ReturnType<typeof nvdHttpClientModule.getNvdHttpClient>);

      const result = await runToolContract(nvdSearchCpes, input);
      const text = result.content
        .filter((block) => block.type === 'text')
        .map((block) => block.text)
        .join('\n');
      const hint = 'Fix the parameter NVD names in the message.';

      expect(result.isError).toBe(true);
      expect(result.structuredContent).toMatchObject({
        error: {
          code: JsonRpcErrorCode.ValidationError,
          data: {
            reason: 'nvd_request_rejected',
            retryable: false,
            recovery: { hint: expect.stringContaining(hint) },
          },
        },
      });
      expect(text).toContain(message);
      expect(text).toContain(hint);
      expect(text).not.toContain('Invalid CPE string');
    },
  );
});

describe('nvdSearchCpes — keyword trimming and empty-keyword handling', () => {
  const mockClient = { get: vi.fn() };
  const textOf = (result: Awaited<ReturnType<typeof runToolContract>>) =>
    result.content
      .filter((block) => block.type === 'text')
      .map((block) => block.text)
      .join('\n');

  beforeEach(() => {
    mockClient.get.mockReset();
    mockClient.get.mockResolvedValue({
      totalResults: 1,
      products: [
        {
          cpe: {
            cpeName: CPE_APACHE.cpeName,
            titles: [{ lang: 'en', title: CPE_APACHE.title }],
            deprecated: false,
            lastModified: CPE_APACHE.lastModified,
          },
        },
      ],
    });
    vi.spyOn(nvdHttpClientModule, 'getNvdHttpClient').mockReturnValue(
      mockClient as unknown as ReturnType<typeof nvdHttpClientModule.getNvdHttpClient>,
    );
    vi.spyOn(nvdCpeServiceModule, 'getNvdCpeService').mockReturnValue(
      new NvdCpeService({} as never, {} as never),
    );
  });

  it.each([
    ['canonical whitespace', { keyword: '   ' }],
    ['canonical tabs/newlines', { keyword: '\t\n ' }],
    ['query alias whitespace', { query: '   ' }],
    ['product alias whitespace', { product: '   ' }],
    ['keywordSearch alias whitespace', { keywordSearch: '   ' }],
  ] as const)(
    'rejects %s without cpeMatchString as missing_search_input before I/O',
    async (_label, args) => {
      const result = await runToolContract(nvdSearchCpes, args as never);
      const hint =
        'Provide at least one of keyword (e.g., "apache http server") or cpeMatchString (partial CPEv2.3 pattern).';
      expect(result.isError).toBe(true);
      expect(result.structuredContent).toMatchObject({
        error: {
          code: JsonRpcErrorCode.ValidationError,
          data: { reason: 'missing_search_input', recovery: { hint } },
        },
      });
      expect(textOf(result)).toContain(hint);
      expect(mockClient.get).not.toHaveBeenCalled();
    },
  );

  it.each([
    [
      'canonical whitespace keyword',
      { keyword: '   ', cpeMatchString: 'cpe:2.3:a:apache:http_server' },
    ],
    ['canonical empty keyword', { keyword: '', cpeMatchString: 'cpe:2.3:a:apache:http_server' }],
    ['query alias whitespace', { query: '   ', cpeMatchString: 'cpe:2.3:a:apache:http_server' }],
  ] as const)(
    'drops %s beside cpeMatchString and reports Ignored empty keyword. on both surfaces',
    async (_label, args) => {
      const result = await runToolContract(nvdSearchCpes, args as never);
      expect(result.isError).toBeFalsy();
      expect(mockClient.get).toHaveBeenCalledTimes(1);
      expect(mockClient.get.mock.calls[0]?.[1]).toEqual({
        resultsPerPage: 20,
        startIndex: 0,
        cpeMatchString: 'cpe:2.3:a:apache:http_server',
      });
      expect(result.structuredContent).toMatchObject({
        cpes: [{ cpeName: CPE_APACHE.cpeName }],
        totalCount: 1,
        returned: 1,
        offset: 0,
        notice: 'Ignored empty keyword.',
      });
      const text = textOf(result);
      expect(text).toContain('Ignored empty keyword.');
      expect(text).toContain(escapeMarkdownInline(CPE_APACHE.cpeName));
    },
  );

  it.each([
    ['canonical padded keyword', { keyword: ' nginx ' }, 'nginx'],
    ['product alias padded', { product: ' nginx ' }, 'nginx'],
    ['query alias tabs/newlines', { query: '\tapache http server\n' }, 'apache http server'],
  ] as const)(
    'trims %s before sending keywordSearch upstream',
    async (_label, args, expectedKeyword) => {
      const result = await runToolContract(nvdSearchCpes, args as never);
      expect(result.isError).toBeFalsy();
      expect(mockClient.get).toHaveBeenCalledTimes(1);
      expect(mockClient.get.mock.calls[0]?.[1]).toEqual({
        resultsPerPage: 20,
        startIndex: 0,
        keywordSearch: expectedKeyword,
      });
      expect(result.structuredContent).not.toHaveProperty('notice');
      expect(textOf(result)).toContain(escapeMarkdownInline(CPE_APACHE.cpeName));
    },
  );

  it('combines Ignored empty keyword. with empty-result, past-end, and clamp+truncation notices', async () => {
    const match = 'cpe:2.3:a:apache:http_server';

    mockClient.get.mockResolvedValueOnce({ totalResults: 0, products: [] });
    const emptyRes = await runToolContract(nvdSearchCpes, {
      query: '   ',
      cpeMatchString: match,
    } as never);
    const emptyNotice =
      'Ignored empty keyword. No CPEs matched. Try a broader keyword or different spelling.';
    expect(emptyRes.structuredContent).toMatchObject({
      cpes: [],
      totalCount: 0,
      notice: emptyNotice,
    });
    expect(textOf(emptyRes)).toContain(emptyNotice);

    mockClient.get.mockResolvedValueOnce({ totalResults: 12, products: [] });
    const pastEndRes = await runToolContract(nvdSearchCpes, {
      keyword: '   ',
      cpeMatchString: match,
      offset: 50,
    });
    const pastEndNotice =
      'Ignored empty keyword. Offset 50 is past the end of the result set (12 total). Use a lower offset to page through results.';
    expect(pastEndRes.structuredContent).toMatchObject({
      cpes: [],
      totalCount: 12,
      offset: 50,
      notice: pastEndNotice,
    });
    expect(textOf(pastEndRes)).toContain(pastEndNotice);

    mockClient.get.mockResolvedValueOnce({
      totalResults: 15_000,
      products: [{ cpe: { cpeName: CPE_APACHE.cpeName, deprecated: false } }],
    });
    const clampedRes = await runToolContract(nvdSearchCpes, {
      keyword: '   ',
      cpeMatchString: match,
      limit: 20_000,
    });
    const clampedNotice =
      'Ignored empty keyword. Requested limit 20000 was clamped to 10000. Results truncated — 15000 entries match; set offset to 1 for the next page.';
    expect(clampedRes.structuredContent).toMatchObject({
      totalCount: 15_000,
      returned: 1,
      requestedLimit: 20_000,
      effectiveLimit: 10_000,
      notice: clampedNotice,
    });
    expect(textOf(clampedRes)).toContain(clampedNotice);
  });

  it.each([
    ['canonical', { keyword: '   ', cpeMatchString: '   ' }],
    ['query alias', { query: '   ', cpeMatchString: '   ' }],
  ] as const)(
    'keeps invalid_cpe_format when both %s keyword and cpeMatchString are whitespace-only',
    async (_label, args) => {
      const result = await runToolContract(nvdSearchCpes, args as never);
      expect(result.isError).toBe(true);
      expect(result.structuredContent).toMatchObject({
        error: {
          code: JsonRpcErrorCode.ValidationError,
          data: { reason: 'invalid_cpe_format' },
        },
      });
      expect(textOf(result)).toContain('cpe:2.3:');
      expect(mockClient.get).not.toHaveBeenCalled();
    },
  );

  it('documents ignored empty keyword in enrichment.notice description', () => {
    expect(nvdSearchCpes.enrichment?.notice?.description).toContain('empty keyword');
  });
});
