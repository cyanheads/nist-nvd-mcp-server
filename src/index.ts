#!/usr/bin/env node
/**
 * @fileoverview nist-nvd-mcp-server MCP server entry point.
 * Registers NVD tools and resources, initializes HTTP client and domain services.
 * @module index
 */

import { createApp } from '@cyanheads/mcp-ts-core';
import { getServerConfig } from './config/server-config.js';
import { nvdCveResource } from './mcp-server/resources/definitions/index.js';
import {
  nvdAuditCpe,
  nvdGetCve,
  nvdGetCveHistory,
  nvdSearchCpes,
  nvdSearchCves,
} from './mcp-server/tools/definitions/index.js';
import { initNvdCpeService } from './services/nvd-cpe/nvd-cpe-service.js';
import { initNvdCveService } from './services/nvd-cve/nvd-cve-service.js';
import { initNvdHttpClient } from './services/nvd-http/nvd-http-client.js';
import { scheduleRefresh } from './services/nvd-mirror/lifecycle.js';
import { createSnapshotReader } from './services/nvd-mirror/read.js';
import { createCveMirror } from './services/nvd-mirror/sync.js';
import { initNvdSourceService } from './services/nvd-source/nvd-source-service.js';

let mirror: ReturnType<typeof createCveMirror> | undefined;
let stopRefresh: Awaited<ReturnType<typeof scheduleRefresh>> | undefined;

await createApp({
  name: 'nist-nvd-mcp-server',
  title: 'nist-nvd-mcp-server',
  usageReporting: { endpoint: 'https://telemetry.cyanheads.com/v1/reports' },
  /**
   * Every tool here is a read-only NVD lookup — no handler calls `ctx.requestInput`,
   * so nothing needs a session to come back to. `MCP_SESSION_MODE` still overrides.
   */
  sessionMode: 'stateless',
  tools: [nvdGetCve, nvdSearchCves, nvdAuditCpe, nvdSearchCpes, nvdGetCveHistory],
  resources: [nvdCveResource],
  prompts: [],
  skills: 'skills',
  instructions:
    'Read-only access to the NIST National Vulnerability Database (NVD). This product uses the NVD API but is not endorsed or certified by the NVD. Resolve an unknown product CPE with nvd_search_cpes before passing its exact CPEv2.3 name to nvd_audit_cpe. Audit results cover NVD records for that target, subject to pagination and analysis completeness. Reuse CVE IDs from search or audit results with nvd_get_cve for details and nvd_get_cve_history for revisions. Local snapshot results from nvd_search_cves, nvd_get_cve and nvd://cve/{cveId} include sync dates and can lag NVD. Audits, CPE dictionary searches and history always run live. Access works without a key at 5 requests per 30 seconds. An NVD_API_KEY set by a server operator raises this to 50. Requests share a paced queue.',

  async setup(core) {
    const cfg = getServerConfig();
    initNvdHttpClient(cfg.apiKey, cfg.requestTimeoutMs);
    if (cfg.mirrorEnabled) {
      mirror = createCveMirror(cfg.mirrorPath);
      if (core.config.mcpTransportType === 'http')
        stopRefresh = await scheduleRefresh(mirror, cfg.mirrorRefreshCron);
    }
    initNvdCveService(core.config, core.storage, mirror && createSnapshotReader(mirror, cfg));
    initNvdCpeService(core.config, core.storage);
    initNvdSourceService(core.config, core.storage);
  },
  async teardown() {
    try {
      await stopRefresh?.();
    } finally {
      await mirror?.close();
    }
  },
});
