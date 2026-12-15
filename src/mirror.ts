#!/usr/bin/env node
/**
 * @fileoverview Out-of-band NVD snapshot initialization, refresh and verification.
 * @module mirror
 */
import { config } from '@cyanheads/mcp-ts-core/config';
import { configurationError, McpError } from '@cyanheads/mcp-ts-core/errors';
import { logger, requestContextService } from '@cyanheads/mcp-ts-core/utils';
import { getServerConfig } from './config/server-config.js';
import { initNvdHttpClient } from './services/nvd-http/nvd-http-client.js';
import { readNames } from './services/nvd-mirror/read.js';
import { createCveMirror } from './services/nvd-mirror/sync.js';

await logger.initialize(config.logLevel, 'stdio');
const ctx = requestContextService.createRequestContext({ operation: 'nvd.mirror' });

async function run() {
  const action = process.argv[2];
  if (action !== 'init' && action !== 'refresh' && action !== 'verify')
    throw configurationError('Use mirror.js init, refresh or verify.');
  const settings = getServerConfig();
  const mirror = createCveMirror(settings.mirrorPath);
  const controller = new AbortController();
  const stop = () => controller.abort();
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  try {
    if (action === 'verify') {
      const status = await mirror.status();
      if (!status.ready || !status.checkpoint)
        throw configurationError('No completed snapshot. Run mirror:init first.');
      const check = await mirror.store.integrityCheck();
      const db = await mirror.raw();
      const total = await mirror.store.count();
      const meta = db
        .prepare<{ through: string }>('SELECT through FROM nvd_metadata WHERE id=1')
        .get();
      if (
        !check.ok ||
        !meta?.through ||
        !total ||
        !status.total ||
        total < status.total ||
        (status.status === 'complete' && total !== status.total)
      )
        throw configurationError('NVD snapshot integrity check failed. Initialize a new file.');
      readNames(db);
      logger.info(
        `NVD snapshot verified. Last completed sync ${status.completedAt}, ${status.total} records at completion. Latest sync status ${status.status}.`,
        ctx,
      );
    } else {
      initNvdHttpClient(settings.apiKey, settings.requestTimeoutMs);
      logger.info(`Starting NVD ${action}.`, ctx);
      await mirror.runSync({
        mode: action,
        signal: controller.signal,
        onProgress: ({ pages, records }) =>
          logger.info(`Processed ${records} CVEs across ${pages} pages.`, ctx),
      });
    }
  } finally {
    process.off('SIGINT', stop);
    process.off('SIGTERM', stop);
    await mirror.close();
  }
}

try {
  await run();
} catch (error) {
  logger.error(
    error instanceof McpError
      ? error.message
      : 'NVD snapshot operation failed. Check storage and try again.',
    ctx,
  );
  process.exitCode = 1;
}
