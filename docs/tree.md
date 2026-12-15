# nist-nvd-mcp-server - Directory Structure

Generated on: 2026-12-15 00:13:40

```text
nist-nvd-mcp-server/
├── .claude-plugin/
│   └── plugin.json
├── .codex-plugin/
│   ├── mcp.json
│   └── plugin.json
├── .github/
│   ├── ISSUE_TEMPLATE/
│   │   ├── bug_report.yml
│   │   ├── config.yml
│   │   └── feature_request.yml
│   ├── workflows/
│   │   └── codeql.yml
│   ├── CODE_OF_CONDUCT.md
│   ├── CONTRIBUTING.md
│   ├── FUNDING.yml
│   └── SECURITY.md
├── .vscode/
│   ├── extensions.json
│   └── settings.json
├── changelog/
│   ├── 0.1.x/
│   ├── 0.2.x/
│   ├── 0.3.x/
│   ├── 0.4.x/
│   └── template.md
├── docs/
│   ├── design.md
│   └── idea.md
├── framework-skills/
│   ├── add-app-tool/
│   │   └── SKILL.md
│   ├── add-prompt/
│   │   └── SKILL.md
│   ├── add-resource/
│   │   └── SKILL.md
│   ├── add-service/
│   │   └── SKILL.md
│   ├── add-skill/
│   │   └── SKILL.md
│   ├── add-test/
│   │   └── SKILL.md
│   ├── add-tool/
│   │   └── SKILL.md
│   ├── api-auth/
│   │   └── SKILL.md
│   ├── api-canvas/
│   │   └── SKILL.md
│   ├── api-config/
│   │   └── SKILL.md
│   ├── api-context/
│   │   └── SKILL.md
│   ├── api-errors/
│   │   └── SKILL.md
│   ├── api-linter/
│   │   └── SKILL.md
│   ├── api-mirror/
│   │   └── SKILL.md
│   ├── api-services/
│   │   ├── references/
│   │   │   ├── graph.md
│   │   │   ├── llm.md
│   │   │   └── speech.md
│   │   └── SKILL.md
│   ├── api-telemetry/
│   │   └── SKILL.md
│   ├── api-testing/
│   │   └── SKILL.md
│   ├── api-utils/
│   │   ├── references/
│   │   │   ├── formatting.md
│   │   │   ├── parsing.md
│   │   │   └── security.md
│   │   └── SKILL.md
│   ├── api-workers/
│   │   └── SKILL.md
│   ├── code-simplifier/
│   │   └── SKILL.md
│   ├── design-mcp-server/
│   │   └── SKILL.md
│   ├── field-test/
│   │   └── SKILL.md
│   ├── git-wrapup/
│   │   └── SKILL.md
│   ├── maintenance/
│   │   └── SKILL.md
│   ├── orchestrations/
│   │   ├── workflows/
│   │   │   ├── field-test-fix.md
│   │   │   ├── fix-wrapup-release.md
│   │   │   ├── greenfield-build.md
│   │   │   └── maintenance-release.md
│   │   └── SKILL.md
│   ├── polish-docs-meta/
│   │   ├── references/
│   │   │   ├── agent-protocol.md
│   │   │   ├── package-meta.md
│   │   │   ├── readme.md
│   │   │   └── server-json.md
│   │   └── SKILL.md
│   ├── release-and-publish/
│   │   └── SKILL.md
│   ├── release-pr-review/
│   │   └── SKILL.md
│   ├── report-issue-framework/
│   │   └── SKILL.md
│   ├── report-issue-local/
│   │   └── SKILL.md
│   ├── security-pass/
│   │   └── SKILL.md
│   ├── setup/
│   │   └── SKILL.md
│   ├── techniques/
│   │   ├── references/
│   │   │   └── outline-on-overflow.md
│   │   └── SKILL.md
│   └── tool-defs-analysis/
│       └── SKILL.md
├── patches/
│   └── @cyanheads%2Fmcp-ts-core@0.13.27.patch
├── scripts/
│   ├── build-changelog.ts
│   ├── build.ts
│   ├── check-dependency-specifiers.ts
│   ├── check-docs-sync.ts
│   ├── check-framework-antipatterns.ts
│   ├── check-skill-versions.ts
│   ├── check-skills-sync.ts
│   ├── clean-mcpb.ts
│   ├── clean.ts
│   ├── devcheck.ts
│   ├── install-otel.ts
│   ├── lint-mcp.ts
│   ├── lint-packaging.ts
│   ├── list-skills.ts
│   ├── prune-musl-packages.ts
│   ├── release-github.ts
│   └── tree.ts
├── skills/
│   └── nist-nvd-guide/
│       └── SKILL.md
├── src/
│   ├── config/
│   │   └── server-config.ts
│   ├── mcp-server/
│   │   ├── prompts/
│   │   │   └── definitions/
│   │   ├── resources/
│   │   │   └── definitions/
│   │   │       ├── index.ts
│   │   │       └── nvd-cve.resource.ts
│   │   └── tools/
│   │       ├── definitions/
│   │       │   ├── index.ts
│   │       │   ├── nvd-audit-cpe.tool.ts
│   │       │   ├── nvd-get-cve-history.tool.ts
│   │       │   ├── nvd-get-cve.tool.ts
│   │       │   ├── nvd-search-cpes.tool.ts
│   │       │   └── nvd-search-cves.tool.ts
│   │       ├── formatting/
│   │       │   ├── cpe-match.ts
│   │       │   ├── full-record.ts
│   │       │   └── ssvc.ts
│   │       ├── schemas/
│   │       │   ├── brief-cve.ts
│   │       │   └── full-cve.ts
│   │       ├── date-windows.ts
│   │       └── read-limit.ts
│   ├── services/
│   │   ├── nvd-cpe/
│   │   │   ├── nvd-cpe-service.ts
│   │   │   └── types.ts
│   │   ├── nvd-cve/
│   │   │   ├── dates.ts
│   │   │   ├── nvd-cve-service.ts
│   │   │   ├── types.ts
│   │   │   └── validate-cve-id.ts
│   │   ├── nvd-http/
│   │   │   ├── nvd-http-client.ts
│   │   │   └── parse-nvd-response.ts
│   │   ├── nvd-mirror/
│   │   │   ├── lifecycle.ts
│   │   │   ├── read.ts
│   │   │   └── sync.ts
│   │   └── nvd-source/
│   │       ├── nvd-source-service.ts
│   │       └── types.ts
│   ├── index.ts
│   └── mirror.ts
├── tests/
│   ├── config/
│   │   └── server-config.test.ts
│   ├── prompts/
│   ├── resources/
│   │   └── nvd-cve.resource.test.ts
│   ├── scripts/
│   │   └── clean-mcpb.test.ts
│   ├── services/
│   │   ├── nvd-cpe-service.test.ts
│   │   ├── nvd-cve-normalization.test.ts
│   │   ├── nvd-cve-service.test.ts
│   │   ├── nvd-http-client.test.ts
│   │   ├── nvd-mirror.test.ts
│   │   ├── nvd-response-validation.test.ts
│   │   └── nvd-source-service.test.ts
│   ├── support/
│   │   ├── at.ts
│   │   ├── cpu-linearity.ts
│   │   ├── nvd-affected-fixtures.ts
│   │   └── time-zone.ts
│   ├── tools/
│   │   ├── cpe-match.test.ts
│   │   ├── date-windows.test.ts
│   │   ├── full-record.test.ts
│   │   ├── nvd-audit-cpe.tool.test.ts
│   │   ├── nvd-get-cve-history.tool.test.ts
│   │   ├── nvd-get-cve.tool.test.ts
│   │   ├── nvd-search-cpes.tool.test.ts
│   │   ├── nvd-search-cves.tool.test.ts
│   │   ├── read-limit-policy.test.ts
│   │   └── read-limits.test.ts
│   ├── framework-contract.test.ts
│   └── security.test.ts
├── .dockerignore
├── .env.example
├── .gitattributes
├── .gitignore
├── .mcpbignore
├── AGENTS.md
├── biome.json
├── bun.lock
├── bunfig.toml
├── CHANGELOG.md
├── CITATION.cff
├── CLAUDE.md
├── devcheck.config.json
├── Dockerfile
├── LICENSE
├── manifest.json
├── mcp.json
├── package.json
├── plugin.json
├── README.md
├── server.json
├── tsconfig.build.json
├── tsconfig.json
├── tsconfig.scripts.json
└── vitest.config.ts
```

_Note: This tree excludes files and directories matched by .gitignore and default patterns._
