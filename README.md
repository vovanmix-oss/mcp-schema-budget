# mcp-schema-budget

Deterministic **Model Context Protocol (MCP) tool-schema cross-client compatibility validator**, **AST-level JSON Schema token compactor**, **`@standard-schema/spec` v1 adapter**, and **sticky PR context-token budget CI gate** with zero LLM calls.

Solves three production MCP problems in CI and build pipelines:
1. **Silent Client Schema Rejections:** Audits `tools/list` JSON Schemas simultaneously against `mcp-2026-core`, `anthropic-claude`, `anthropic-strict`, `openai-strict`, and `google-gemini` function-compiler constraints (catching cyclic `$ref`, unresolved pointers, root `oneOf`/`anyOf`, missing `items` on arrays, Gemini-incompatible `patternProperties`, and OpenAI/Anthropic strict-mode `additionalProperties: false` / `required` invariants).
2. **80k-Token Turn-1 Context Bloat (`optimizeToolSchemas`):** Deterministically compacts auto-generated Pydantic/Zod/JSON-Schema MCP tool payloads at the AST level — stripping `$schema`, `$id`, redundant `title`s, `examples`, false-valued flags, single-branch `allOf`/`anyOf`/`oneOf` wrappers, and single-use or unreferenced `$defs`, plus progressive `--target-tokens` description tightening — while verifying **zero new dialect errors** across `openai-strict`, `anthropic-strict`, and `google-gemini`.
3. **Sticky PR Token-Delta Diffs (`diffToolSchemaBudgets`):** Compares `base` vs `head` tool lists or `.mcp-budget.json` lockfiles and emits a ready-to-upsert sticky GitHub PR comment (`<!-- vovanmix-oss:mcp-schema-budget-diff -->`) with per-tool `+X / -Y` token deltas and growth gates.

## Installation

```bash
npm install -D mcp-schema-budget
```

## Programmatic Usage

```ts
import {
  checkSchemaBudget,
  defineAuditedMcpTool,
  diffToolSchemaBudgets,
  formatStickyPrDiffMarkdown,
  optimizeToolSchemas,
} from 'mcp-schema-budget';

const rawTools = [
  defineAuditedMcpTool({
    name: 'query_metrics',
    description: 'Use this tool to fetch time-series service metrics by lookback window.',
    inputSchema: {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      title: 'QueryMetricsInput',
      type: 'object',
      additionalProperties: false,
      required: ['service', 'windowMinutes'],
      $defs: {
        WindowSpec: {
          title: 'WindowSpec',
          type: 'number',
          description: 'Lookback window in minutes.',
          examples: [5, 15, 60],
        },
      },
      properties: {
        service: { title: 'Service', type: 'string', description: 'Canonical service slug.', deprecated: false },
        windowMinutes: { $ref: '#/$defs/WindowSpec' },
      },
    },
  }),
];

// 1. AST-level compaction without breaking strict dialect validity
const optimized = optimizeToolSchemas(rawTools, {
  targetDialects: ['mcp-2026-core', 'openai-strict', 'anthropic-strict', 'google-gemini'],
});
console.log(`Saved ${optimized.savedTokens} tokens (-${optimized.savedPercent}%)`);

// 2. Sticky PR token-delta diff between base and head tool lists
const prDiff = diffToolSchemaBudgets(rawTools, optimized.tools, { maxGrowthPercent: 10 });
console.log(formatStickyPrDiffMarkdown(prDiff));
```

## CLI & GitHub Action

```bash
# Compact bloated MCP tool schemas to fit a 3,000-token turn-1 budget
npx mcp-schema-budget optimize tools-list.json --target-tokens 3000 -o tools-optimized.json

# Generate a sticky PR Markdown diff between base and head tool schemas (or lockfiles)
npx mcp-schema-budget diff base-tools.json head-tools.json --max-growth-pct 10 -o pr-comment.md

# Snapshot baseline token lockfile & run CI regression + cross-client dialect check
npx mcp-schema-budget snapshot tools-optimized.json -o .mcp-budget.json
npx mcp-schema-budget check tools-optimized.json --baseline .mcp-budget.json --max-total 3000
```

```yaml
- uses: vovanmix-oss/mcp-schema-budget@v1
  with:
    tools-file: artifacts/tools-list.json
    baseline: .mcp-budget.json
    max-total: '4000'
    max-growth-pct: '10'
```

## Real-World 24-Tool MCP Server Benchmark (`npm run verify:real`)

Audit a 24-tool GitHub-style MCP server simultaneously against `mcp-2026-core`, `anthropic-claude`, `openai-strict`, and `google-gemini` function compilers plus `.mcp-budget.json` lockfile gating in one command:

```bash
npm run build && npm run verify:real
```

## Ecosystem (`vovanmix-oss`)

- [`ci-report-kit`](https://github.com/vovanmix-oss/ci-report-kit) — Zero-dep OASIS SARIF 2.1.0 & JUnit XML engine
- [`har-kit`](https://github.com/vovanmix-oss/har-kit) — Zero-dep HAR 1.2 validator & deterministic secret/OPSEC redactor
- [`mcp-session-map`](https://github.com/vovanmix-oss/mcp-session-map) — Multi-node Streamable HTTP session affinity, constant-time credential guard & in-flight cancellation store
- [`agent-config-guard`](https://github.com/vovanmix-oss/agent-config-guard) — Static security & OPSEC scanner for `.claude/`, `.codex/`, `.cursor/`, `AGENTS.md`, and `.mcp.json`
- [`vitest-mcp-conformance`](https://github.com/vovanmix-oss/vitest-mcp-conformance) — Dual-revision (`2025-11-25` & `2026-07-28`) MCP protocol & RFC 7009 OAuth revocation conformance runner

## License

MIT
