import { fnv1a64Hex, SarifBuilder, sarifToJUnit, type JUnitTestSuites, type SarifLog } from 'ci-report-kit';
import { DEFAULT_DIALECTS, validateToolDialects } from './dialects.js';
import { canonicalJsonStringify, measureToolTokens } from './tokenizer.js';
import type {
  BudgetAuditReport,
  BudgetLockfile,
  BudgetPolicy,
  McpToolDefinition,
  ToolBudgetDelta,
} from './types.js';

/**
 * Extracts normalized `McpToolDefinition[]` from:
 * - `{ tools: [...] }` (`tools/list` JSON-RPC response or result object)
 * - `{ result: { tools: [...] } }` (full JSON-RPC 2.0 envelope)
 * - `McpToolDefinition[]` array directly
 */
export function extractToolsFromPayload(payload: unknown): McpToolDefinition[] {
  let rawList: unknown;
  if (Array.isArray(payload)) {
    rawList = payload;
  } else if (isObj(payload)) {
    if (Array.isArray(payload['tools'])) {
      rawList = payload['tools'];
    } else if (isObj(payload['result']) && Array.isArray(payload['result']['tools'])) {
      rawList = payload['result']['tools'];
    }
  }

  if (!Array.isArray(rawList)) {
    throw new Error('Expected an MCP tools array, { tools: [...] }, or JSON-RPC { result: { tools: [...] } }');
  }

  return rawList.map((entry, idx) => {
    if (!isObj(entry) || typeof entry['name'] !== 'string') {
      throw new Error(`Invalid MCP tool entry at index ${idx}: missing string "name"`);
    }
    const rawInputSchema = entry['inputSchema'] !== undefined ? entry['inputSchema'] : entry['parameters'];
    const inputSchema = rawInputSchema as Record<string, unknown>;

    return {
      name: entry['name'],
      ...(typeof entry['description'] === 'string' ? { description: entry['description'] } : {}),
      inputSchema,
      ...(isObj(entry['outputSchema']) ? { outputSchema: entry['outputSchema'] } : {}),
      ...(isObj(entry['annotations']) ? { annotations: entry['annotations'] } : {}),
    };
  });
}

export function createBudgetLockfile(tools: readonly McpToolDefinition[]): BudgetLockfile {
  const sorted = [...tools].sort((a, b) => a.name.localeCompare(b.name));
  const entries: BudgetLockfile['tools'] = Object.create(null) as BudgetLockfile['tools'];
  let totalTokens = 0;

  for (const tool of sorted) {
    let measured;
    let schemaHash: string;
    try {
      measured = measureToolTokens(tool);
      schemaHash = fnv1a64Hex(
        canonicalJsonStringify({
          d: tool.description ?? '',
          i: tool.inputSchema,
          o: tool.outputSchema ?? null,
        }),
      );
    } catch (err) {
      if (err instanceof TypeError) {
        measured = {
          name: tool.name,
          nameTokens: 1,
          descriptionTokens: 0,
          inputSchemaTokens: 0,
          outputSchemaTokens: 0,
          framingOverheadTokens: 12,
          totalTokens: 13,
          propertyCount: 0,
          maxDepth: 0,
        };
        schemaHash = 'circular-schema-error';
      } else {
        throw err;
      }
    }
    totalTokens += measured.totalTokens;
    entries[tool.name] = {
      totalTokens: measured.totalTokens,
      inputSchemaTokens: measured.inputSchemaTokens,
      descriptionTokens: measured.descriptionTokens,
      propertyCount: measured.propertyCount,
      maxDepth: measured.maxDepth,
      schemaHash,
    };
  }

  return {
    version: 1,
    totalTokens,
    toolCount: sorted.length,
    tools: entries,
  };
}

export function validateBudgetLockfile(raw: unknown): BudgetLockfile {
  if (
    !isObj(raw) ||
    raw['version'] !== 1 ||
    typeof raw['totalTokens'] !== 'number' ||
    !Number.isFinite(raw['totalTokens']) ||
    typeof raw['toolCount'] !== 'number' ||
    !Number.isFinite(raw['toolCount']) ||
    !isObj(raw['tools'])
  ) {
    throw new Error('Invalid .mcp-budget.json baseline lockfile: expected { version: 1, totalTokens, toolCount, tools }');
  }
  for (const [name, entry] of Object.entries(raw['tools'])) {
    if (
      !isObj(entry) ||
      typeof entry['totalTokens'] !== 'number' ||
      !Number.isFinite(entry['totalTokens']) ||
      typeof entry['schemaHash'] !== 'string'
    ) {
      throw new Error(`Invalid .mcp-budget.json entry for tool "${name}"`);
    }
  }
  return raw as unknown as BudgetLockfile;
}

export function diffBudgetLockfile(
  baseline: BudgetLockfile,
  current: BudgetLockfile,
): NonNullable<BudgetAuditReport['diff']> {
  validateBudgetLockfile(baseline);
  validateBudgetLockfile(current);
  const allNames = Array.from(new Set([...Object.keys(baseline.tools), ...Object.keys(current.tools)])).sort();
  const entries: ToolBudgetDelta[] = [];

  for (const name of allNames) {
    const prev = Object.hasOwn(baseline.tools, name) ? baseline.tools[name] : undefined;
    const next = Object.hasOwn(current.tools, name) ? current.tools[name] : undefined;
    if (!prev && next) {
      entries.push({
        name,
        status: 'added',
        beforeTokens: 0,
        afterTokens: next.totalTokens,
        deltaTokens: next.totalTokens,
        deltaPercent: null,
      });
    } else if (prev && !next) {
      entries.push({
        name,
        status: 'removed',
        beforeTokens: prev.totalTokens,
        afterTokens: 0,
        deltaTokens: -prev.totalTokens,
        deltaPercent: -100,
      });
    } else if (prev && next) {
      const delta = next.totalTokens - prev.totalTokens;
      const pct = prev.totalTokens > 0 ? Number(((delta / prev.totalTokens) * 100).toFixed(2)) : null;
      entries.push({
        name,
        status: delta === 0 && prev.schemaHash === next.schemaHash ? 'unchanged' : 'modified',
        beforeTokens: prev.totalTokens,
        afterTokens: next.totalTokens,
        deltaTokens: delta,
        deltaPercent: pct,
      });
    }
  }

  const deltaTotal = current.totalTokens - baseline.totalTokens;
  const deltaPct =
    baseline.totalTokens > 0 ? Number(((deltaTotal / baseline.totalTokens) * 100).toFixed(2)) : null;

  return {
    beforeTotalTokens: baseline.totalTokens,
    afterTotalTokens: current.totalTokens,
    deltaTokens: deltaTotal,
    deltaPercent: deltaPct,
    entries,
  };
}

/**
 * Runs deterministic dialect checks, token-footprint measurements, and optional
 * baseline lockfile regression checks across an MCP server's tool definitions.
 */
export function checkSchemaBudget(
  tools: readonly McpToolDefinition[],
  policy: BudgetPolicy = {},
  baseline?: BudgetLockfile,
): BudgetAuditReport {
  const dialects = policy.targetDialects ?? DEFAULT_DIALECTS;
  const requireDescriptions = policy.requireDescriptions ?? true;

  const dialectIssues = tools.flatMap((t) => validateToolDialects(t, dialects, requireDescriptions));
  const measuredTools = tools.map((t) => {
    try {
      return measureToolTokens(t);
    } catch (err) {
      if (err instanceof TypeError) {
        if (!dialectIssues.some((d) => d.toolName === t.name && d.ruleId === 'MSB104')) {
          dialectIssues.push({
            ruleId: 'MSB104',
            dialect: 'mcp-2026-core',
            severity: 'error',
            toolName: t.name,
            schemaPath: '/inputSchema',
            message: err.message,
          });
        }
        return {
          name: t.name,
          nameTokens: 1,
          descriptionTokens: 0,
          inputSchemaTokens: 0,
          outputSchemaTokens: 0,
          framingOverheadTokens: 12,
          totalTokens: 13,
          propertyCount: 0,
          maxDepth: 0,
        };
      }
      throw err;
    }
  });
  const totalTokens = measuredTools.reduce((acc, t) => acc + t.totalTokens, 0);
  const budgetViolations: BudgetAuditReport['budgetViolations'] = [];

  const seenNames = new Set<string>();
  for (const t of tools) {
    if (seenNames.has(t.name)) {
      budgetViolations.push({
        ruleId: 'MSB500',
        severity: 'error',
        toolName: t.name,
        message: `Duplicate MCP tool name "${t.name}" in tools/list`,
      });
    }
    seenNames.add(t.name);
  }

  if (policy.maxToolCount !== undefined && tools.length > policy.maxToolCount) {
    budgetViolations.push({
      ruleId: 'MSB501',
      severity: 'error',
      message: `Tool count ${tools.length} exceeds maxToolCount budget of ${policy.maxToolCount}`,
    });
  }

  if (policy.maxTotalTokens !== undefined && totalTokens > policy.maxTotalTokens) {
    budgetViolations.push({
      ruleId: 'MSB502',
      severity: 'error',
      message: `Total server schema footprint (${totalTokens} tokens) exceeds maxTotalTokens budget (${policy.maxTotalTokens} tokens)`,
    });
  }

  for (const m of measuredTools) {
    if (policy.maxToolTokens !== undefined && m.totalTokens > policy.maxToolTokens) {
      budgetViolations.push({
        ruleId: 'MSB503',
        severity: 'error',
        toolName: m.name,
        message: `Tool "${m.name}" (${m.totalTokens} tokens) exceeds maxToolTokens budget (${policy.maxToolTokens} tokens)`,
      });
    }
    if (policy.maxSchemaDepth !== undefined && m.maxDepth > policy.maxSchemaDepth) {
      budgetViolations.push({
        ruleId: 'MSB504',
        severity: 'warning',
        toolName: m.name,
        message: `Tool "${m.name}" schema depth (${m.maxDepth}) exceeds maxSchemaDepth (${policy.maxSchemaDepth})`,
      });
    }
  }

  let diff: BudgetAuditReport['diff'];
  if (baseline) {
    const currentLock = createBudgetLockfile(tools);
    diff = diffBudgetLockfile(baseline, currentLock);
    if (policy.maxGrowthTokens !== undefined && diff.deltaTokens > policy.maxGrowthTokens) {
      budgetViolations.push({
        ruleId: 'MSB505',
        severity: 'error',
        message: `Schema token growth (+${diff.deltaTokens} tokens) exceeds maxGrowthTokens (+${policy.maxGrowthTokens})`,
      });
    }
    if (
      policy.maxGrowthPercent !== undefined &&
      diff.deltaPercent !== null &&
      diff.deltaPercent > policy.maxGrowthPercent
    ) {
      budgetViolations.push({
        ruleId: 'MSB506',
        severity: 'error',
        message: `Schema token growth (+${diff.deltaPercent}%) exceeds maxGrowthPercent (+${policy.maxGrowthPercent}%)`,
      });
    }
  }

  const hasErrorDialect = dialectIssues.some((d) => d.severity === 'error');
  const hasErrorBudget = budgetViolations.some((b) => b.severity === 'error');

  return {
    passed: !hasErrorDialect && !hasErrorBudget,
    totalTokens,
    toolCount: tools.length,
    tools: measuredTools,
    dialectIssues,
    budgetViolations,
    ...(diff ? { diff } : {}),
  };
}

export function formatMarkdownPrReport(report: BudgetAuditReport): string {
  const statusBadge = report.passed ? 'PASSED' : 'FAILED';
  const lines: string[] = [
    `## MCP Schema & Token Budget Report — ${statusBadge}`,
    '',
    `- **Tools audited:** ${report.toolCount}`,
    `- **Total context footprint:** ${report.totalTokens} tokens`,
  ];

  if (report.diff) {
    const sign = report.diff.deltaTokens >= 0 ? '+' : '';
    const pctStr =
      report.diff.deltaPercent !== null ? ` (${sign}${report.diff.deltaPercent}%)` : '';
    lines.push(
      `- **Delta vs baseline:** ${sign}${report.diff.deltaTokens} tokens${pctStr} (was ${report.diff.beforeTotalTokens} tokens)`,
    );
  }

  lines.push('', '| Tool | Total Tokens | Schema Tokens | Description Tokens | Properties | Max Depth |');
  lines.push('|---|---:|---:|---:|---:|---:|');
  for (const t of [...report.tools].sort((a, b) => b.totalTokens - a.totalTokens)) {
    lines.push(
      `| \`${t.name}\` | ${t.totalTokens} | ${t.inputSchemaTokens + t.outputSchemaTokens} | ${t.descriptionTokens} | ${t.propertyCount} | ${t.maxDepth} |`,
    );
  }

  if (report.budgetViolations.length > 0 || report.dialectIssues.length > 0) {
    lines.push('', '### Findings');
    for (const b of report.budgetViolations) {
      lines.push(`- **[${b.severity.toUpperCase()}] \`${b.ruleId}\`**: ${b.message}`);
    }
    for (const d of report.dialectIssues) {
      lines.push(
        `- **[${d.severity.toUpperCase()}] \`${d.ruleId}\` (${d.dialect})** on \`${d.toolName}\` (\`${d.schemaPath}\`): ${d.message}`,
      );
    }
  }

  return lines.join('\n') + '\n';
}

export function budgetReportToSarif(report: BudgetAuditReport, sourceFile = 'mcp-tools.json'): SarifLog {
  const builder = new SarifBuilder({
    toolName: 'mcp-schema-budget',
    toolVersion: '0.1.2',
    informationUri: 'https://github.com/vovanmix-oss/mcp-schema-budget',
  });

  for (const b of report.budgetViolations) {
    builder.addRule({
      id: b.ruleId,
      shortDescription: { text: 'MCP schema token budget violation' },
      defaultConfiguration: { level: b.severity },
    });
    builder.addFinding({
      ruleId: b.ruleId,
      level: b.severity,
      message: b.message,
      file: sourceFile,
      startLine: 1,
      lineContentForFingerprint: `${b.ruleId}:${b.toolName ?? 'server'}`,
    });
  }

  for (const d of report.dialectIssues) {
    builder.addRule({
      id: d.ruleId,
      shortDescription: { text: `Cross-client MCP schema dialect check (${d.dialect})` },
      defaultConfiguration: { level: d.severity },
    });
    builder.addFinding({
      ruleId: d.ruleId,
      level: d.severity,
      message: `[${d.dialect}] ${d.toolName} (${d.schemaPath}): ${d.message}`,
      file: sourceFile,
      startLine: 1,
      lineContentForFingerprint: `${d.ruleId}:${d.dialect}:${d.toolName}:${d.schemaPath}`,
    });
  }

  return builder.build();
}

export function budgetReportToJUnit(report: BudgetAuditReport, sourceFile = 'mcp-tools.json'): JUnitTestSuites {
  return sarifToJUnit(budgetReportToSarif(report, sourceFile), { failOnLevel: 'error' });
}

function isObj(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}
