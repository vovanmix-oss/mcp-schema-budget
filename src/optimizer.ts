import {
  createBudgetLockfile,
  diffBudgetLockfile,
  extractToolsFromPayload,
  validateBudgetLockfile,
} from './budget.js';
import { DEFAULT_DIALECTS, validateToolDialects } from './dialects.js';
import { canonicalJsonStringify, measureToolTokens } from './tokenizer.js';
import type {
  BudgetLockfile,
  ClientDialect,
  DialectIssue,
  McpToolDefinition,
  ToolBudgetDelta,
} from './types.js';

export interface SchemaOptimizeOptions {
  /** Optional target ceiling for total prompt tokens across all tools. */
  targetTotalTokens?: number;
  /** Optional maximum character length per tool/property description. */
  maxDescriptionChars?: number;
  /** Strip `default` value annotations from property schemas (default `false`). */
  stripDefaults?: boolean;
  /** Strip `outputSchema` declarations when clients only consume `inputSchema` (default `false`). */
  stripOutputSchemas?: boolean;
  /** Dialects audited before/after optimization to guarantee zero newly introduced dialect errors. */
  targetDialects?: readonly ClientDialect[];
}

export interface ToolOptimizationSummary {
  name: string;
  beforeTokens: number;
  afterTokens: number;
  savedTokens: number;
  actions: string[];
}

export interface SchemaOptimizationReport {
  tools: McpToolDefinition[];
  beforeTotalTokens: number;
  afterTotalTokens: number;
  savedTokens: number;
  savedPercent: number;
  targetTotalTokens?: number;
  targetTokensMet: boolean;
  dialectErrorsBefore: number;
  dialectErrorsAfter: number;
  perTool: ToolOptimizationSummary[];
}

export interface SchemaBudgetDiffOptions {
  maxGrowthTokens?: number;
  maxGrowthPercent?: number;
  maxTotalTokens?: number;
  targetDialects?: readonly ClientDialect[];
}

export interface SchemaBudgetDiffReport {
  passed: boolean;
  beforeTotalTokens: number;
  afterTotalTokens: number;
  deltaTokens: number;
  deltaPercent: number | null;
  beforeToolCount: number;
  afterToolCount: number;
  addedCount: number;
  removedCount: number;
  modifiedCount: number;
  unchangedCount: number;
  entries: ToolBudgetDelta[];
  dialectErrors: DialectIssue[];
  violations: string[];
}

const PURE_METADATA_KEYS = new Set([
  '$schema',
  '$id',
  '$comment',
  'examples',
  'example',
  'externalDocs',
]);

const FALSE_DEFAULT_ANNOTATION_KEYS = new Set([
  'deprecated',
  'readOnly',
  'writeOnly',
  'nullable',
]);

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function deepCloneJson<T>(val: T): T {
  return JSON.parse(JSON.stringify(val)) as T;
}

function cleanDescriptionText(raw: string, maxChars?: number): string {
  let text = raw
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/^\s*#+\s*/gm, '')
    .replace(/\s+/g, ' ')
    .trim();

  text = text
    .replace(/^(?:Use this (?:tool|parameter|field|property) to|This (?:tool|parameter|field|property) (?:is used to|allows you to|will))\s+/i, '')
    .trim();
  if (text.length > 0 && /^[a-z]/.test(text)) {
    text = text[0]!.toUpperCase() + text.slice(1);
  }

  if (maxChars !== undefined && maxChars > 0 && text.length > maxChars) {
    return truncateAtBoundary(text, maxChars);
  }
  return text;
}

function truncateAtBoundary(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  const firstSentenceEnd = text.search(/[.!?](?:\s|$)/);
  if (firstSentenceEnd >= 8 && firstSentenceEnd + 1 <= maxChars) {
    return text.slice(0, firstSentenceEnd + 1).trim();
  }
  const slice = text.slice(0, maxChars);
  const lastSpace = slice.lastIndexOf(' ');
  const cut = lastSpace >= Math.floor(maxChars * 0.6) ? slice.slice(0, lastSpace) : slice;
  return cut.replace(/[,;:\s]+$/, '').trim();
}

function countLocalRefUsages(root: Record<string, unknown>): Map<string, number> {
  const counts = new Map<string, number>();
  const walk = (node: unknown): void => {
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    if (!isPlainObject(node)) return;
    if (typeof node['$ref'] === 'string') {
      const ref = node['$ref'];
      counts.set(ref, (counts.get(ref) ?? 0) + 1);
    }
    for (const val of Object.values(node)) {
      walk(val);
    }
  };
  walk(root);
  return counts;
}

function containsSelfOrNestedRef(node: unknown, targetRef: string): boolean {
  if (Array.isArray(node)) {
    return node.some((item) => containsSelfOrNestedRef(item, targetRef));
  }
  if (!isPlainObject(node)) return false;
  if (node['$ref'] === targetRef) return true;
  return Object.values(node).some((v) => containsSelfOrNestedRef(v, targetRef));
}

function compactSchemaAst(
  rootInput: Record<string, unknown>,
  options: { maxDescriptionChars?: number; stripDefaults: boolean },
  actions: Set<string>,
): Record<string, unknown> {
  const root = deepCloneJson(rootInput);

  const defMaps: Array<{ bucketKey: '$defs' | 'definitions'; prefix: string; map: Record<string, unknown> }> = [];
  if (isPlainObject(root['$defs'])) {
    defMaps.push({ bucketKey: '$defs', prefix: '#/$defs/', map: root['$defs'] });
  }
  if (isPlainObject(root['definitions'])) {
    defMaps.push({ bucketKey: 'definitions', prefix: '#/definitions/', map: root['definitions'] });
  }

  const refCounts = countLocalRefUsages(root);
  const inlineableDefs = new Map<string, Record<string, unknown>>();
  for (const { prefix, map } of defMaps) {
    for (const [defName, defSchema] of Object.entries(map)) {
      const pointer = `${prefix}${defName.replace(/~/g, '~0').replace(/\//g, '~1')}`;
      const uses = refCounts.get(pointer) ?? 0;
      if (uses === 1 && isPlainObject(defSchema) && !containsSelfOrNestedRef(defSchema, pointer)) {
        inlineableDefs.set(pointer, defSchema);
      }
    }
  }

  const isStrippedKey = (k: string, v: unknown): boolean =>
    v === undefined ||
    PURE_METADATA_KEYS.has(k) ||
    k.startsWith('x-') ||
    (k === 'title' && typeof v === 'string') ||
    (FALSE_DEFAULT_ANNOTATION_KEYS.has(k) && v === false) ||
    (k === 'default' && options.stripDefaults);

  const transformNode = (node: Record<string, unknown>, isRoot: boolean): Record<string, unknown> => {
    if (typeof node['$ref'] === 'string' && inlineableDefs.has(node['$ref'])) {
      const target = deepCloneJson(inlineableDefs.get(node['$ref'])!);
      if (typeof node['description'] === 'string' && node['description'].trim() && !target['description']) {
        target['description'] = node['description'];
      }
      actions.add('inline-single-use-$defs');
      return transformNode(target, isRoot);
    }

    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(node)) {
      if (val === undefined) continue;

      if (PURE_METADATA_KEYS.has(key) || key.startsWith('x-')) {
        actions.add('strip-metadata-annotations');
        continue;
      }
      if (key === 'title' && typeof val === 'string') {
        actions.add('strip-redundant-titles');
        continue;
      }
      if (FALSE_DEFAULT_ANNOTATION_KEYS.has(key) && val === false) {
        actions.add('strip-false-flags');
        continue;
      }
      if (key === 'default' && options.stripDefaults) {
        actions.add('strip-defaults');
        continue;
      }

      if (key === 'description' && typeof val === 'string') {
        const cleaned = cleanDescriptionText(val, options.maxDescriptionChars);
        if (cleaned.length === 0) {
          actions.add('strip-empty-descriptions');
          continue;
        }
        if (cleaned !== val) {
          actions.add('compact-descriptions');
        }
        out[key] = cleaned;
        continue;
      }

      if (key === 'required' && Array.isArray(val)) {
        const deduped = Array.from(new Set(val.filter((x): x is string => typeof x === 'string')));
        if (deduped.length === 0) {
          actions.add('strip-empty-required');
          continue;
        }
        if (deduped.length !== val.length) {
          actions.add('dedupe-required');
        }
        out[key] = deduped;
        continue;
      }

      if ((key === 'properties' || key === 'patternProperties' || key === 'dependentSchemas') && isPlainObject(val)) {
        const nextMap: Record<string, unknown> = {};
        for (const [pKey, pVal] of Object.entries(val)) {
          nextMap[pKey] = isPlainObject(pVal) ? transformNode(pVal, false) : pVal;
        }
        out[key] = nextMap;
        continue;
      }

      if ((key === '$defs' || key === 'definitions') && isPlainObject(val)) {
        out[key] = val;
        continue;
      }

      if ((key === 'anyOf' || key === 'oneOf' || key === 'allOf') && Array.isArray(val)) {
        const nextBranches = val.map((b) => (isPlainObject(b) ? transformNode(b, false) : b));
        const seenCanon = new Set<string>();
        const uniqueBranches: unknown[] = [];
        for (const b of nextBranches) {
          const canon = canonicalJsonStringify(b);
          if (!seenCanon.has(canon)) {
            seenCanon.add(canon);
            uniqueBranches.push(b);
          } else {
            actions.add('dedupe-union-branches');
          }
        }
        const remainingSemanticSiblings = Object.keys(node).filter(
          (k) => k !== key && k !== 'description' && !isStrippedKey(k, node[k]),
        );
        if (uniqueBranches.length === 1 && isPlainObject(uniqueBranches[0]) && remainingSemanticSiblings.length === 0) {
          const unwrapped = { ...(uniqueBranches[0] as Record<string, unknown>) };
          if (typeof node['description'] === 'string' && node['description'].trim() && !unwrapped['description']) {
            const cleanedDesc = cleanDescriptionText(node['description'], options.maxDescriptionChars);
            if (cleanedDesc) unwrapped['description'] = cleanedDesc;
          }
          actions.add(`unwrap-single-${key}`);
          return unwrapped;
        }
        out[key] = uniqueBranches;
        continue;
      }

      if (key === 'items') {
        if (isPlainObject(val)) {
          out[key] = transformNode(val, false);
        } else if (Array.isArray(val)) {
          out[key] = val.map((item) => (isPlainObject(item) ? transformNode(item, false) : item));
        } else {
          out[key] = val;
        }
        continue;
      }

      if (key === 'prefixItems' && Array.isArray(val)) {
        out[key] = val.map((item) => (isPlainObject(item) ? transformNode(item, false) : item));
        continue;
      }

      if (isPlainObject(val)) {
        out[key] = transformNode(val, false);
      } else {
        out[key] = val;
      }
    }

    return out;
  };

  const transformedRoot = transformNode(root, true);

  for (const bucketKey of ['$defs', 'definitions'] as const) {
    if (isPlainObject(transformedRoot[bucketKey])) {
      const prefix = bucketKey === '$defs' ? '#/$defs/' : '#/definitions/';
      const rawDefs = transformedRoot[bucketKey] as Record<string, unknown>;
      const cleanedDefs: Record<string, unknown> = {};
      for (const [dName, dVal] of Object.entries(rawDefs)) {
        cleanedDefs[dName] = isPlainObject(dVal) ? transformNode(dVal, false) : dVal;
      }
      const remainingRefs = countLocalRefUsages({ ...transformedRoot, [bucketKey]: cleanedDefs });
      const keptDefs: Record<string, unknown> = {};
      for (const [dName, dVal] of Object.entries(cleanedDefs)) {
        const pointer = `${prefix}${dName.replace(/~/g, '~0').replace(/\//g, '~1')}`;
        if ((remainingRefs.get(pointer) ?? 0) > 0) {
          keptDefs[dName] = dVal;
        } else {
          actions.add('prune-unused-$defs');
        }
      }
      if (Object.keys(keptDefs).length === 0) {
        delete transformedRoot[bucketKey];
        actions.add('prune-unused-$defs');
      } else {
        transformedRoot[bucketKey] = keptDefs;
      }
    }
  }

  return transformedRoot;
}

function tightenDescriptionsInPlace(tool: McpToolDefinition, capChars: number): void {
  if (typeof tool.description === 'string' && tool.description.length > capChars) {
    tool.description = truncateAtBoundary(tool.description, capChars);
  }
  const walk = (node: unknown): void => {
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    if (!isPlainObject(node)) return;
    if (typeof node['description'] === 'string' && node['description'].length > capChars) {
      node['description'] = truncateAtBoundary(node['description'], capChars);
    }
    for (const val of Object.values(node)) {
      walk(val);
    }
  };
  walk(tool.inputSchema);
  if (tool.outputSchema) walk(tool.outputSchema);
}

export function optimizeToolSchemas(
  tools: readonly McpToolDefinition[],
  options: SchemaOptimizeOptions = {},
): SchemaOptimizationReport {
  const dialects = options.targetDialects ?? DEFAULT_DIALECTS;
  const stripDefaults = options.stripDefaults ?? false;
  const stripOutputSchemas = options.stripOutputSchemas ?? false;

  const beforeBreakdowns = tools.map((t) => measureToolTokens(t));
  const beforeTotalTokens = beforeBreakdowns.reduce((s, b) => s + b.totalTokens, 0);
  const dialectErrorsBefore = tools
    .flatMap((t) => validateToolDialects(t, dialects, false))
    .filter((d) => d.severity === 'error').length;

  const actionSets: Array<Set<string>> = [];
  const optimizedTools: McpToolDefinition[] = tools.map((orig) => {
    const actions = new Set<string>();
    actionSets.push(actions);
    const cloned = deepCloneJson(orig);

    if (typeof cloned.description === 'string') {
      const cleaned = cleanDescriptionText(cloned.description, options.maxDescriptionChars);
      if (cleaned !== cloned.description) {
        actions.add('compact-tool-description');
      }
      if (cleaned.length > 0) {
        cloned.description = cleaned;
      } else {
        delete cloned.description;
      }
    }

    if (isPlainObject(cloned.inputSchema)) {
      cloned.inputSchema = compactSchemaAst(
        cloned.inputSchema,
        { maxDescriptionChars: options.maxDescriptionChars, stripDefaults },
        actions,
      );
    }

    if (cloned.outputSchema) {
      if (stripOutputSchemas) {
        delete cloned.outputSchema;
        actions.add('strip-output-schema');
      } else if (isPlainObject(cloned.outputSchema)) {
        cloned.outputSchema = compactSchemaAst(
          cloned.outputSchema,
          { maxDescriptionChars: options.maxDescriptionChars, stripDefaults },
          actions,
        );
      }
    }

    const origErrs = validateToolDialects(orig, dialects, false).filter((d) => d.severity === 'error').length;
    const nextErrs = validateToolDialects(cloned, dialects, false).filter((d) => d.severity === 'error').length;
    if (nextErrs > origErrs) {
      actions.clear();
      return deepCloneJson(orig);
    }
    return cloned;
  });

  if (options.targetTotalTokens !== undefined) {
    const caps = [140, 96, 64, 40, 24];
    for (const cap of caps) {
      const currentTotal = optimizedTools.reduce((s, t) => s + measureToolTokens(t).totalTokens, 0);
      if (currentTotal <= options.targetTotalTokens) break;
      for (let i = 0; i < optimizedTools.length; i++) {
        tightenDescriptionsInPlace(optimizedTools[i]!, cap);
        actionSets[i]!.add('target-budget-description-tightening');
      }
    }
  }

  const afterBreakdowns = optimizedTools.map((t) => measureToolTokens(t));
  const afterTotalTokens = afterBreakdowns.reduce((s, b) => s + b.totalTokens, 0);
  const savedTokens = Math.max(0, beforeTotalTokens - afterTotalTokens);
  const savedPercent =
    beforeTotalTokens > 0 ? Number(((savedTokens / beforeTotalTokens) * 100).toFixed(2)) : 0;
  const dialectErrorsAfter = optimizedTools
    .flatMap((t) => validateToolDialects(t, dialects, false))
    .filter((d) => d.severity === 'error').length;

  const perTool: ToolOptimizationSummary[] = optimizedTools.map((t, idx) => {
    const before = beforeBreakdowns[idx]!.totalTokens;
    const after = afterBreakdowns[idx]!.totalTokens;
    return {
      name: t.name,
      beforeTokens: before,
      afterTokens: after,
      savedTokens: Math.max(0, before - after),
      actions: Array.from(actionSets[idx]!).sort(),
    };
  });

  return {
    tools: optimizedTools,
    beforeTotalTokens,
    afterTotalTokens,
    savedTokens,
    savedPercent,
    ...(options.targetTotalTokens !== undefined ? { targetTotalTokens: options.targetTotalTokens } : {}),
    targetTokensMet:
      options.targetTotalTokens === undefined ? true : afterTotalTokens <= options.targetTotalTokens,
    dialectErrorsBefore,
    dialectErrorsAfter,
    perTool,
  };
}

function coerceToLockfileAndTools(
  input: unknown,
): { lockfile: BudgetLockfile; tools?: McpToolDefinition[] } {
  if (isPlainObject(input) && input['version'] === 1 && isPlainObject(input['tools'])) {
    return { lockfile: validateBudgetLockfile(input) };
  }
  const tools = extractToolsFromPayload(input);
  return { lockfile: createBudgetLockfile(tools), tools };
}

export function diffToolSchemaBudgets(
  baseInput: unknown,
  headInput: unknown,
  options: SchemaBudgetDiffOptions = {},
): SchemaBudgetDiffReport {
  const base = coerceToLockfileAndTools(baseInput);
  const head = coerceToLockfileAndTools(headInput);
  const diff = diffBudgetLockfile(base.lockfile, head.lockfile);

  const dialects = options.targetDialects ?? DEFAULT_DIALECTS;
  const dialectErrors = head.tools
    ? head.tools.flatMap((t) => validateToolDialects(t, dialects, false)).filter((d) => d.severity === 'error')
    : [];

  const violations: string[] = [];
  if (options.maxTotalTokens !== undefined && diff.afterTotalTokens > options.maxTotalTokens) {
    violations.push(
      `Head total schema footprint (${diff.afterTotalTokens} tokens) exceeds maxTotalTokens (${options.maxTotalTokens}).`,
    );
  }
  if (options.maxGrowthTokens !== undefined && diff.deltaTokens > options.maxGrowthTokens) {
    violations.push(
      `Schema token growth (+${diff.deltaTokens} tokens) exceeds maxGrowthTokens (+${options.maxGrowthTokens}).`,
    );
  }
  if (
    options.maxGrowthPercent !== undefined &&
    diff.deltaPercent !== null &&
    diff.deltaPercent > options.maxGrowthPercent
  ) {
    violations.push(
      `Schema token growth (+${diff.deltaPercent}%) exceeds maxGrowthPercent (+${options.maxGrowthPercent}%).`,
    );
  }
  if (dialectErrors.length > 0) {
    violations.push(`Head schemas contain ${dialectErrors.length} cross-client dialect error(s).`);
  }

  let addedCount = 0;
  let removedCount = 0;
  let modifiedCount = 0;
  let unchangedCount = 0;
  for (const e of diff.entries) {
    if (e.status === 'added') addedCount++;
    else if (e.status === 'removed') removedCount++;
    else if (e.status === 'modified') modifiedCount++;
    else unchangedCount++;
  }

  return {
    passed: violations.length === 0,
    beforeTotalTokens: diff.beforeTotalTokens,
    afterTotalTokens: diff.afterTotalTokens,
    deltaTokens: diff.deltaTokens,
    deltaPercent: diff.deltaPercent,
    beforeToolCount: base.lockfile.toolCount,
    afterToolCount: head.lockfile.toolCount,
    addedCount,
    removedCount,
    modifiedCount,
    unchangedCount,
    entries: diff.entries,
    dialectErrors,
    violations,
  };
}

function escapeMdCell(raw: string): string {
  return raw
    .replace(/\r?\n/g, ' ')
    .replace(/\|/g, '\\|')
    .replace(/`/g, "'");
}

export function formatStickyPrDiffMarkdown(report: SchemaBudgetDiffReport): string {
  const sign = report.deltaTokens > 0 ? '+' : '';
  const pct = report.deltaPercent !== null ? ` (${sign}${report.deltaPercent}%)` : '';
  const badge = report.passed ? 'PASSED' : 'FAILED';
  const lines: string[] = [
    '<!-- vovanmix-oss:mcp-schema-budget-diff -->',
    `## MCP Schema Token Delta — ${badge}`,
    '',
    `- **Context footprint:** ${report.beforeTotalTokens} -> **${report.afterTotalTokens} tokens** (**${sign}${report.deltaTokens} tokens**${pct})`,
    `- **Tools:** ${report.beforeToolCount} -> ${report.afterToolCount} (+${report.addedCount} added, ~${report.modifiedCount} modified, -${report.removedCount} removed, =${report.unchangedCount} unchanged)`,
  ];

  const changed = [...report.entries]
    .filter((e) => e.status !== 'unchanged')
    .sort((a, b) => Math.abs(b.deltaTokens) - Math.abs(a.deltaTokens));

  if (changed.length > 0) {
    lines.push('', '| Tool | Status | Before | After | Delta |');
    lines.push('|---|---|---:|---:|---:|');
    for (const e of changed) {
      const dSign = e.deltaTokens > 0 ? '+' : '';
      const dPct = e.deltaPercent !== null ? ` (${dSign}${e.deltaPercent}%)` : '';
      lines.push(
        `| \`${escapeMdCell(e.name)}\` | ${e.status} | ${e.beforeTokens} | ${e.afterTokens} | ${dSign}${e.deltaTokens}${dPct} |`,
      );
    }
  } else {
    lines.push('', '_No tool schema token deltas between base and head._');
  }

  if (report.violations.length > 0) {
    lines.push('', '### Budget & Dialect Gates');
    for (const v of report.violations) {
      lines.push(`- ${escapeMdCell(v)}`);
    }
  }

  return lines.join('\n') + '\n';
}
