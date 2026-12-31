#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { serializeJUnit } from 'ci-report-kit';
import {
  budgetReportToJUnit,
  budgetReportToSarif,
  checkSchemaBudget,
  createBudgetLockfile,
  extractToolsFromPayload,
  formatMarkdownPrReport,
  validateBudgetLockfile,
} from './budget.js';
import { ALL_DIALECTS } from './dialects.js';
import type { BudgetLockfile, BudgetPolicy, ClientDialect } from './types.js';

const HELP = `mcp-schema-budget — Deterministic MCP tool-schema compatibility & token-budget CI gate

Usage:
  mcp-schema-budget check <tools.json> [--baseline <.mcp-budget.json>] [--max-total <tokens>] [--max-tool <tokens>] [--max-count <tools>] [--max-depth <depth>] [--max-growth-tokens <tokens>] [--max-growth-pct <pct>] [--dialects mcp-2026-core,anthropic-claude,anthropic-strict,openai-strict,google-gemini,google-gemini-openapi] [--format markdown|json|sarif|junit] [-o <out>]
  mcp-schema-budget snapshot <tools.json> [-o .mcp-budget.json]
`;

const CHECK_VALUE_FLAGS = new Set([
  '-o',
  '--output',
  '--baseline',
  '--max-total',
  '--max-tool',
  '--max-count',
  '--max-depth',
  '--max-growth-tokens',
  '--max-growth-pct',
  '--dialects',
  '--format',
]);
const SNAPSHOT_VALUE_FLAGS = new Set(['-o', '--output']);

const VALID_FORMATS = new Set(['markdown', 'json', 'sarif', 'junit']);
const VALID_DIALECTS = new Set<string>(ALL_DIALECTS);

function normalizeArgv(args: readonly string[]): string[] {
  const out: string[] = [];
  for (const arg of args) {
    if (arg.startsWith('--') && arg.includes('=')) {
      const eq = arg.indexOf('=');
      out.push(arg.slice(0, eq), arg.slice(eq + 1));
    } else if (arg.startsWith('-o=')) {
      out.push('-o', arg.slice(3));
    } else {
      out.push(arg);
    }
  }
  return out;
}

function parseCommandArgs(
  rawArgs: readonly string[],
  allowedValueFlags: ReadonlySet<string>,
): { positional: string[]; flags: Map<string, string> } {
  const args = normalizeArgv(rawArgs);
  const positional: string[] = [];
  const flags = new Map<string, string>();

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg.startsWith('-')) {
      if (!allowedValueFlags.has(arg)) {
        throw new Error(`Unknown or unsupported flag "${arg}". Run with --help for usage.`);
      }
      if (i + 1 >= args.length || !args[i + 1]!) {
        throw new Error(`Flag ${arg} requires a non-empty value`);
      }
      flags.set(arg, args[++i]!);
    } else {
      positional.push(arg);
    }
  }

  return { positional, flags };
}

function parseNonNegativeInt(raw: string, flagName: string): number {
  if (!/^\d+$/.test(raw.trim())) {
    throw new Error(`Invalid ${flagName} "${raw}"; expected a non-negative integer`);
  }
  const n = Number.parseInt(raw.trim(), 10);
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new Error(`Invalid ${flagName} "${raw}"; expected a safe non-negative integer`);
  }
  return n;
}

function parseNonNegativeFloat(raw: string, flagName: string): number {
  const n = Number(raw.trim());
  if (!raw.trim() || !Number.isFinite(n) || n < 0) {
    throw new Error(`Invalid ${flagName} "${raw}"; expected a non-negative number`);
  }
  return n;
}

export async function runCli(argv: string[]): Promise<number> {
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(HELP);
    return 0;
  }

  const cmd = argv[0];

  try {
    if (cmd !== 'check' && cmd !== 'snapshot') {
      throw new Error(`Unknown command "${String(cmd)}". Run with --help for usage.`);
    }

    const allowedFlags = cmd === 'check' ? CHECK_VALUE_FLAGS : SNAPSHOT_VALUE_FLAGS;
    const { positional, flags } = parseCommandArgs(argv.slice(1), allowedFlags);
    const target = positional[0];
    if (!target) throw new Error(`${cmd} requires a <tools.json> file path`);

    const raw = await readFile(target, 'utf8');
    const tools = extractToolsFromPayload(JSON.parse(raw));
    const outPath = flags.get('-o') ?? flags.get('--output');

    if (cmd === 'snapshot') {
      const lock = createBudgetLockfile(tools);
      const serialized = JSON.stringify(lock, null, 2) + '\n';
      const dest = outPath ?? '.mcp-budget.json';
      await mkdir(dirname(dest), { recursive: true });
      await writeFile(dest, serialized, 'utf8');
      process.stdout.write(`Wrote MCP budget lockfile (${lock.toolCount} tools, ${lock.totalTokens} tokens) -> ${dest}\n`);
      return 0;
    }

    const policy: BudgetPolicy = {};
    const maxTotal = flags.get('--max-total');
    if (maxTotal !== undefined) policy.maxTotalTokens = parseNonNegativeInt(maxTotal, '--max-total');
    const maxTool = flags.get('--max-tool');
    if (maxTool !== undefined) policy.maxToolTokens = parseNonNegativeInt(maxTool, '--max-tool');
    const maxCount = flags.get('--max-count');
    if (maxCount !== undefined) policy.maxToolCount = parseNonNegativeInt(maxCount, '--max-count');
    const maxDepth = flags.get('--max-depth');
    if (maxDepth !== undefined) policy.maxSchemaDepth = parseNonNegativeInt(maxDepth, '--max-depth');
    const maxGrowthTokens = flags.get('--max-growth-tokens');
    if (maxGrowthTokens !== undefined) {
      policy.maxGrowthTokens = parseNonNegativeInt(maxGrowthTokens, '--max-growth-tokens');
    }
    const maxGrowthPct = flags.get('--max-growth-pct');
    if (maxGrowthPct !== undefined) policy.maxGrowthPercent = parseNonNegativeFloat(maxGrowthPct, '--max-growth-pct');

    const dialectsRaw = flags.get('--dialects');
    if (dialectsRaw !== undefined) {
      const parsedDialects = dialectsRaw
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      if (parsedDialects.length === 0) {
        throw new Error('--dialects requires at least one dialect name');
      }
      for (const d of parsedDialects) {
        if (!VALID_DIALECTS.has(d)) {
          throw new Error(`Unknown dialect "${d}"; expected one of: ${ALL_DIALECTS.join(', ')}`);
        }
      }
      policy.targetDialects = parsedDialects as ClientDialect[];
    }

    const format = flags.get('--format') ?? 'markdown';
    if (!VALID_FORMATS.has(format)) {
      throw new Error(`Invalid --format "${format}"; expected markdown, json, sarif, or junit`);
    }

    let baseline: BudgetLockfile | undefined;
    const baselinePath = flags.get('--baseline');
    if (baselinePath) {
      baseline = validateBudgetLockfile(JSON.parse(await readFile(baselinePath, 'utf8')));
    }

    const report = checkSchemaBudget(tools, policy, baseline);
    let rendered: string;
    if (format === 'json') {
      rendered = JSON.stringify(report, null, 2) + '\n';
    } else if (format === 'sarif') {
      rendered = JSON.stringify(budgetReportToSarif(report, target), null, 2) + '\n';
    } else if (format === 'junit') {
      rendered = serializeJUnit(budgetReportToJUnit(report, target));
    } else {
      rendered = formatMarkdownPrReport(report);
    }

    if (outPath) {
      await mkdir(dirname(outPath), { recursive: true });
      await writeFile(outPath, rendered, 'utf8');
    } else {
      process.stdout.write(rendered);
    }
    return report.passed ? 0 : 1;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`mcp-schema-budget error: ${msg}\n`);
    return 1;
  }
}

function isDirectCliExecution(metaUrl: string, argv1: string | undefined): boolean {
  if (!argv1) return false;
  try {
    return realpathSync(fileURLToPath(metaUrl)) === realpathSync(resolve(argv1));
  } catch {
    return metaUrl === pathToFileURL(resolve(argv1)).href;
  }
}

if (isDirectCliExecution(import.meta.url, process.argv[1])) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
