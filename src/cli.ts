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
  MCP_SCHEMA_BUDGET_VERSION,
  validateBudgetLockfile,
} from './budget.js';
import { ALL_DIALECTS } from './dialects.js';
import { introspectHttpMcpTools, introspectStdioMcpTools } from './introspect.js';
import {
  diffToolSchemaBudgets,
  formatStickyPrDiffMarkdown,
  optimizeToolSchemas,
} from './optimizer.js';
import type { BudgetLockfile, BudgetPolicy, ClientDialect } from './types.js';

const HELP = `mcp-schema-budget v${MCP_SCHEMA_BUDGET_VERSION} — Deterministic MCP tool-schema compatibility, AST token optimizer & token-budget CI gate

Usage:
  mcp-schema-budget check [<tools.json>] [--stdio "<cmd>" | --url <mcp-url>] [--baseline <.mcp-budget.json>] [--max-total <tokens>] [--max-tool <tokens>] [--max-count <tools>] [--max-depth <depth>] [--max-growth-tokens <tokens>] [--max-growth-pct <pct>] [--dialects mcp-2026-core,anthropic-claude,anthropic-strict,openai-strict,google-gemini,google-gemini-openapi] [--format markdown|json|sarif|junit] [--json] [-o <out>]
  mcp-schema-budget snapshot [<tools.json>] [--stdio "<cmd>" | --url <mcp-url>] [--json] [-o .mcp-budget.json]
  mcp-schema-budget optimize [<tools.json>] [--stdio "<cmd>" | --url <mcp-url>] [--target-tokens <tokens>] [--max-desc-chars <chars>] [--strip-defaults] [--strip-output-schemas] [--dialects ...] [--json] [-o <optimized-tools.json>]
  mcp-schema-budget diff <base.json> <head.json> [--max-growth-tokens <tokens>] [--max-growth-pct <pct>] [--max-total <tokens>] [--dialects ...] [--format markdown|json] [--json] [-o <diff.out>]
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
  '--stdio',
  '--url',
]);
const SNAPSHOT_VALUE_FLAGS = new Set(['-o', '--output', '--stdio', '--url']);
const OPTIMIZE_VALUE_FLAGS = new Set([
  '-o',
  '--output',
  '--stdio',
  '--url',
  '--target-tokens',
  '--max-desc-chars',
  '--dialects',
]);
const DIFF_VALUE_FLAGS = new Set([
  '-o',
  '--output',
  '--max-growth-tokens',
  '--max-growth-pct',
  '--max-total',
  '--dialects',
  '--format',
]);
const BOOLEAN_FLAGS = new Set(['--json', '--strip-defaults', '--strip-output-schemas']);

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

function wantsJsonFromArgv(argv: readonly string[]): boolean {
  const norm = normalizeArgv(argv);
  for (let i = 0; i < norm.length; i++) {
    if (norm[i] === '--json') return true;
    if (norm[i] === '--format' && norm[i + 1] === 'json') return true;
  }
  return false;
}

function parseCommandArgs(
  rawArgs: readonly string[],
  allowedValueFlags: ReadonlySet<string>,
): { positional: string[]; flags: Map<string, string>; boolFlags: Set<string> } {
  const args = normalizeArgv(rawArgs);
  const positional: string[] = [];
  const flags = new Map<string, string>();
  const boolFlags = new Set<string>();

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg.startsWith('-')) {
      if (BOOLEAN_FLAGS.has(arg)) {
        boolFlags.add(arg);
        continue;
      }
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

  return { positional, flags, boolFlags };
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

function parseDialectsFlag(dialectsRaw: string | undefined): ClientDialect[] | undefined {
  if (dialectsRaw === undefined) return undefined;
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
  return parsedDialects as ClientDialect[];
}

export async function runCli(argv: string[]): Promise<number> {
  if (argv.includes('--version') || argv.includes('-v')) {
    process.stdout.write(`${MCP_SCHEMA_BUDGET_VERSION}\n`);
    return 0;
  }
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(HELP);
    return 0;
  }

  const cmd = argv[0];
  const jsonRequested = wantsJsonFromArgv(argv);

  try {
    if (cmd === 'diff') {
      const { positional, flags, boolFlags } = parseCommandArgs(argv.slice(1), DIFF_VALUE_FLAGS);
      if (positional.length !== 2) {
        throw new Error('diff requires exactly two positional files: <base.json> <head.json>');
      }
      const [baseFile, headFile] = positional as [string, string];
      const baseJson = JSON.parse(await readFile(baseFile, 'utf8')) as unknown;
      const headJson = JSON.parse(await readFile(headFile, 'utf8')) as unknown;
      const maxGrowthTokens = flags.get('--max-growth-tokens');
      const maxGrowthPct = flags.get('--max-growth-pct');
      const maxTotal = flags.get('--max-total');
      const targetDialects = parseDialectsFlag(flags.get('--dialects'));
      const format = flags.get('--format') ?? (boolFlags.has('--json') ? 'json' : 'markdown');
      if (format !== 'markdown' && format !== 'json') {
        throw new Error(`Invalid diff --format "${format}"; expected markdown or json`);
      }

      const diffReport = diffToolSchemaBudgets(baseJson, headJson, {
        ...(maxGrowthTokens !== undefined
          ? { maxGrowthTokens: parseNonNegativeInt(maxGrowthTokens, '--max-growth-tokens') }
          : {}),
        ...(maxGrowthPct !== undefined
          ? { maxGrowthPercent: parseNonNegativeFloat(maxGrowthPct, '--max-growth-pct') }
          : {}),
        ...(maxTotal !== undefined ? { maxTotalTokens: parseNonNegativeInt(maxTotal, '--max-total') } : {}),
        ...(targetDialects ? { targetDialects } : {}),
      });

      const rendered =
        format === 'json' ? JSON.stringify(diffReport, null, 2) + '\n' : formatStickyPrDiffMarkdown(diffReport);
      const outPath = flags.get('-o') ?? flags.get('--output');
      if (outPath) {
        await mkdir(dirname(resolve(outPath)), { recursive: true });
        await writeFile(outPath, rendered, 'utf8');
      } else {
        process.stdout.write(rendered);
      }
      return diffReport.passed ? 0 : 1;
    }

    if (cmd !== 'check' && cmd !== 'snapshot' && cmd !== 'optimize') {
      throw new Error(`Unknown command "${String(cmd)}". Run with --help for usage.`);
    }

    const allowedFlags =
      cmd === 'check' ? CHECK_VALUE_FLAGS : cmd === 'optimize' ? OPTIMIZE_VALUE_FLAGS : SNAPSHOT_VALUE_FLAGS;
    const { positional, flags, boolFlags } = parseCommandArgs(argv.slice(1), allowedFlags);
    if (positional.length > 1) {
      throw new Error(`Unexpected extra positional argument "${positional[1]}"`);
    }

    const stdioCmd = flags.get('--stdio');
    const httpUrl = flags.get('--url');
    const fileTarget = positional[0];
    const sourceCount = [Boolean(fileTarget), Boolean(stdioCmd), Boolean(httpUrl)].filter(Boolean).length;
    if (sourceCount === 0) {
      throw new Error(`${cmd} requires a <tools.json> path, --stdio "<cmd>", or --url "<http-url>"`);
    }
    if (sourceCount > 1) {
      throw new Error(`${cmd} accepts only one input source (<tools.json>, --stdio, or --url)`);
    }

    const target = fileTarget ?? (stdioCmd ? `stdio:${stdioCmd}` : `http:${httpUrl}`);
    const tools = stdioCmd
      ? await introspectStdioMcpTools(stdioCmd)
      : httpUrl
        ? await introspectHttpMcpTools(httpUrl)
        : extractToolsFromPayload(JSON.parse(await readFile(fileTarget!, 'utf8')));
    const outPath = flags.get('-o') ?? flags.get('--output');

    if (cmd === 'optimize') {
      const targetTokensRaw = flags.get('--target-tokens');
      const maxDescRaw = flags.get('--max-desc-chars');
      const targetDialects = parseDialectsFlag(flags.get('--dialects'));
      const optReport = optimizeToolSchemas(tools, {
        ...(targetTokensRaw !== undefined
          ? { targetTotalTokens: parseNonNegativeInt(targetTokensRaw, '--target-tokens') }
          : {}),
        ...(maxDescRaw !== undefined
          ? { maxDescriptionChars: parseNonNegativeInt(maxDescRaw, '--max-desc-chars') }
          : {}),
        stripDefaults: boolFlags.has('--strip-defaults'),
        stripOutputSchemas: boolFlags.has('--strip-output-schemas'),
        ...(targetDialects ? { targetDialects } : {}),
      });

      const payloadJson = JSON.stringify({ tools: optReport.tools }, null, 2) + '\n';
      if (outPath) {
        await mkdir(dirname(resolve(outPath)), { recursive: true });
        await writeFile(outPath, payloadJson, 'utf8');
        if (boolFlags.has('--json')) {
          const { tools: _omitted, ...summary } = optReport;
          process.stdout.write(JSON.stringify({ ...summary, output: resolve(outPath) }, null, 2) + '\n');
        } else {
          process.stdout.write(
            `Optimized ${optReport.tools.length} MCP tools: ${optReport.beforeTotalTokens} -> ${optReport.afterTotalTokens} tokens (-${optReport.savedTokens} tokens, -${optReport.savedPercent}%) -> ${outPath}\n`,
          );
        }
      } else if (boolFlags.has('--json')) {
        process.stdout.write(JSON.stringify(optReport, null, 2) + '\n');
      } else {
        process.stdout.write(payloadJson);
      }
      return optReport.targetTokensMet ? 0 : 1;
    }

    if (cmd === 'snapshot') {
      const lock = createBudgetLockfile(tools);
      const serialized = JSON.stringify(lock, null, 2) + '\n';
      const dest = outPath ?? '.mcp-budget.json';
      await mkdir(dirname(resolve(dest)), { recursive: true });
      await writeFile(dest, serialized, 'utf8');
      if (boolFlags.has('--json')) {
        process.stdout.write(
          JSON.stringify(
            { output: resolve(dest), toolCount: lock.toolCount, totalTokens: lock.totalTokens },
            null,
            2,
          ) + '\n',
        );
      } else {
        process.stdout.write(
          `Wrote MCP budget lockfile (${lock.toolCount} tools, ${lock.totalTokens} tokens) -> ${dest}\n`,
        );
      }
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

    const parsedDialects = parseDialectsFlag(flags.get('--dialects'));
    if (parsedDialects) policy.targetDialects = parsedDialects;

    const format = flags.get('--format') ?? (boolFlags.has('--json') ? 'json' : 'markdown');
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

    if (process.env['GITHUB_STEP_SUMMARY']) {
      try {
        const md = '<!-- vovanmix-oss:mcp-schema-budget -->\n' + formatMarkdownPrReport(report);
        await writeFile(process.env['GITHUB_STEP_SUMMARY'], md, { encoding: 'utf8', flag: 'a' });
      } catch {
        // Non-fatal if GITHUB_STEP_SUMMARY points to an unwritable path outside GitHub Actions
      }
    }
    if (outPath) {
      await mkdir(dirname(resolve(outPath)), { recursive: true });
      await writeFile(outPath, rendered, 'utf8');
      if (boolFlags.has('--json') && format !== 'json') {
        process.stdout.write(
          JSON.stringify(
            {
              passed: report.passed,
              output: resolve(outPath),
              format,
              toolCount: report.toolCount,
              totalTokens: report.totalTokens,
            },
            null,
            2,
          ) + '\n',
        );
      }
    } else {
      process.stdout.write(rendered);
    }
    return report.passed ? 0 : 1;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (jsonRequested) {
      process.stdout.write(JSON.stringify({ passed: false, error: msg }, null, 2) + '\n');
    } else {
      process.stderr.write(`mcp-schema-budget error: ${msg}\n`);
    }
    return 2;
  }
}

/* v8 ignore start */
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
/* v8 ignore stop */
