import type { McpToolDefinition, ToolTokenBreakdown } from './types.js';

const IDENTIFIER_SPLIT_RE = /([a-z0-9])([A-Z])|([A-Z]+)([A-Z][a-z])|[_\-./:\\]+/g;
const TOKEN_CHUNK_RE = /[A-Za-z]+|\d{1,3}|[^\sA-Za-z\d]/g;

/**
 * Deterministically serializes a JSON-compatible value with lexicographically sorted
 * object keys and explicit cycle detection so lockfile hashes and token estimates
 * are invariant to key ordering.
 */
export function canonicalJsonStringify(value: unknown): string {
  const stack = new Set<object>();

  const serialize = (val: unknown): string => {
    if (val === null || val === undefined) return 'null';
    if (typeof val === 'boolean' || typeof val === 'number') {
      return Number.isFinite(val as number) || typeof val === 'boolean' ? JSON.stringify(val) : 'null';
    }
    if (typeof val === 'string') return JSON.stringify(val);
    if (typeof val !== 'object') return JSON.stringify(String(val));

    if (stack.has(val)) {
      throw new TypeError('Cannot serialize circular object reference in MCP tool schema');
    }
    stack.add(val);
    try {
      if (Array.isArray(val)) {
        return `[${val.map((item) => serialize(item)).join(',')}]`;
      }
      const rec = val as Record<string, unknown>;
      const keys = Object.keys(rec)
        .filter((k) => rec[k] !== undefined)
        .sort();
      return `{${keys.map((k) => `${JSON.stringify(k)}:${serialize(rec[k])}`).join(',')}}`;
    } finally {
      stack.delete(val);
    }
  };

  return serialize(value);
}

/**
 * Deterministic, zero-dependency subword heuristic token estimator for JSON Schema
 * and tool-prompt serialization. Guarantees 100% repeatability across CI runs with
 * zero network calls or external tokenizer blobs.
 */
export function estimateTextTokens(text: string): number {
  if (!text) return 0;
  const normalized = text.replace(IDENTIFIER_SPLIT_RE, (_m, a, b, c, d) => {
    if (a && b) return `${a} ${b}`;
    if (c && d) return `${c} ${d}`;
    return ' ';
  });

  const chunks = normalized.match(TOKEN_CHUNK_RE);
  if (!chunks) return 0;

  let tokens = 0;
  for (const chunk of chunks) {
    if (/^[A-Za-z]+$/.test(chunk)) {
      tokens += chunk.length <= 5 ? 1 : Math.ceil(chunk.length / 4.5);
    } else {
      tokens += 1;
    }
  }

  const utf8Bytes = new TextEncoder().encode(text).byteLength;
  const extraUtf8Bytes = Math.max(0, utf8Bytes - text.length);
  tokens += Math.ceil(extraUtf8Bytes / 2);

  return tokens;
}

/**
 * Estimates the prompt-context token footprint of a JSON Schema object as injected
 * into an LLM system tool declaration block.
 */
export function estimateJsonSchemaTokens(schema: Record<string, unknown> | undefined): number {
  if (!schema) return 0;
  const compact = canonicalJsonStringify(schema);
  return estimateTextTokens(compact);
}

export function measureSchemaStats(schema: Record<string, unknown>): {
  propertyCount: number;
  maxDepth: number;
} {
  let propertyCount = 0;
  let maxDepth = 0;
  const seen = new WeakSet<object>();

  const walk = (node: unknown, depth: number): void => {
    if (typeof node !== 'object' || node === null) return;
    if (seen.has(node)) return;
    seen.add(node);
    if (depth > maxDepth) maxDepth = depth;

    if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
      return;
    }

    const rec = node as Record<string, unknown>;
    if (typeof rec['properties'] === 'object' && rec['properties'] !== null && !Array.isArray(rec['properties'])) {
      const props = rec['properties'] as Record<string, unknown>;
      for (const val of Object.values(props)) {
        propertyCount++;
        walk(val, depth + 1);
      }
    }

    for (const [k, val] of Object.entries(rec)) {
      if (k === 'properties') continue;
      if (k === 'items' || k === 'additionalProperties' || k === 'not') {
        walk(val, depth + 1);
      } else if (k === 'anyOf' || k === 'oneOf' || k === 'allOf' || k === 'prefixItems') {
        if (Array.isArray(val)) {
          for (const branch of val) walk(branch, depth + 1);
        }
      } else if (k === '$defs' || k === 'definitions') {
        if (typeof val === 'object' && val !== null) {
          for (const defVal of Object.values(val as Record<string, unknown>)) {
            walk(defVal, depth + 1);
          }
        }
      }
    }
  };

  walk(schema, 1);
  return { propertyCount, maxDepth };
}

/**
 * Computes the per-component context-token breakdown for a single MCP tool definition.
 */
export function measureToolTokens(tool: McpToolDefinition): ToolTokenBreakdown {
  const validInput =
    typeof tool.inputSchema === 'object' && tool.inputSchema !== null && !Array.isArray(tool.inputSchema)
      ? tool.inputSchema
      : undefined;
  const validOutput =
    typeof tool.outputSchema === 'object' && tool.outputSchema !== null && !Array.isArray(tool.outputSchema)
      ? tool.outputSchema
      : undefined;
  const nameTokens = Math.max(1, estimateTextTokens(tool.name));
  const descriptionTokens = estimateTextTokens(tool.description ?? '');
  const inputSchemaTokens = estimateJsonSchemaTokens(validInput);
  const outputSchemaTokens = estimateJsonSchemaTokens(validOutput);
  const framingOverheadTokens = 12;
  const stats = validInput ? measureSchemaStats(validInput) : { propertyCount: 0, maxDepth: 0 };

  return {
    name: tool.name,
    nameTokens,
    descriptionTokens,
    inputSchemaTokens,
    outputSchemaTokens,
    framingOverheadTokens,
    totalTokens:
      nameTokens + descriptionTokens + inputSchemaTokens + outputSchemaTokens + framingOverheadTokens,
    propertyCount: stats.propertyCount,
    maxDepth: stats.maxDepth,
  };
}
