import type { McpToolDefinition } from './types.js';

export type StandardJsonSchemaLike = {
  readonly '~standard': {
    readonly version: 1;
    readonly vendor: string;
    readonly jsonSchema?: {
      readonly input: (options: { target: string }) => Record<string, unknown>;
      readonly output?: (options: { target: string }) => Record<string, unknown>;
    };
  };
} & (Record<string, unknown> | ((...args: never[]) => unknown));

export function isStandardSchemaV1(schema: unknown): boolean {
  if ((typeof schema !== 'object' && typeof schema !== 'function') || schema === null) return false;
  const std = (schema as unknown as Record<string, unknown>)['~standard'];
  if (typeof std !== 'object' || std === null) return false;
  return (std as Record<string, unknown>)['version'] === 1;
}

export function isStandardJsonSchema(schema: unknown): schema is StandardJsonSchemaLike {
  if (!isStandardSchemaV1(schema)) return false;
  const rec = (schema as unknown as Record<string, unknown>)['~standard'] as Record<string, unknown>;
  return (
    typeof rec['jsonSchema'] === 'object' &&
    rec['jsonSchema'] !== null &&
    typeof (rec['jsonSchema'] as Record<string, unknown>)['input'] === 'function'
  );
}

/**
 * Recursively transforms a JSON Schema 2020-12 / draft-07 object tree (such as output from Zod or ArkType)
 * into an OpenAI Strict-compatible schema (`additionalProperties: false`, every property listed in `required`,
 * and optional properties widened to include `"null"`).
 */
const OPENAI_STRICT_STRIPPED_CONSTRAINTS = new Set([
  'format',
  'minLength',
  'maxLength',
  'pattern',
  'minimum',
  'maximum',
  'exclusiveMinimum',
  'exclusiveMaximum',
  'multipleOf',
  'minItems',
  'maxItems',
  'uniqueItems',
  'minProperties',
  'maxProperties',
  'propertyNames',
  'unevaluatedProperties',
  'unevaluatedItems',
  'contains',
  'minContains',
  'maxContains',
  'dependentRequired',
  'dependentSchemas',
  'patternProperties',
]);

export function normalizeSchemaForOpenAiStrict(schema: Record<string, unknown>): Record<string, unknown> {
  const seen = new WeakMap<object, Record<string, unknown>>();

  const visit = (node: Record<string, unknown>): Record<string, unknown> => {
    if (seen.has(node)) return seen.get(node)!;
    const out: Record<string, unknown> = {};
    seen.set(node, out);

    if (node['additionalProperties'] === true || isPlainRecord(node['additionalProperties'])) {
      throw new TypeError(
        'OpenAI strict mode does not support open or map-typed "additionalProperties" (such as z.record()); remodel dynamic key-value maps as an array of { key, value } objects.',
      );
    }

    if (typeof node['$ref'] === 'string') {
      out['$ref'] = node['$ref'];
      if ((node['$defs'] || node['definitions'])) {
        for (const defKey of ['$defs', 'definitions'] as const) {
          const defVal = node[defKey];
          if (isPlainRecord(defVal)) {
            const mappedDefs: Record<string, unknown> = {};
            for (const [dk, dv] of Object.entries(defVal)) {
              mappedDefs[dk] = isPlainRecord(dv) ? visit(dv) : dv;
            }
            out[defKey] = mappedDefs;
          }
        }
      }
      return out;
    }

    const strippedNotes: string[] = [];

    for (const [k, v] of Object.entries(node)) {
      if (k === '$schema') continue;
      if (OPENAI_STRICT_STRIPPED_CONSTRAINTS.has(k)) {
        if (v !== undefined) {
          strippedNotes.push(`${k}=${JSON.stringify(v)}`);
        }
        continue;
      }
      if ((k === '$defs' || k === 'definitions') && isPlainRecord(v)) {
        const mappedDefs: Record<string, unknown> = {};
        for (const [dk, dv] of Object.entries(v)) {
          mappedDefs[dk] = isPlainRecord(dv) ? visit(dv) : dv;
        }
        out[k] = mappedDefs;
      } else if ((k === 'items' || k === 'not' || k === 'if' || k === 'then' || k === 'else') && isPlainRecord(v)) {
        out[k] = visit(v);
      } else if ((k === 'anyOf' || k === 'oneOf' || k === 'allOf' || k === 'prefixItems') && Array.isArray(v)) {
        out[k] = v.map((el) => (isPlainRecord(el) ? visit(el) : el));
      } else if (k !== 'properties' && k !== 'required' && k !== 'additionalProperties') {
        out[k] = v;
      }
    }

    if (strippedNotes.length > 0) {
      const constraintSummary = `Constraints: ${strippedNotes.join(', ')}`;
      const existingDesc = typeof out['description'] === 'string' ? out['description'].trim() : '';
      out['description'] = existingDesc ? `${existingDesc} (${constraintSummary})` : constraintSummary;
    }

    const isObj =
      node['type'] === 'object' ||
      (Array.isArray(node['type']) && node['type'].includes('object')) ||
      isPlainRecord(node['properties']);

    if (isObj) {
      const rawProps = isPlainRecord(node['properties']) ? node['properties'] : {};
      const origReq = new Set(
        Array.isArray(node['required']) ? node['required'].filter((x): x is string => typeof x === 'string') : [],
      );
      const nextProps: Record<string, unknown> = {};
      const allKeys = Object.keys(rawProps);
      for (const propKey of allKeys) {
        const rawProp = rawProps[propKey];
        const visitedProp = isPlainRecord(rawProp) ? visit(rawProp) : {};
        if (!origReq.has(propKey)) {
          nextProps[propKey] = makeNullableSchema(visitedProp);
        } else {
          nextProps[propKey] = visitedProp;
        }
      }
      out['properties'] = nextProps;
      out['required'] = allKeys;
      out['additionalProperties'] = false;
    }

    return out;
  };

  return visit(schema);
}

function makeNullableSchema(prop: Record<string, unknown>): Record<string, unknown> {
  if (typeof prop['$ref'] === 'string') {
    return { anyOf: [prop, { type: 'null' }] };
  }
  if (Object.hasOwn(prop, 'const')) {
    return prop['const'] === null ? prop : { anyOf: [prop, { type: 'null' }] };
  }
  const withNullableEnum =
    Array.isArray(prop['enum']) && !prop['enum'].includes(null)
      ? { ...prop, enum: [...prop['enum'], null] }
      : prop;
  const t = withNullableEnum['type'];
  if (typeof t === 'string') {
    return t === 'null' ? withNullableEnum : { ...withNullableEnum, type: [t, 'null'] };
  }
  if (Array.isArray(t)) {
    return t.includes('null') ? withNullableEnum : { ...withNullableEnum, type: [...t, 'null'] };
  }
  if (Array.isArray(withNullableEnum['anyOf'])) {
    const hasNull = withNullableEnum['anyOf'].some((b) => isPlainRecord(b) && b['type'] === 'null');
    return hasNull
      ? withNullableEnum
      : { ...withNullableEnum, anyOf: [...withNullableEnum['anyOf'], { type: 'null' }] };
  }
  return { anyOf: [withNullableEnum, { type: 'null' }] };
}

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function resolveSchemaInput(
  schema: StandardJsonSchemaLike | Record<string, unknown>,
  target: 'draft-2020-12' | 'draft-07',
  direction: 'input' | 'output',
): Record<string, unknown> {
  if (isStandardJsonSchema(schema)) {
    const js = schema['~standard'].jsonSchema!;
    if (direction === 'output') {
      if (typeof js.output !== 'function') {
        throw new TypeError(
          `StandardJSONSchemaV1 validator (vendor "${schema['~standard'].vendor}") does not implement ~standard.jsonSchema.output for outputSchema conversion.`,
        );
      }
      return js.output({ target });
    }
    return js.input({ target });
  }
  if (isStandardSchemaV1(schema)) {
    const vendor =
      (((schema as unknown as Record<string, unknown>)['~standard'] as Record<string, unknown>)['vendor'] as
        | string
        | undefined) ?? 'unknown';
    throw new TypeError(
      `Standard Schema v1 validator (vendor "${vendor}") does not implement StandardJSONSchemaV1 (~standard.jsonSchema.input); convert it to JSON Schema before passing to defineAuditedMcpTool.`,
    );
  }
  if (!isPlainRecord(schema)) {
    throw new TypeError(`Expected a JSON Schema plain object or StandardJSONSchemaV1 validator for ${direction}Schema`);
  }
  return schema;
}

export function defineAuditedMcpTool(input: {
  name: string;
  description?: string;
  inputSchema: StandardJsonSchemaLike | Record<string, unknown>;
  outputSchema?: StandardJsonSchemaLike | Record<string, unknown>;
  target?: 'draft-2020-12' | 'draft-07';
  strictOpenAi?: boolean;
}): McpToolDefinition {
  const target = input.target ?? 'draft-2020-12';
  const rawInput = resolveSchemaInput(input.inputSchema, target, 'input');
  const resolvedInput = input.strictOpenAi ? normalizeSchemaForOpenAiStrict(rawInput) : rawInput;
  const resolvedOutput = input.outputSchema
    ? resolveSchemaInput(input.outputSchema, target, 'output')
    : undefined;

  return {
    name: input.name,
    ...(input.description !== undefined ? { description: input.description } : {}),
    inputSchema: resolvedInput,
    ...(resolvedOutput !== undefined ? { outputSchema: resolvedOutput } : {}),
  };
}
