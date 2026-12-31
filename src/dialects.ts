import type { ClientDialect, DialectIssue, McpToolDefinition } from './types.js';

export const DEFAULT_DIALECTS: readonly ClientDialect[] = [
  'mcp-2026-core',
  'anthropic-claude',
  'openai-strict',
  'google-gemini',
];

export const NON_STRICT_DIALECTS: readonly ClientDialect[] = [
  'mcp-2026-core',
  'anthropic-claude',
  'google-gemini',
];

export const ALL_DIALECTS: readonly ClientDialect[] = [
  'mcp-2026-core',
  'anthropic-claude',
  'anthropic-strict',
  'openai-strict',
  'google-gemini',
  'google-gemini-openapi',
];

const MCP_TOOL_NAME_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const OPENAI_TOOL_NAME_RE = /^[A-Za-z0-9_-]{1,64}$/;
const ANTHROPIC_TOOL_NAME_RE = /^[A-Za-z0-9_-]{1,128}$/;
const GEMINI_TOOL_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;

const OPENAI_STRICT_FORBIDDEN_KEYWORDS = [
  'oneOf',
  'allOf',
  'not',
  'if',
  'then',
  'else',
  'dependentRequired',
  'dependentSchemas',
  'patternProperties',
  'propertyNames',
  'unevaluatedProperties',
  'minProperties',
  'maxProperties',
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
  'unevaluatedItems',
  'contains',
  'minContains',
  'maxContains',
] as const;

const ANTHROPIC_UNSUPPORTED_KEYWORDS = [
  'oneOf',
  'not',
  'nullable',
  'if',
  'then',
  'else',
  'dependentRequired',
  'dependentSchemas',
  'patternProperties',
  'propertyNames',
  'unevaluatedProperties',
  'minProperties',
  'maxProperties',
  'minimum',
  'maximum',
  'exclusiveMinimum',
  'exclusiveMaximum',
  'multipleOf',
  'maxItems',
  'uniqueItems',
  'unevaluatedItems',
  'contains',
  'minContains',
  'maxContains',
] as const;

function hasJsonType(node: Record<string, unknown>, expected: string): boolean {
  const t = node['type'];
  return t === expected || (Array.isArray(t) && t.includes(expected));
}

function encodeJsonPointerToken(token: string): string {
  return token.replace(/~/g, '~0').replace(/\//g, '~1');
}

function resolveJsonPointer(root: Record<string, unknown>, pointer: string): Record<string, unknown> | undefined {
  if (pointer === '#') return root;
  if (!pointer.startsWith('#/')) return undefined;
  const parts = pointer
    .slice(2)
    .split('/')
    .map((seg) => seg.replace(/~1/g, '/').replace(/~0/g, '~'));
  let curr: unknown = root;
  for (const part of parts) {
    if (!isPlainObj(curr) || !Object.hasOwn(curr, part)) {
      return undefined;
    }
    curr = curr[part];
  }
  return isPlainObj(curr) ? curr : undefined;
}

export function validateToolDialects(
  tool: McpToolDefinition,
  dialects: readonly ClientDialect[] = DEFAULT_DIALECTS,
  requireDescriptions = true,
): DialectIssue[] {
  const issues: DialectIssue[] = [];
  const enabledAll = new Set(dialects);

  if (enabledAll.has('mcp-2026-core')) {
    if (!MCP_TOOL_NAME_RE.test(tool.name)) {
      issues.push({
        ruleId: 'MSB001',
        dialect: 'mcp-2026-core',
        severity: 'error',
        toolName: tool.name,
        schemaPath: '/name',
        message: `Tool name "${tool.name}" must match /^[A-Za-z0-9_.-]{1,128}$/ per MCP specification`,
      });
    }

    if (requireDescriptions && (!tool.description || tool.description.trim().length === 0)) {
      issues.push({
        ruleId: 'MSB002',
        dialect: 'mcp-2026-core',
        severity: 'warning',
        toolName: tool.name,
        schemaPath: '/description',
        message: `Tool "${tool.name}" has an empty description, degrading tool selection accuracy`,
      });
    }
  }

  if (enabledAll.has('openai-strict') && !OPENAI_TOOL_NAME_RE.test(tool.name)) {
    issues.push({
      ruleId: 'MSB304',
      dialect: 'openai-strict',
      severity: 'error',
      toolName: tool.name,
      schemaPath: '/name',
      message: `OpenAI function names must match /^[A-Za-z0-9_-]{1,64}$/ (found "${tool.name}")`,
    });
  }

  const hasAnthropic = enabledAll.has('anthropic-claude') || enabledAll.has('anthropic-strict');
  const anthropicDialect: ClientDialect = enabledAll.has('anthropic-strict') ? 'anthropic-strict' : 'anthropic-claude';
  if (hasAnthropic && !ANTHROPIC_TOOL_NAME_RE.test(tool.name)) {
    issues.push({
      ruleId: 'MSB402',
      dialect: anthropicDialect,
      severity: 'error',
      toolName: tool.name,
      schemaPath: '/name',
      message: `Anthropic Claude tool names must match /^[A-Za-z0-9_-]{1,128}$/ (found "${tool.name}")`,
    });
  }

  const hasGemini = enabledAll.has('google-gemini') || enabledAll.has('google-gemini-openapi');
  const geminiDialect: ClientDialect = enabledAll.has('google-gemini') ? 'google-gemini' : 'google-gemini-openapi';
  if (hasGemini && !GEMINI_TOOL_NAME_RE.test(tool.name)) {
    issues.push({
      ruleId: 'MSB204',
      dialect: geminiDialect,
      severity: 'error',
      toolName: tool.name,
      schemaPath: '/name',
      message: `Gemini FunctionDeclaration names must match /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/ (found "${tool.name}")`,
    });
  }

  const root = tool.inputSchema;
  if (!isPlainObj(root)) {
    issues.push({
      ruleId: 'MSB003',
      dialect: 'mcp-2026-core',
      severity: 'error',
      toolName: tool.name,
      schemaPath: '/inputSchema',
      message: 'inputSchema must be a JSON object',
    });
    return issues;
  }

  if (enabledAll.has('mcp-2026-core') && root['type'] !== 'object') {
    issues.push({
      ruleId: 'MSB004',
      dialect: 'mcp-2026-core',
      severity: 'error',
      toolName: tool.name,
      schemaPath: '/inputSchema/type',
      message: `MCP root inputSchema.type must be "object" (found ${JSON.stringify(root['type'])})`,
    });
  }

  if (hasAnthropic || enabledAll.has('openai-strict')) {
    for (const rootComb of ['oneOf', 'anyOf', 'allOf'] as const) {
      if (root[rootComb] !== undefined) {
        const dialect: ClientDialect = hasAnthropic ? anthropicDialect : 'openai-strict';
        issues.push({
          ruleId: 'MSB005',
          dialect,
          severity: 'error',
          toolName: tool.name,
          schemaPath: `/inputSchema/${rootComb}`,
          message: `Root-level "${rootComb}" on inputSchema is rejected by strict Claude and OpenAI function-calling parsers`,
        });
      }
    }
  }

  const validateSchemaTree = (
    schemaRoot: Record<string, unknown>,
    rootPath: '/inputSchema' | '/outputSchema',
    enforceDescriptionChecks: boolean,
    enabled: ReadonlySet<ClientDialect>,
  ): void => {
    const defs = collectLocalDefinitions(schemaRoot);
    const visitingRefs = new Set<string>();
    const activeObjects = new WeakSet<object>();
    const shallowestValidatedDepth = new WeakMap<object, number>();

    const walk = (node: Record<string, unknown>, path: string, depth: number): void => {
      if (activeObjects.has(node)) {
        issues.push({
          ruleId: 'MSB104',
          dialect: 'mcp-2026-core',
          severity: 'error',
          toolName: tool.name,
          schemaPath: path,
          message: 'Direct circular JavaScript object reference in schema',
        });
        return;
      }
      const prevDepth = shallowestValidatedDepth.get(node);
      if (prevDepth !== undefined && (prevDepth <= depth || depth <= 5)) {
        return;
      }
      activeObjects.add(node);

      try {
        // 1. $ref resolution, sibling keyword checks, and cycle detection
        if (typeof node['$ref'] === 'string') {
          const ref = node['$ref'];
          const siblingKeys = Object.keys(node).filter((k) => k !== '$ref');
          if (enabled.has('openai-strict') && siblingKeys.length > 0) {
            issues.push({
              ruleId: 'MSB305',
              dialect: 'openai-strict',
              severity: 'error',
              toolName: tool.name,
              schemaPath: `${path}/$ref`,
              message: `OpenAI strict schemas reject sibling keywords alongside "$ref" (found: ${siblingKeys.join(', ')})`,
            });
          }

          const isLocalPointer = ref === '#' || ref.startsWith('#/');
          const treeHasGemini = enabled.has('google-gemini') || enabled.has('google-gemini-openapi');
          const treeGeminiDialect: ClientDialect = enabled.has('google-gemini') ? 'google-gemini' : 'google-gemini-openapi';
          if (!isLocalPointer) {
            if (treeHasGemini || enabled.has('mcp-2026-core')) {
              issues.push({
                ruleId: 'MSB101',
                dialect: treeHasGemini ? treeGeminiDialect : 'mcp-2026-core',
                severity: 'error',
                toolName: tool.name,
                schemaPath: `${path}/$ref`,
                message: `External $ref "${ref}" is unsupported by LLM tool parsers; inline all definitions`,
              });
            }
            return;
          }

          if (enabled.has('google-gemini-openapi')) {
            issues.push({
              ruleId: 'MSB102',
              dialect: 'google-gemini-openapi',
              severity: 'error',
              toolName: tool.name,
              schemaPath: `${path}/$ref`,
              message: `Legacy Gemini OpenAPI functionDeclarations.parameters rejects $ref ("${ref}"); use parametersJsonSchema or inline definitions`,
            });
          }

          const target = defs.get(ref) ?? resolveJsonPointer(schemaRoot, ref);
          if (!target) {
            if (enabled.has('mcp-2026-core')) {
              issues.push({
                ruleId: 'MSB103',
                dialect: 'mcp-2026-core',
                severity: 'error',
                toolName: tool.name,
                schemaPath: `${path}/$ref`,
                message: `Unresolved JSON Pointer $ref "${ref}"`,
              });
            }
            return;
          }

          if (visitingRefs.has(ref) || activeObjects.has(target)) {
            issues.push({
              ruleId: 'MSB104',
              dialect: 'mcp-2026-core',
              severity: 'error',
              toolName: tool.name,
              schemaPath: `${path}/$ref`,
              message: `Cyclic/recursive $ref "${ref}" causes schema rejection in OpenAI Strict, Gemini, and Claude tool compilers`,
            });
            return;
          }

          visitingRefs.add(ref);
          walk(target, `${path}->$ref`, depth + 1);
          visitingRefs.delete(ref);
        }

        // 2. Gemini unsupported keywords (modern parametersJsonSchema vs legacy OpenAPI parameters)
        if (enabled.has('google-gemini') || enabled.has('google-gemini-openapi')) {
          const gemD: ClientDialect = enabled.has('google-gemini') ? 'google-gemini' : 'google-gemini-openapi';
          if (node['patternProperties'] !== undefined) {
            issues.push({
              ruleId: 'MSB201',
              dialect: gemD,
              severity: 'error',
              toolName: tool.name,
              schemaPath: `${path}/patternProperties`,
              message: 'Gemini tool declarations reject "patternProperties"',
            });
          }
          if (Array.isArray(node['enum']) && node['enum'].length === 0) {
            issues.push({
              ruleId: 'MSB202',
              dialect: gemD,
              severity: 'error',
              toolName: tool.name,
              schemaPath: `${path}/enum`,
              message: 'Empty "enum" array is invalid in Gemini and OpenAI tool schemas',
            });
          }
          if (
            enabled.has('google-gemini-openapi') &&
            (isPlainObj(node['additionalProperties']) || node['additionalProperties'] === true)
          ) {
            issues.push({
              ruleId: 'MSB203',
              dialect: 'google-gemini-openapi',
              severity: 'error',
              toolName: tool.name,
              schemaPath: `${path}/additionalProperties`,
              message: 'Legacy Gemini OpenAPI parameters reject open or map-typed "additionalProperties" schemas',
            });
          }
        }

        // 3. OpenAI strict forbidden keywords & nesting depth
        if (enabled.has('openai-strict')) {
          if (depth > 5) {
            issues.push({
              ruleId: 'MSB306',
              dialect: 'openai-strict',
              severity: 'warning',
              toolName: tool.name,
              schemaPath: path,
              message: `Schema nesting depth ${depth} exceeds OpenAI Structured Outputs recommended 5-level object nesting limit`,
            });
          }
          for (const kw of OPENAI_STRICT_FORBIDDEN_KEYWORDS) {
            if (node[kw] !== undefined) {
              if (depth === 1 && (kw === 'oneOf' || kw === 'allOf')) continue; // already reported by MSB005
              issues.push({
                ruleId: 'MSB303',
                dialect: 'openai-strict',
                severity: 'error',
                toolName: tool.name,
                schemaPath: `${path}/${kw}`,
                message: `OpenAI strict structured outputs reject keyword "${kw}"`,
              });
            }
          }
        }

        // 4. Anthropic Claude schema rules (standard vs strict)
        if (enabled.has('anthropic-claude') || enabled.has('anthropic-strict')) {
          const anthD: ClientDialect = enabled.has('anthropic-strict') ? 'anthropic-strict' : 'anthropic-claude';
          for (const kw of ANTHROPIC_UNSUPPORTED_KEYWORDS) {
            if (node[kw] !== undefined) {
              if (depth === 1 && kw === 'oneOf') continue; // already reported by MSB005
              issues.push({
                ruleId: 'MSB403',
                dialect: anthD,
                severity: 'error',
                toolName: tool.name,
                schemaPath: `${path}/${kw}`,
                message: `Anthropic Claude structured tool schemas reject keyword "${kw}"`,
              });
            }
          }
          if (typeof node['minItems'] === 'number' && node['minItems'] > 1) {
            issues.push({
              ruleId: 'MSB403',
              dialect: anthD,
              severity: 'error',
              toolName: tool.name,
              schemaPath: `${path}/minItems`,
              message: `Anthropic Claude structured tool schemas only support "minItems" of 0 or 1 (found ${node['minItems']})`,
            });
          }
          if (node['anyOf'] !== undefined && (node['type'] !== undefined || node['properties'] !== undefined)) {
            issues.push({
              ruleId: 'MSB404',
              dialect: anthD,
              severity: 'error',
              toolName: tool.name,
              schemaPath: `${path}/anyOf`,
              message: 'Anthropic Claude tool schemas reject combining "anyOf" with sibling "type" or "properties"',
            });
          }
          if (enabled.has('anthropic-strict')) {
            const isObjHere = hasJsonType(node, 'object') || isPlainObj(node['properties']);
            if (isObjHere && node['additionalProperties'] !== false) {
              issues.push({
                ruleId: 'MSB405',
                dialect: 'anthropic-strict',
                severity: 'error',
                toolName: tool.name,
                schemaPath: `${path}/additionalProperties`,
                message: 'Anthropic Claude strict: true tool schemas require "additionalProperties: false" on every object node',
              });
            }
          } else if (node['additionalProperties'] === true || isPlainObj(node['additionalProperties'])) {
            issues.push({
              ruleId: 'MSB405',
              dialect: 'anthropic-claude',
              severity: 'warning',
              toolName: tool.name,
              schemaPath: `${path}/additionalProperties`,
              message: 'Open or map-typed "additionalProperties" cannot be compiled in Anthropic Claude strict mode',
            });
          }
        }

        // 5. Object strictness checks
        const isObjectNode = hasJsonType(node, 'object') || isPlainObj(node['properties']);
        if (isObjectNode) {
          const props = isPlainObj(node['properties']) ? node['properties'] : {};
          const propNames = Object.keys(props);
          const reqList = Array.isArray(node['required'])
            ? node['required'].filter((x): x is string => typeof x === 'string')
            : [];
          const reqSet = new Set(reqList);

          if (enabled.has('mcp-2026-core')) {
            for (const r of reqList) {
              if (!Object.hasOwn(props, r)) {
                issues.push({
                  ruleId: 'MSB006',
                  dialect: 'mcp-2026-core',
                  severity: 'error',
                  toolName: tool.name,
                  schemaPath: `${path}/required`,
                  message: `Required property "${r}" is not declared in properties`,
                });
              }
            }
          }

          if (enabled.has('openai-strict')) {
            if (node['additionalProperties'] !== false) {
              issues.push({
                ruleId: 'MSB301',
                dialect: 'openai-strict',
                severity: 'error',
                toolName: tool.name,
                schemaPath: `${path}/additionalProperties`,
                message: 'OpenAI strict tool schemas require "additionalProperties: false" on every object node',
              });
            }
            const missingFromRequired = propNames.filter((p) => !reqSet.has(p));
            if (missingFromRequired.length > 0) {
              issues.push({
                ruleId: 'MSB302',
                dialect: 'openai-strict',
                severity: 'error',
                toolName: tool.name,
                schemaPath: `${path}/required`,
                message: `OpenAI strict mode requires all properties in "required" (use nullable type for optional fields: ${missingFromRequired.join(', ')})`,
              });
            }
          }

          for (const [propName, propSchema] of Object.entries(props)) {
            if (isPlainObj(propSchema)) {
              if (
                enforceDescriptionChecks &&
                requireDescriptions &&
                enabled.has('mcp-2026-core') &&
                propSchema['$ref'] === undefined &&
                (typeof propSchema['description'] !== 'string' || propSchema['description'].trim().length === 0)
              ) {
                issues.push({
                  ruleId: 'MSB007',
                  dialect: 'mcp-2026-core',
                  severity: 'warning',
                  toolName: tool.name,
                  schemaPath: `${path}/properties/${propName}`,
                  message: `Property "${propName}" is missing a description`,
                });
              }
              walk(propSchema, `${path}/properties/${propName}`, depth + 1);
            }
          }
        }

        // 6. Array items & prefixItems checks
        if (hasJsonType(node, 'array')) {
          const hasItems = node['items'] !== undefined;
          const hasPrefixItems = Array.isArray(node['prefixItems']) && node['prefixItems'].length > 0;
          if (!hasItems && !hasPrefixItems) {
            const strictArrayDialect: ClientDialect | undefined = enabled.has('openai-strict')
              ? 'openai-strict'
              : enabled.has('google-gemini')
                ? 'google-gemini'
                : enabled.has('google-gemini-openapi')
                  ? 'google-gemini-openapi'
                  : enabled.has('anthropic-strict')
                    ? 'anthropic-strict'
                    : undefined;
            if (strictArrayDialect) {
              issues.push({
                ruleId: 'MSB008',
                dialect: strictArrayDialect,
                severity: 'error',
                toolName: tool.name,
                schemaPath: `${path}/items`,
                message: 'Array schema is missing "items" (or non-empty "prefixItems"), which fails strict LLM function compilers',
              });
            } else if (enabled.has('mcp-2026-core')) {
              issues.push({
                ruleId: 'MSB008',
                dialect: 'mcp-2026-core',
                severity: 'warning',
                toolName: tool.name,
                schemaPath: `${path}/items`,
                message: 'Array schema omits "items" (valid in JSON Schema 2020-12, but recommended for cross-client compatibility)',
              });
            }
          }
          if (isPlainObj(node['items'])) {
            walk(node['items'], `${path}/items`, depth + 1);
          }
        }
        // Always traverse prefixItems & object-valued additionalProperties to catch circular JS refs even when type is omitted
        if (Array.isArray(node['prefixItems'])) {
          (node['prefixItems'] as unknown[]).forEach((itemSchema, idx) => {
            if (isPlainObj(itemSchema)) {
              walk(itemSchema, `${path}/prefixItems/${idx}`, depth + 1);
            }
          });
        }
        if (isPlainObj(node['additionalProperties'])) {
          walk(node['additionalProperties'], `${path}/additionalProperties`, depth + 1);
        }

        // 7. Combinator & conditional branches
        for (const comb of ['anyOf', 'oneOf', 'allOf'] as const) {
          if (Array.isArray(node[comb])) {
            if ((enabled.has('anthropic-claude') || enabled.has('anthropic-strict')) && depth > 5) {
              issues.push({
                ruleId: 'MSB401',
                dialect: 'anthropic-claude',
                severity: 'warning',
                toolName: tool.name,
                schemaPath: `${path}/${comb}`,
                message: `Deeply nested "${comb}" at depth ${depth} slows grammar compilation and increases hallucinated tool arguments`,
              });
            }
            (node[comb] as unknown[]).forEach((branch, idx) => {
              if (isPlainObj(branch)) {
                walk(branch, `${path}/${comb}/${idx}`, depth + 1);
              }
            });
          }
        }
        for (const condKw of ['not', 'if', 'then', 'else'] as const) {
          if (isPlainObj(node[condKw])) {
            walk(node[condKw], `${path}/${condKw}`, depth + 1);
          }
        }

        // 8. Proactively walk $defs / definitions so unreferenced local definitions are also validated
        for (const defContainer of ['$defs', 'definitions'] as const) {
          const defBlock = node[defContainer];
          if (isPlainObj(defBlock)) {
            for (const [defName, defSchema] of Object.entries(defBlock)) {
              if (isPlainObj(defSchema)) {
                const ptr = `#/${defContainer}/${encodeJsonPointerToken(defName)}`;
                if (!visitingRefs.has(ptr)) {
                  visitingRefs.add(ptr);
                  walk(defSchema, `${path}/${defContainer}/${defName}`, depth + 1);
                  visitingRefs.delete(ptr);
                }
              }
            }
          }
        }
        const prev = shallowestValidatedDepth.get(node);
        if (prev === undefined || depth < prev) shallowestValidatedDepth.set(node, depth);
      } finally {
        activeObjects.delete(node);
      }
    };

    walk(schemaRoot, rootPath, 1);
  };

  validateSchemaTree(root, '/inputSchema', true, enabledAll);

  // MCP outputSchema is validated by the MCP host against structuredContent, not sent as LLM input parameters
  if (tool.outputSchema !== undefined) {
    if (!isPlainObj(tool.outputSchema)) {
      issues.push({
        ruleId: 'MSB009',
        dialect: 'mcp-2026-core',
        severity: 'error',
        toolName: tool.name,
        schemaPath: '/outputSchema',
        message: 'outputSchema must be a JSON object when present',
      });
    } else {
      const outputDialects = new Set<ClientDialect>(['mcp-2026-core']);
      validateSchemaTree(tool.outputSchema, '/outputSchema', false, outputDialects);
    }
  }

  return issues;
}

function collectLocalDefinitions(root: Record<string, unknown>): Map<string, Record<string, unknown>> {
  const map = new Map<string, Record<string, unknown>>();
  map.set('#', root);
  for (const containerKey of ['$defs', 'definitions'] as const) {
    const block = root[containerKey];
    if (isPlainObj(block)) {
      for (const [name, schema] of Object.entries(block)) {
        if (isPlainObj(schema)) {
          map.set(`#/${containerKey}/${encodeJsonPointerToken(name)}`, schema);
        }
      }
    }
  }
  return map;
}

function isPlainObj(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}
