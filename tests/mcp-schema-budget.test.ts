import { execFile } from 'node:child_process';
import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { validateSarifLog } from 'ci-report-kit';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';
import {
  budgetReportToSarif,
  checkSchemaBudget,
  createBudgetLockfile,
  normalizeSchemaForOpenAiStrict,
  validateBudgetLockfile,
  defineAuditedMcpTool,
  diffBudgetLockfile,
  extractToolsFromPayload,
  formatMarkdownPrReport,
  measureToolTokens,
  type McpToolDefinition,
} from '../src/index.js';

const execFileAsync = promisify(execFile);

describe('mcp-schema-budget — cross-client dialect validation & token budgets', () => {
  it('catches recursive $ref cycles, root oneOf, missing array items, and Gemini patternProperties', () => {
    const brokenTools: McpToolDefinition[] = [
      {
        name: 'bad.tool.name!',
        description: '',
        inputSchema: {
          type: 'object',
          additionalProperties: false,
          oneOf: [{ required: ['a'] }, { required: ['b'] }],
          $defs: {
            Node: {
              type: 'object',
              additionalProperties: false,
              required: ['child'],
              properties: {
                child: { $ref: '#/$defs/Node' },
              },
            },
          },
          required: ['tree', 'tags', 'dynamicMap'],
          properties: {
            tree: { $ref: '#/$defs/Node' },
            tags: { type: 'array' },
            dynamicMap: {
              type: 'object',
              patternProperties: { '^x-': { type: 'string' } },
            },
          },
        },
      },
    ];

    const report = checkSchemaBudget(brokenTools);
    expect(report.passed).toBe(false);
    const ruleIds = report.dialectIssues.map((i) => i.ruleId);
    expect(ruleIds).toContain('MSB001'); // invalid MCP name (!)
    expect(ruleIds).toContain('MSB005'); // root oneOf
    expect(ruleIds).not.toContain('MSB102'); // Modern Gemini parametersJsonSchema supports local $ref
    expect(ruleIds).toContain('MSB104'); // cyclic $ref
    expect(ruleIds).toContain('MSB008'); // array missing items
    expect(ruleIds).toContain('MSB201'); // Gemini patternProperties

    const sarif = budgetReportToSarif(report);
    expect(validateSarifLog(sarif).valid).toBe(true);
  });

  it('fails checkSchemaBudget when targeting openai-strict or google-gemini on dialect-incompatible schemas and allows dotted MCP 2026 names in mcp-2026-core', () => {
    const dottedMcpTool: McpToolDefinition = {
      name: 'github.list_pull_requests',
      description: 'List pull requests',
      inputSchema: {
        type: 'object',
        properties: {
          repo: { type: 'string', description: 'Repository slug' },
        },
      },
    };

    // Valid under pure mcp-2026-core
    const mcpOnly = checkSchemaBudget([dottedMcpTool], { targetDialects: ['mcp-2026-core'] });
    expect(mcpOnly.passed).toBe(true);

    // Fails under openai-strict due to dotted name (MSB304), missing additionalProperties: false (MSB301), and optional property omitted from required (MSB302)
    const openAiCheck = checkSchemaBudget([dottedMcpTool], { targetDialects: ['openai-strict'] });
    expect(openAiCheck.passed).toBe(false);
    const openAiRules = openAiCheck.dialectIssues.filter((d) => d.severity === 'error').map((d) => d.ruleId);
    expect(openAiRules).toContain('MSB301');
    expect(openAiRules).toContain('MSB302');
    expect(openAiRules).toContain('MSB304');

    // Fails under google-gemini when $ref or map additionalProperties are used, or when outputSchema is invalid
    const geminiBad: McpToolDefinition = {
      name: 'gemini_bad',
      description: 'Uses local $ref and invalid outputSchema',
      inputSchema: {
        type: 'object',
        $defs: { Filter: { type: 'string' } },
        properties: {
          f: { $ref: '#/$defs/Filter' },
          bag: { type: 'object', additionalProperties: { type: 'string' }, description: 'Map bag' },
        },
      },
      outputSchema: {
        type: 'object',
        properties: {
          arr: { type: 'array' },
        },
      },
    };
    // Modern google-gemini (parametersJsonSchema) allows local $defs/$ref and map additionalProperties, while pure mcp-2026-core outputSchema untyped array is a non-blocking warning
    const modernGeminiCheck = checkSchemaBudget([geminiBad], { targetDialects: ['mcp-2026-core', 'google-gemini'] });
    expect(modernGeminiCheck.passed).toBe(true);
    expect(modernGeminiCheck.dialectIssues.some((d) => d.ruleId === 'MSB008' && d.severity === 'warning')).toBe(true);

    // Legacy google-gemini-openapi (FunctionDeclaration.parameters) rejects local $ref (MSB102) and map additionalProperties (MSB203)
    const legacyGeminiCheck = checkSchemaBudget([geminiBad], { targetDialects: ['mcp-2026-core', 'google-gemini-openapi'] });
    expect(legacyGeminiCheck.passed).toBe(false);
    const gemRules = legacyGeminiCheck.dialectIssues.filter((d) => d.severity === 'error').map((d) => d.ruleId);
    expect(gemRules).toContain('MSB102');
    expect(gemRules).toContain('MSB203');
  });

  it('tracks key-order-invariant lockfile hashes, rejects StandardSchemaV1-only validators without jsonSchema, and handles circular objects cleanly', () => {
    // Rejects StandardSchemaV1 validator lacking jsonSchema.input (e.g. Zod v3.24 without JSON Schema adapter)
    expect(() =>
      defineAuditedMcpTool({
        name: 'zod3_tool',
        inputSchema: {
          '~standard': {
            version: 1,
            vendor: 'zod',
            validate: (v: unknown) => ({ value: v }),
          },
        } as unknown as Record<string, unknown>,
      }),
    ).toThrow(TypeError);

    const v1ToolA = defineAuditedMcpTool({
      name: 'search_issues',
      description: 'Search repository issues by state and query string.',
      inputSchema: {
        '~standard': {
          version: 1,
          vendor: 'valibot-mock',
          jsonSchema: {
            input: () => ({
              type: 'object',
              additionalProperties: false,
              required: ['query', 'state'],
              properties: {
                query: { type: 'string', description: 'Search query keywords' },
                state: { type: 'string', enum: ['open', 'closed'], description: 'Issue state filter' },
              },
            }),
          },
        },
      },
    });

    // Identical schema with reversed object property & top-level key insertion order
    const v1ToolReordered: McpToolDefinition = {
      name: 'search_issues',
      description: 'Search repository issues by state and query string.',
      inputSchema: {
        properties: {
          state: { description: 'Issue state filter', enum: ['open', 'closed'], type: 'string' },
          query: { description: 'Search query keywords', type: 'string' },
        },
        required: ['query', 'state'],
        additionalProperties: false,
        type: 'object',
      },
    };

    const lockA = createBudgetLockfile([v1ToolA]);
    const lockB = createBudgetLockfile([v1ToolReordered]);
    expect(lockA.tools['search_issues']?.schemaHash).toBe(lockB.tools['search_issues']?.schemaHash);
    expect(diffBudgetLockfile(lockA, lockB).entries[0]?.status).toBe('unchanged');

    // Circular JS object throws clean TypeError
    const cyc: Record<string, unknown> = { type: 'object' };
    cyc['self'] = cyc;
    expect(() => measureToolTokens({ name: 'cyc', inputSchema: cyc })).toThrow(TypeError);

    const bloatedPayload = {
      result: {
        tools: [
          v1ToolA,
          {
            name: 'bloated_admin_tool',
            description: ' '.repeat(10) + 'Massive tool description '.repeat(30),
            inputSchema: {
              type: 'object',
              additionalProperties: false,
              required: ['payload'],
              properties: {
                payload: { type: 'string', description: 'Payload data '.repeat(25) },
              },
            },
          },
        ],
      },
    };

    const extracted = extractToolsFromPayload(bloatedPayload);
    const check = checkSchemaBudget(
      extracted,
      { maxGrowthPercent: 15, maxTotalTokens: lockA.totalTokens + 20 },
      lockA,
    );
    expect(check.passed).toBe(false);
    expect(check.diff?.deltaTokens).toBeGreaterThan(100);
    expect(check.budgetViolations.map((v) => v.ruleId)).toContain('MSB502');
    expect(check.budgetViolations.map((v) => v.ruleId)).toContain('MSB506');

    const md = formatMarkdownPrReport(check);
    expect(md).toContain('MCP Schema & Token Budget Report — FAILED');
    expect(md).toContain('`bloated_admin_tool`');
  });


  it('surfaces MSB104 on circular JS schemas in checkSchemaBudget, validates prefixItems/nullable arrays/RFC6901/#/$ref/Object.hasOwn, and guards missing outputSchema converters', () => {
    const cyc: Record<string, unknown> = { type: 'object', additionalProperties: false, properties: {} };
    (cyc['properties'] as Record<string, unknown>)['self'] = cyc;
    const cycReport = checkSchemaBudget([{ name: 'cyclic_js', description: 'cyclic', inputSchema: cyc }]);
    expect(cycReport.passed).toBe(false);
    expect(cycReport.dialectIssues.map((d) => d.ruleId)).toContain('MSB104');

    // Root '#' self-ref is MSB104 (cycle), RFC 6901 ~1 and ~0 resolve cleanly, and Object.prototype keys fail MSB006
    const pointerTool: McpToolDefinition = {
      name: 'pointer_test',
      description: 'Tests RFC 6901 and prototype pollution in required',
      inputSchema: {
        type: 'object',
        $defs: {
          'a/b': { type: 'string', description: 'slash def' },
          'c~d': { type: 'number', description: 'tilde def' },
        },
        required: ['toString'],
        properties: {
          slashProp: { $ref: '#/$defs/a~1b' },
          tildeProp: { $ref: '#/$defs/c~0d' },
          rootLoop: { $ref: '#' },
          nullableArrNoItems: { type: ['array', 'null'], description: 'missing items' },
          tupleWithBadElem: {
            type: 'array',
            description: 'tuple',
            prefixItems: [{ type: 'object', properties: { x: { type: 'string', description: 'x' } } }],
          },
        },
      },
    };
    const ptrReport = checkSchemaBudget([pointerTool], { targetDialects: ['mcp-2026-core', 'openai-strict'] });
    expect(ptrReport.passed).toBe(false);
    const ids = ptrReport.dialectIssues.map((i) => i.ruleId);
    expect(ids).not.toContain('MSB103'); // ~1 and ~0 resolved!
    expect(ids).not.toContain('MSB101'); // '#' is local, not external!
    expect(ids).toContain('MSB104'); // '#' root cycle
    expect(ids).toContain('MSB006'); // 'toString' not own property
    expect(ids).toContain('MSB008'); // nullable array missing items
    expect(ids).toContain('MSB301'); // prefixItems[0] missing additionalProperties: false

    // Missing jsonSchema.output throws TypeError when passed as outputSchema
    expect(() =>
      defineAuditedMcpTool({
        name: 'missing_out_conv',
        inputSchema: { type: 'object', properties: {} },
        outputSchema: {
          '~standard': {
            version: 1,
            vendor: 'input-only-mock',
            jsonSchema: { input: () => ({ type: 'object', properties: {} }) },
          },
        },
      }),
    ).toThrow(TypeError);
  });

  it('supports callable-function StandardJSONSchemaV1 validators (ArkType v3+), strictOpenAi normalization, full OpenAI/Claude/Gemini dialect rules, outputSchema isolation, and circular+baseline safety', async () => {
    const callableArkTypeMock = Object.assign(
      (data: unknown) => data,
      {
        '~standard': {
          version: 1 as const,
          vendor: 'arktype',
          jsonSchema: {
            input: () => ({
              type: 'object',
              properties: {
                city: { type: 'string', description: 'City name' },
                days: { type: 'integer', description: 'Forecast days' },
              },
              required: ['city'],
            }),
          },
        },
      },
    );

    const strictTool = defineAuditedMcpTool({
      name: 'get_forecast',
      description: 'Fetch weather forecast',
      inputSchema: callableArkTypeMock,
      strictOpenAi: true,
      outputSchema: {
        type: 'object',
        properties: { ok: { type: 'boolean' } },
      },
    });
    const strictCheck = checkSchemaBudget([strictTool]);
    expect(strictCheck.passed).toBe(true);
    expect(strictCheck.dialectIssues).toEqual([]);

    const baseLock = createBudgetLockfile([strictTool]);
    const cyc: Record<string, unknown> = { type: 'object', additionalProperties: false, properties: {} };
    (cyc['properties'] as Record<string, unknown>)['self'] = cyc;
    const cycWithBase = checkSchemaBudget([{ name: 'get_forecast', description: 'cyclic', inputSchema: cyc }], {}, baseLock);
    expect(cycWithBase.passed).toBe(false);
    expect(cycWithBase.dialectIssues.map((d) => d.ruleId)).toContain('MSB104');

    const dialectViolator: McpToolDefinition = {
      name: '9bad.name',
      description: 'Violates Claude/Gemini/OpenAI names and strict keywords',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['x', 'refProp'],
        $defs: {
          Target: { type: 'string', description: 'Target' },
          UnreferencedBroken: {
            type: 'object',
            properties: { u: { type: 'string', description: 'Unref' } },
          },
        },
        properties: {
          x: {
            type: 'string',
            description: 'Constrained string',
            minLength: 2,
            pattern: '^[a-z]+$',
            nullable: true,
          },
          refProp: {
            $ref: '#/$defs/Target',
            description: 'Sibling keyword next to $ref',
          },
        },
        dependentRequired: { x: [] },
      },
    };
    const dvReport = checkSchemaBudget([dialectViolator]);
    const dvRules = new Set(dvReport.dialectIssues.map((d) => d.ruleId));
    expect(dvRules.has('MSB204')).toBe(true);
    expect(dvRules.has('MSB402')).toBe(true);
    expect(dvRules.has('MSB303')).toBe(true);
    expect(dvRules.has('MSB305')).toBe(true);
    expect(dvRules.has('MSB301')).toBe(true);
    expect(dvRules.has('MSB403')).toBe(true);

    const dir = await mkdtemp(join(tmpdir(), 'msb-bad-base-'));
    try {
      const toolsFile = join(dir, 'tools.json');
      await writeFile(toolsFile, JSON.stringify({ tools: [strictTool] }), 'utf8');
      expect(await runCli(['check', toolsFile, '--baseline', toolsFile])).toBe(1);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('executes CLI with flags before positional file, rejects NaN numeric flags, and works via symlinked bin', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'msb-cli-'));
    try {
      const toolsFile = join(dir, 'tools.json');
      await writeFile(
        toolsFile,
        JSON.stringify({
          tools: [
            {
              name: 'get_time',
              description: 'Get current UTC time.',
              inputSchema: {
                type: 'object',
                additionalProperties: false,
                required: ['tz'],
                properties: {
                  tz: { type: 'string', description: 'IANA timezone' },
                },
              },
            },
          ],
        }),
        'utf8',
      );

      // Flags preceding <tools.json>
      expect(await runCli(['check', '--format', 'json', toolsFile])).toBe(0);
      // Invalid numeric budget flag must fail (not silently become NaN)
      expect(await runCli(['check', toolsFile, '--max-total', 'notanumber'])).toBe(1);
      expect(await runCli(['check', toolsFile, '--dialects', 'bogus-dialect'])).toBe(1);
      expect(await runCli(['check', toolsFile, '--max-totl', '1'])).toBe(1);
      expect(await runCli(['check', toolsFile, '--max-total=1'])).toBe(1);

      const symlinkBin = join(dir, 'mcp-schema-budget-bin');
      await symlink(resolve('dist/cli.js'), symlinkBin);
      const { stdout } = await execFileAsync(process.execPath, [symlinkBin, 'check', '--format', 'json', toolsFile]);
      const parsed = JSON.parse(stdout) as { passed: boolean; toolCount: number };
      expect(parsed.passed).toBe(true);
      expect(parsed.toolCount).toBe(1);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('handles __proto__/constructor tool names safely, rejects NaN lockfiles, survives circular additionalProperties, and normalizes conditional branches', () => {
    const protoLock = createBudgetLockfile([
      {
        name: '__proto__',
        description: 'Prototype key test',
        inputSchema: { type: 'object', additionalProperties: false, properties: {} },
      },
    ]);
    expect(Object.hasOwn(protoLock.tools, '__proto__')).toBe(true);
    expect(Object.keys(protoLock.tools)).toEqual(['__proto__']);

    const emptyLock = createBudgetLockfile([]);
    const diffCtor = diffBudgetLockfile(
      { version: 1, totalTokens: 0, toolCount: 0, tools: {} },
      createBudgetLockfile([
        {
          name: 'constructor',
          description: 'Ctor key test',
          inputSchema: { type: 'object', additionalProperties: false, properties: {} },
        },
      ]),
    );
    expect(diffCtor.entries[0]?.status).toBe('added');
    expect(Number.isFinite(diffCtor.entries[0]?.deltaTokens)).toBe(true);
    expect(() => validateBudgetLockfile({ ...emptyLock, totalTokens: Number.NaN })).toThrow();

    const circ: Record<string, unknown> = { type: 'object', properties: {} };
    circ['additionalProperties'] = circ;
    const circReport = checkSchemaBudget([{ name: 'circ_addprop', description: 'Circular', inputSchema: circ }]);
    expect(circReport.dialectIssues.some((i) => i.ruleId === 'MSB104')).toBe(true);

    const normalized = normalizeSchemaForOpenAiStrict({
      type: 'object',
      properties: { a: { type: 'string' } },
      if: { type: 'object', properties: { flag: { type: 'boolean' } } },
    });
    expect((normalized['if'] as Record<string, unknown>)['additionalProperties']).toBe(false);
    expect((normalized['if'] as Record<string, unknown>)['required']).toEqual(['flag']);
  });

  it('normalizes Zod v4-style constrained/enum/$ref schemas for OpenAI strict, rejects z.record() maps, flags missing inputSchema (MSB003), and enforces complete OpenAI & Anthropic strict keywords', () => {
    const zodV4Mock = {
      '~standard': {
        version: 1 as const,
        vendor: 'zod',
        jsonSchema: {
          input: () => ({
            $schema: 'https://json-schema.org/draft/2020-12/schema',
            type: 'object',
            $defs: {
              Tag: { type: 'string', minLength: 1, description: 'Tag label' },
            },
            properties: {
              email: {
                type: 'string',
                minLength: 3,
                format: 'email',
                pattern: '^.+@.+$',
              },
              status: {
                type: 'string',
                enum: ['open', 'closed'],
                description: 'Ticket state',
              },
              versionTag: {
                const: 'v1',
                description: 'Protocol constant',
              },
              primaryTag: {
                $ref: '#/$defs/Tag',
                description: 'Sibling description on $ref',
              },
            },
            required: ['email'],
          }),
        },
      },
    };

    const strictNormalizedTool = defineAuditedMcpTool({
      name: 'create_ticket',
      description: 'Create support ticket',
      inputSchema: zodV4Mock,
      strictOpenAi: true,
    });

    const fullAudit = checkSchemaBudget([strictNormalizedTool], {
      targetDialects: ['mcp-2026-core', 'anthropic-strict', 'openai-strict', 'google-gemini'],
    });
    expect(fullAudit.passed).toBe(true);
    expect(fullAudit.dialectIssues.filter((d) => d.severity === 'error')).toEqual([]);

    const props = (strictNormalizedTool.inputSchema['properties'] as Record<string, Record<string, unknown>>);
    expect(props['email']?.['format']).toBeUndefined();
    expect(props['email']?.['minLength']).toBeUndefined();
    expect(props['email']?.['pattern']).toBeUndefined();
    expect(String(props['email']?.['description'])).toContain('format="email"');
    expect(props['status']?.['type']).toEqual(['string', 'null']);
    expect(props['status']?.['enum']).toEqual(['open', 'closed', null]);
    expect(props['versionTag']?.['anyOf']).toBeDefined();
    expect(props['primaryTag']?.['anyOf']).toEqual([{ $ref: '#/$defs/Tag' }, { type: 'null' }]);

    // z.record() / map-typed additionalProperties throws explicit TypeError instead of silently destroying map keys
    expect(() =>
      normalizeSchemaForOpenAiStrict({
        type: 'object',
        properties: {
          metadata: {
            type: 'object',
            propertyNames: { type: 'string' },
            additionalProperties: { type: 'string' },
          },
        },
      }),
    ).toThrow(TypeError);

    // Missing inputSchema in payload surfaces MSB003 instead of fabricating an empty schema
    const missingSchemaTools = extractToolsFromPayload({ tools: [{ name: 'missing_schema', description: 'Broken' }] });
    const missingReport = checkSchemaBudget(missingSchemaTools, { targetDialects: ['mcp-2026-core'] });
    expect(missingReport.passed).toBe(false);
    expect(missingReport.dialectIssues.map((d) => d.ruleId)).toContain('MSB003');

    // Newly added OpenAI strict & Anthropic strict forbidden keywords
    const kwCheck = checkSchemaBudget(
      [
        {
          name: 'kw_violator',
          description: 'Tests newly enforced vendor keywords',
          inputSchema: {
            type: 'object',
            properties: {
              email: { type: 'string', format: 'email', description: 'Email' },
              score: { type: 'number', minimum: 0, maximum: 100, description: 'Score' },
              list: { type: 'array', items: { type: 'string' }, minItems: 2, contains: { type: 'string' }, description: 'List' },
            },
            required: ['email', 'score', 'list'],
          },
        },
      ],
      { targetDialects: ['openai-strict', 'anthropic-strict'] },
    );
    expect(kwCheck.passed).toBe(false);
    const oaiPaths = kwCheck.dialectIssues.filter((i) => i.dialect === 'openai-strict').map((i) => i.schemaPath);
    expect(oaiPaths).toContain('/inputSchema/properties/email/format');
    expect(oaiPaths).toContain('/inputSchema/properties/list/contains');
    const anthRules = kwCheck.dialectIssues.filter((i) => i.dialect === 'anthropic-strict');
    expect(anthRules.some((i) => i.ruleId === 'MSB405')).toBe(true); // missing additionalProperties: false
    expect(anthRules.some((i) => i.schemaPath === '/inputSchema/properties/score/minimum')).toBe(true);
    expect(anthRules.some((i) => i.schemaPath === '/inputSchema/properties/list/minItems')).toBe(true);
  });
});
