export type ClientDialect =
  | 'mcp-2026-core'
  | 'anthropic-claude'
  | 'anthropic-strict'
  | 'openai-strict'
  | 'google-gemini'
  | 'google-gemini-openapi';

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
}

export type DialectSeverity = 'error' | 'warning';

export interface DialectIssue {
  ruleId: string;
  dialect: ClientDialect;
  severity: DialectSeverity;
  toolName: string;
  schemaPath: string;
  message: string;
}

export interface ToolTokenBreakdown {
  name: string;
  nameTokens: number;
  descriptionTokens: number;
  inputSchemaTokens: number;
  outputSchemaTokens: number;
  framingOverheadTokens: number;
  totalTokens: number;
  propertyCount: number;
  maxDepth: number;
}

export interface BudgetPolicy {
  maxTotalTokens?: number;
  maxToolTokens?: number;
  maxToolCount?: number;
  maxSchemaDepth?: number;
  maxGrowthPercent?: number;
  maxGrowthTokens?: number;
  targetDialects?: ClientDialect[];
  requireDescriptions?: boolean;
}

export interface BudgetLockfileEntry {
  totalTokens: number;
  inputSchemaTokens: number;
  descriptionTokens: number;
  propertyCount: number;
  maxDepth: number;
  schemaHash: string;
}

export interface BudgetLockfile {
  version: 1;
  totalTokens: number;
  toolCount: number;
  tools: Record<string, BudgetLockfileEntry>;
}

export interface ToolBudgetDelta {
  name: string;
  status: 'added' | 'removed' | 'modified' | 'unchanged';
  beforeTokens: number;
  afterTokens: number;
  deltaTokens: number;
  deltaPercent: number | null;
}

export interface BudgetAuditReport {
  passed: boolean;
  totalTokens: number;
  toolCount: number;
  tools: ToolTokenBreakdown[];
  dialectIssues: DialectIssue[];
  budgetViolations: Array<{
    ruleId: string;
    severity: 'error' | 'warning';
    toolName?: string;
    message: string;
  }>;
  diff?: {
    beforeTotalTokens: number;
    afterTotalTokens: number;
    deltaTokens: number;
    deltaPercent: number | null;
    entries: ToolBudgetDelta[];
  };
}
