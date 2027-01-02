#!/usr/bin/env node

// src/cli.ts
import { realpathSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// node_modules/ci-report-kit/dist/fingerprint.js
var FNV_OFFSET_BASIS_64 = 0xcbf29ce484222325n;
var FNV_PRIME_64 = 0x100000001b3n;
var MASK_64 = 0xffffffffffffffffn;
function fnv1a64Hex(input) {
  const bytes = new TextEncoder().encode(input);
  let hash = FNV_OFFSET_BASIS_64;
  for (let i = 0; i < bytes.length; i++) {
    hash ^= BigInt(bytes[i]);
    hash = hash * FNV_PRIME_64 & MASK_64;
  }
  return hash.toString(16).padStart(16, "0");
}
function computeLineFingerprint(input) {
  const opts = typeof input === "string" ? { lineContent: input } : input;
  const canonicalLine = opts.lineContent.trim().replace(/\s+/g, " ");
  const payload = opts.ruleId ? `${opts.ruleId}\0${canonicalLine}` : canonicalLine;
  const scope = opts.scopeIndex ?? 1;
  return `${fnv1a64Hex(payload)}:${scope}`;
}
function stripFileScheme(raw) {
  let s = raw.trim().replace(/^file:\/\/localhost(?=\/|$)/i, "file://");
  if (s.startsWith("file:///")) {
    s = s.slice("file:///".length);
    if (!/^[A-Za-z]:/.test(s)) {
      s = "/" + s;
    }
  } else if (s.startsWith("file://")) {
    s = s.slice("file://".length);
  }
  return s;
}
function normalizeArtifactUri(rawPath, workspaceRoot) {
  let cleaned = stripFileScheme(rawPath).replace(/\\/g, "/");
  if (workspaceRoot) {
    let root = stripFileScheme(workspaceRoot).replace(/\\/g, "/").replace(/\/+$/, "");
    if (root.length > 0 && cleaned.startsWith(root + "/")) {
      cleaned = cleaned.slice(root.length + 1);
    } else if (cleaned === root) {
      cleaned = ".";
    }
  }
  cleaned = cleaned.replace(/^[A-Za-z]:\//, "");
  cleaned = cleaned.replace(/^\/+/, "");
  const parts = cleaned.split("/");
  const resolved = [];
  for (const part of parts) {
    if (!part || part === ".")
      continue;
    if (part === "..") {
      if (resolved.length > 0) {
        resolved.pop();
      }
      continue;
    }
    resolved.push(encodeUriSegment(part));
  }
  return resolved.length > 0 ? resolved.join("/") : "unknown";
}
function encodeUriSegment(segment) {
  let raw = segment;
  try {
    raw = decodeURIComponent(segment);
  } catch {
  }
  return encodeURIComponent(raw).replace(/%3A/gi, ":").replace(/%40/gi, "@");
}

// node_modules/ci-report-kit/dist/xml.js
function stripInvalidXml10Chars(input) {
  let out = "";
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code >= 55296 && code <= 56319) {
      const next = i + 1 < input.length ? input.charCodeAt(i + 1) : 0;
      if (next >= 56320 && next <= 57343) {
        out += input[i] + input[i + 1];
        i++;
      }
      continue;
    }
    if (code >= 56320 && code <= 57343) {
      continue;
    }
    if (code === 9 || code === 10 || code === 13 || code >= 32 && code <= 55295 || code >= 57344 && code <= 65533) {
      out += input[i];
    }
  }
  return out;
}
function escapeXmlText(input) {
  const clean = stripInvalidXml10Chars(input);
  return clean.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
function escapeXmlAttr(input) {
  return escapeXmlText(input).replace(/"/g, "&quot;").replace(/'/g, "&apos;").replace(/\n/g, "&#10;").replace(/\r/g, "&#13;").replace(/\t/g, "&#9;");
}

// node_modules/ci-report-kit/dist/sarif.js
var SARIF_SCHEMA_URL = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
var SarifBuilder = class {
  opts;
  rulesMap = /* @__PURE__ */ new Map();
  artifactsMap = /* @__PURE__ */ new Map();
  results = [];
  invocations = [];
  constructor(options) {
    if (!options.toolName || options.toolName.trim().length === 0) {
      throw new Error("SarifBuilder requires a non-empty toolName");
    }
    this.opts = options;
  }
  addRule(descriptor) {
    const existing = this.rulesMap.get(descriptor.id);
    if (existing) {
      existing.descriptor = { ...existing.descriptor, ...descriptor };
      return this;
    }
    this.rulesMap.set(descriptor.id, {
      index: this.rulesMap.size,
      descriptor: { ...descriptor }
    });
    return this;
  }
  addArtifact(uri, metadata) {
    const normalized = normalizeArtifactUri(uri, this.opts.workspaceRoot);
    const existing = this.artifactsMap.get(normalized);
    if (existing) {
      if (metadata) {
        existing.artifact = { ...existing.artifact, ...metadata, location: existing.artifact.location };
      }
      return existing.index;
    }
    const index = this.artifactsMap.size;
    this.artifactsMap.set(normalized, {
      index,
      artifact: {
        location: { uri: normalized, uriBaseId: "%SRCROOT%", index },
        ...metadata
      }
    });
    return index;
  }
  addInvocation(invocation) {
    this.invocations.push(invocation);
    return this;
  }
  addFinding(input) {
    let ruleEntry = this.rulesMap.get(input.ruleId);
    if (!ruleEntry) {
      this.addRule({ id: input.ruleId });
      ruleEntry = this.rulesMap.get(input.ruleId);
    }
    const result = {
      ruleId: input.ruleId,
      ruleIndex: ruleEntry.index,
      level: input.level ?? ruleEntry.descriptor.defaultConfiguration?.level ?? "warning",
      message: {
        text: input.message,
        ...input.markdownMessage ? { markdown: input.markdownMessage } : {}
      }
    };
    if (input.kind) {
      result.kind = input.kind;
    }
    if (input.file) {
      const normalizedUri = normalizeArtifactUri(input.file, this.opts.workspaceRoot);
      const artifactIndex = this.addArtifact(normalizedUri);
      const startLine = input.startLine !== void 0 ? Math.max(1, Math.trunc(input.startLine)) : void 0;
      const startColumn = input.startColumn !== void 0 ? Math.max(1, Math.trunc(input.startColumn)) : void 0;
      const endLine = input.endLine !== void 0 && startLine !== void 0 ? Math.max(startLine, Math.trunc(input.endLine)) : void 0;
      const endColumn = input.endColumn !== void 0 ? Math.max(endLine !== void 0 && startLine !== void 0 && endLine === startLine && startColumn !== void 0 ? startColumn : 1, Math.trunc(input.endColumn)) : void 0;
      result.locations = [
        {
          physicalLocation: {
            artifactLocation: {
              uri: normalizedUri,
              uriBaseId: "%SRCROOT%",
              index: artifactIndex
            },
            ...startLine !== void 0 ? {
              region: {
                startLine,
                ...startColumn !== void 0 ? { startColumn } : {},
                ...endLine !== void 0 ? { endLine } : {},
                ...endColumn !== void 0 ? { endColumn } : {},
                ...input.snippet !== void 0 ? { snippet: { text: input.snippet } } : {}
              }
            } : {}
          }
        }
      ];
    }
    const lineSource = input.lineContentForFingerprint ?? input.snippet;
    const partialFingerprints = {
      ...input.partialFingerprints ?? {}
    };
    if (!partialFingerprints["primaryLocationLineHash"] && lineSource !== void 0) {
      partialFingerprints["primaryLocationLineHash"] = computeLineFingerprint({
        lineContent: lineSource,
        ruleId: input.ruleId
      });
    }
    if (Object.keys(partialFingerprints).length > 0) {
      result.partialFingerprints = partialFingerprints;
    }
    if (input.fixes && input.fixes.length > 0) {
      result.fixes = input.fixes;
    }
    if (input.suppressions && input.suppressions.length > 0) {
      result.suppressions = input.suppressions;
    }
    if (input.properties && Object.keys(input.properties).length > 0) {
      result.properties = input.properties;
    }
    this.results.push(result);
    return this;
  }
  buildRun() {
    const rules = Array.from(this.rulesMap.values()).sort((a, b) => a.index - b.index).map((r) => r.descriptor);
    const artifacts = Array.from(this.artifactsMap.values()).sort((a, b) => a.index - b.index).map((a) => a.artifact);
    const run = {
      tool: {
        driver: {
          name: this.opts.toolName,
          ...this.opts.toolVersion ? { version: this.opts.toolVersion, semanticVersion: this.opts.toolVersion } : {},
          ...this.opts.informationUri ? { informationUri: this.opts.informationUri } : {},
          ...this.opts.organization ? { organization: this.opts.organization } : {},
          ...rules.length > 0 ? { rules } : {}
        }
      },
      results: this.results.map((r) => structuredClone(r)),
      columnKind: "utf16CodeUnits"
    };
    if (artifacts.length > 0) {
      run.artifacts = artifacts;
      run.originalUriBaseIds = {
        "%SRCROOT%": {
          description: { text: "Repository root directory" }
        }
      };
    }
    if (this.invocations.length > 0) {
      run.invocations = this.invocations.map((inv) => structuredClone(inv));
    }
    if (this.opts.automationId) {
      run.automationDetails = { id: this.opts.automationId };
    }
    return run;
  }
  build() {
    return {
      $schema: SARIF_SCHEMA_URL,
      version: "2.1.0",
      runs: [this.buildRun()]
    };
  }
};

// node_modules/ci-report-kit/dist/junit.js
var JUnitBuilder = class {
  name;
  suites = [];
  constructor(name) {
    this.name = name;
  }
  addSuite(input) {
    let failures = 0;
    let errors = 0;
    let skipped = 0;
    let computedTime = 0;
    for (const tc of input.testcases) {
      if (tc.failures && tc.failures.length > 0)
        failures++;
      if (tc.errors && tc.errors.length > 0)
        errors++;
      if (tc.skipped)
        skipped++;
      if (typeof tc.time === "number" && Number.isFinite(tc.time)) {
        computedTime += tc.time;
      }
    }
    this.suites.push({
      name: input.name,
      tests: input.testcases.length,
      failures,
      errors,
      skipped,
      time: input.time ?? Number(computedTime.toFixed(6)),
      ...input.timestamp ? { timestamp: input.timestamp } : {},
      ...input.hostname ? { hostname: input.hostname } : {},
      ...input.file ? { file: input.file } : {},
      ...input.properties ? { properties: input.properties } : {},
      testcases: input.testcases.map((tc) => structuredClone(tc)),
      ...input.systemOut !== void 0 ? { systemOut: input.systemOut } : {},
      ...input.systemErr !== void 0 ? { systemErr: input.systemErr } : {}
    });
    return this;
  }
  build() {
    let tests = 0;
    let failures = 0;
    let errors = 0;
    let skipped = 0;
    let time = 0;
    for (const s of this.suites) {
      tests += s.tests;
      failures += s.failures;
      errors += s.errors;
      skipped += s.skipped;
      time += s.time ?? 0;
    }
    return {
      ...this.name ? { name: this.name } : {},
      tests,
      failures,
      errors,
      skipped,
      time: Number(time.toFixed(6)),
      suites: this.suites.map((s) => structuredClone(s))
    };
  }
  toXml() {
    return serializeJUnit(this.build());
  }
};
function serializeJUnit(report) {
  const lines = ['<?xml version="1.0" encoding="UTF-8"?>'];
  const rootAttrs = [];
  if (report.name)
    rootAttrs.push(`name="${escapeXmlAttr(report.name)}"`);
  rootAttrs.push(`tests="${report.tests}"`);
  rootAttrs.push(`failures="${report.failures}"`);
  rootAttrs.push(`errors="${report.errors}"`);
  rootAttrs.push(`skipped="${report.skipped}"`);
  if (report.time !== void 0)
    rootAttrs.push(`time="${formatSeconds(report.time)}"`);
  lines.push(`<testsuites ${rootAttrs.join(" ")}>`);
  for (const suite of report.suites) {
    const suiteAttrs = [
      `name="${escapeXmlAttr(suite.name)}"`,
      `tests="${suite.tests}"`,
      `failures="${suite.failures}"`,
      `errors="${suite.errors}"`,
      `skipped="${suite.skipped}"`
    ];
    if (suite.time !== void 0)
      suiteAttrs.push(`time="${formatSeconds(suite.time)}"`);
    if (suite.timestamp)
      suiteAttrs.push(`timestamp="${escapeXmlAttr(suite.timestamp)}"`);
    if (suite.hostname)
      suiteAttrs.push(`hostname="${escapeXmlAttr(suite.hostname)}"`);
    if (suite.file)
      suiteAttrs.push(`file="${escapeXmlAttr(suite.file)}"`);
    lines.push(`  <testsuite ${suiteAttrs.join(" ")}>`);
    if (suite.properties && suite.properties.length > 0) {
      lines.push("    <properties>");
      for (const prop of suite.properties) {
        lines.push(`      <property name="${escapeXmlAttr(prop.name)}" value="${escapeXmlAttr(prop.value)}"/>`);
      }
      lines.push("    </properties>");
    }
    for (const tc of suite.testcases) {
      const tcAttrs = [`name="${escapeXmlAttr(tc.name)}"`];
      if (tc.classname)
        tcAttrs.push(`classname="${escapeXmlAttr(tc.classname)}"`);
      if (tc.time !== void 0)
        tcAttrs.push(`time="${formatSeconds(tc.time)}"`);
      if (tc.file)
        tcAttrs.push(`file="${escapeXmlAttr(tc.file)}"`);
      if (tc.line !== void 0)
        tcAttrs.push(`line="${tc.line}"`);
      if (tc.assertions !== void 0)
        tcAttrs.push(`assertions="${tc.assertions}"`);
      const hasChildren = Boolean(tc.skipped) || tc.failures !== void 0 && tc.failures.length > 0 || tc.errors !== void 0 && tc.errors.length > 0 || tc.systemOut !== void 0 || tc.systemErr !== void 0;
      if (!hasChildren) {
        lines.push(`    <testcase ${tcAttrs.join(" ")}/>`);
        continue;
      }
      lines.push(`    <testcase ${tcAttrs.join(" ")}>`);
      if (tc.skipped) {
        if (typeof tc.skipped === "object" && tc.skipped.message) {
          lines.push(`      <skipped message="${escapeXmlAttr(tc.skipped.message)}"/>`);
        } else {
          lines.push("      <skipped/>");
        }
      }
      for (const fail of tc.failures ?? []) {
        lines.push(renderFailureTag("failure", fail));
      }
      for (const err of tc.errors ?? []) {
        lines.push(renderFailureTag("error", err));
      }
      if (tc.systemOut !== void 0) {
        lines.push(`      <system-out>${escapeXmlText(tc.systemOut)}</system-out>`);
      }
      if (tc.systemErr !== void 0) {
        lines.push(`      <system-err>${escapeXmlText(tc.systemErr)}</system-err>`);
      }
      lines.push("    </testcase>");
    }
    if (suite.systemOut !== void 0) {
      lines.push(`    <system-out>${escapeXmlText(suite.systemOut)}</system-out>`);
    }
    if (suite.systemErr !== void 0) {
      lines.push(`    <system-err>${escapeXmlText(suite.systemErr)}</system-err>`);
    }
    lines.push("  </testsuite>");
  }
  lines.push("</testsuites>");
  return lines.join("\n") + "\n";
}
function renderFailureTag(tag, item) {
  const attrs = [`message="${escapeXmlAttr(item.message)}"`];
  if (item.type)
    attrs.push(`type="${escapeXmlAttr(item.type)}"`);
  if (item.details !== void 0 && item.details.length > 0) {
    return `      <${tag} ${attrs.join(" ")}>${escapeXmlText(item.details)}</${tag}>`;
  }
  return `      <${tag} ${attrs.join(" ")}/>`;
}
function formatSeconds(sec) {
  if (!Number.isFinite(sec) || sec < 0)
    return "0";
  return Number(sec.toFixed(6)).toString();
}

// node_modules/ci-report-kit/dist/convert.js
var LEVEL_RANK = {
  error: 3,
  warning: 2,
  note: 1,
  none: 0
};
var VALID_FAIL_ON_LEVELS = /* @__PURE__ */ new Set(["error", "warning", "note"]);
function sarifToJUnit(log, options) {
  const failOn = options?.failOnLevel ?? "warning";
  if (!VALID_FAIL_ON_LEVELS.has(failOn)) {
    throw new RangeError(`Invalid failOnLevel "${String(failOn)}"; expected "error", "warning", or "note"`);
  }
  const thresholdRank = LEVEL_RANK[failOn];
  const includePassing = options?.includePassingRules ?? true;
  const builder = new JUnitBuilder("SARIF Static Analysis");
  for (const run of log.runs) {
    const toolName = run.tool.driver.name;
    const cases = [];
    const triggeredRules = /* @__PURE__ */ new Set();
    for (const res of run.results) {
      const effectiveRuleId = res.ruleId ?? (res.ruleIndex !== void 0 ? run.tool.driver.rules?.[res.ruleIndex]?.id : void 0) ?? "unknown-rule";
      triggeredRules.add(effectiveRuleId);
      const loc = res.locations?.[0]?.physicalLocation;
      const uri = loc?.artifactLocation.uri;
      const line = loc?.region?.startLine;
      const col = loc?.region?.startColumn;
      const locLabel = uri ? `${uri}${line ? `:${line}` : ""}${col ? `:${col}` : ""}` : "global";
      const level = res.level ?? "warning";
      const isSuppressed = Boolean(res.suppressions && res.suppressions.length > 0);
      if (isSuppressed) {
        cases.push({
          name: `[${effectiveRuleId}] ${locLabel}`,
          classname: `${toolName}.${effectiveRuleId}`,
          ...uri ? { file: uri } : {},
          ...line !== void 0 ? { line } : {},
          skipped: { message: "Suppressed finding" }
        });
        continue;
      }
      const shouldFail = LEVEL_RANK[level] >= thresholdRank && res.kind !== "pass" && res.kind !== "notApplicable";
      if (shouldFail) {
        const detailsLines = [
          `Rule: ${effectiveRuleId}`,
          `Severity: ${level}`,
          `Location: ${locLabel}`,
          `Message: ${res.message.text}`
        ];
        if (loc?.region?.snippet?.text) {
          detailsLines.push(`Snippet: ${loc.region.snippet.text}`);
        }
        cases.push({
          name: `[${effectiveRuleId}] ${locLabel}`,
          classname: `${toolName}.${effectiveRuleId}`,
          ...uri ? { file: uri } : {},
          ...line !== void 0 ? { line } : {},
          failures: [
            {
              message: res.message.text,
              type: `${level}:${effectiveRuleId}`,
              details: detailsLines.join("\n")
            }
          ]
        });
      } else {
        cases.push({
          name: `[${effectiveRuleId}] ${locLabel}`,
          classname: `${toolName}.${effectiveRuleId}`,
          ...uri ? { file: uri } : {},
          ...line !== void 0 ? { line } : {}
        });
      }
    }
    if (includePassing) {
      for (const rule of run.tool.driver.rules ?? []) {
        if (!triggeredRules.has(rule.id)) {
          cases.push({
            name: `[${rule.id}] 0 findings`,
            classname: `${toolName}.${rule.id}`
          });
        }
      }
    }
    builder.addSuite({
      name: toolName,
      testcases: cases
    });
  }
  return builder.build();
}

// src/tokenizer.ts
var MAX_SCHEMA_DEPTH = 128;
var IDENTIFIER_SPLIT_RE = /([a-z0-9])([A-Z])|([A-Z]+)([A-Z][a-z])|[_\-./:\\]+/g;
var TOKEN_CHUNK_RE = /[A-Za-z]+|\d{1,3}|[^\sA-Za-z\d]/g;
function compareCodePoint(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}
function canonicalJsonStringify(value) {
  const stack = /* @__PURE__ */ new Set();
  const serialize = (val, depth) => {
    if (val === null || val === void 0) return "null";
    if (typeof val === "boolean" || typeof val === "number") {
      return Number.isFinite(val) || typeof val === "boolean" ? JSON.stringify(val) : "null";
    }
    if (typeof val === "string") return JSON.stringify(val);
    if (typeof val !== "object") return JSON.stringify(String(val));
    if (stack.has(val)) {
      throw new TypeError("Cannot serialize circular object reference in MCP tool schema");
    }
    if (depth > MAX_SCHEMA_DEPTH) {
      throw new RangeError(`MCP tool schema exceeds maximum nesting depth (${MAX_SCHEMA_DEPTH})`);
    }
    stack.add(val);
    try {
      if (Array.isArray(val)) {
        return `[${val.map((item) => serialize(item, depth + 1)).join(",")}]`;
      }
      const rec = val;
      const keys = Object.keys(rec).filter((k) => rec[k] !== void 0).sort(compareCodePoint);
      return `{${keys.map((k) => `${JSON.stringify(k)}:${serialize(rec[k], depth + 1)}`).join(",")}}`;
    } finally {
      stack.delete(val);
    }
  };
  return serialize(value, 1);
}
function estimateTextTokens(text) {
  if (!text) return 0;
  const normalized = text.replace(IDENTIFIER_SPLIT_RE, (_m, a, b, c, d) => {
    if (a && b) return `${a} ${b}`;
    if (c && d) return `${c} ${d}`;
    return " ";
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
function estimateJsonSchemaTokens(schema) {
  if (!schema) return 0;
  const compact = canonicalJsonStringify(schema);
  return estimateTextTokens(compact);
}
var SINGLE_SCHEMA_KEYWORDS = /* @__PURE__ */ new Set([
  "items",
  "additionalProperties",
  "not",
  "if",
  "then",
  "else",
  "contains",
  "propertyNames",
  "unevaluatedProperties",
  "unevaluatedItems"
]);
var ARRAY_SCHEMA_KEYWORDS = /* @__PURE__ */ new Set(["anyOf", "oneOf", "allOf", "prefixItems"]);
var DEF_MAP_KEYWORDS = /* @__PURE__ */ new Set(["$defs", "definitions", "dependentSchemas"]);
var PROP_MAP_KEYWORDS = /* @__PURE__ */ new Set(["properties", "patternProperties"]);
function measureSchemaStats(schema) {
  let propertyCount = 0;
  let maxDepth = 0;
  const seen = /* @__PURE__ */ new WeakSet();
  const work = [{ node: schema, depth: 1 }];
  while (work.length > 0) {
    const { node, depth } = work.pop();
    if (typeof node !== "object" || node === null) continue;
    if (seen.has(node)) continue;
    seen.add(node);
    if (depth > maxDepth) maxDepth = depth;
    if (Array.isArray(node)) {
      for (const item of node) {
        work.push({ node: item, depth: depth + 1 });
      }
      continue;
    }
    const rec = node;
    for (const [k, val] of Object.entries(rec)) {
      if (PROP_MAP_KEYWORDS.has(k)) {
        if (typeof val === "object" && val !== null && !Array.isArray(val)) {
          for (const propSchema of Object.values(val)) {
            propertyCount++;
            work.push({ node: propSchema, depth: depth + 1 });
          }
        }
      } else if (SINGLE_SCHEMA_KEYWORDS.has(k)) {
        work.push({ node: val, depth: depth + 1 });
      } else if (ARRAY_SCHEMA_KEYWORDS.has(k)) {
        if (Array.isArray(val)) {
          for (const branch of val) {
            work.push({ node: branch, depth: depth + 1 });
          }
        }
      } else if (DEF_MAP_KEYWORDS.has(k)) {
        if (typeof val === "object" && val !== null && !Array.isArray(val)) {
          for (const defVal of Object.values(val)) {
            work.push({ node: defVal, depth: depth + 1 });
          }
        }
      }
    }
  }
  return { propertyCount, maxDepth };
}
function measureToolTokens(tool) {
  const validInput = typeof tool.inputSchema === "object" && tool.inputSchema !== null && !Array.isArray(tool.inputSchema) ? tool.inputSchema : void 0;
  const validOutput = typeof tool.outputSchema === "object" && tool.outputSchema !== null && !Array.isArray(tool.outputSchema) ? tool.outputSchema : void 0;
  const nameTokens = Math.max(1, estimateTextTokens(tool.name));
  const descriptionTokens = estimateTextTokens(tool.description ?? "");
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
    totalTokens: nameTokens + descriptionTokens + inputSchemaTokens + outputSchemaTokens + framingOverheadTokens,
    propertyCount: stats.propertyCount,
    maxDepth: stats.maxDepth
  };
}

// src/dialects.ts
var DEFAULT_DIALECTS = [
  "mcp-2026-core",
  "anthropic-claude",
  "openai-strict",
  "google-gemini"
];
var ALL_DIALECTS = [
  "mcp-2026-core",
  "anthropic-claude",
  "anthropic-strict",
  "openai-strict",
  "google-gemini",
  "google-gemini-openapi"
];
var MCP_TOOL_NAME_RE = /^[A-Za-z0-9_.-]{1,128}$/;
var OPENAI_TOOL_NAME_RE = /^[A-Za-z0-9_-]{1,64}$/;
var ANTHROPIC_TOOL_NAME_RE = /^[A-Za-z0-9_-]{1,128}$/;
var GEMINI_TOOL_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;
var OPENAI_STRICT_FORBIDDEN_KEYWORDS = [
  "oneOf",
  "allOf",
  "not",
  "if",
  "then",
  "else",
  "dependentRequired",
  "dependentSchemas",
  "patternProperties",
  "propertyNames",
  "unevaluatedProperties",
  "minProperties",
  "maxProperties",
  "format",
  "minLength",
  "maxLength",
  "pattern",
  "minimum",
  "maximum",
  "exclusiveMinimum",
  "exclusiveMaximum",
  "multipleOf",
  "minItems",
  "maxItems",
  "uniqueItems",
  "unevaluatedItems",
  "contains",
  "minContains",
  "maxContains"
];
var ANTHROPIC_UNSUPPORTED_KEYWORDS = [
  "oneOf",
  "not",
  "nullable",
  "if",
  "then",
  "else",
  "dependentRequired",
  "dependentSchemas",
  "patternProperties",
  "propertyNames",
  "unevaluatedProperties",
  "minProperties",
  "maxProperties",
  "minimum",
  "maximum",
  "exclusiveMinimum",
  "exclusiveMaximum",
  "multipleOf",
  "maxItems",
  "uniqueItems",
  "unevaluatedItems",
  "contains",
  "minContains",
  "maxContains"
];
function hasJsonType(node, expected) {
  const t = node["type"];
  return t === expected || Array.isArray(t) && t.includes(expected);
}
function encodeJsonPointerToken(token) {
  return token.replace(/~/g, "~0").replace(/\//g, "~1");
}
function resolveJsonPointer(root, pointer) {
  if (pointer === "#") return root;
  if (!pointer.startsWith("#/")) return void 0;
  const parts = pointer.slice(2).split("/").map((seg) => seg.replace(/~1/g, "/").replace(/~0/g, "~"));
  let curr = root;
  for (const part of parts) {
    if (!isPlainObj(curr) || !Object.hasOwn(curr, part)) {
      return void 0;
    }
    curr = curr[part];
  }
  return isPlainObj(curr) ? curr : void 0;
}
function validateToolDialects(tool, dialects = DEFAULT_DIALECTS, requireDescriptions = true) {
  const issues = [];
  const enabledAll = new Set(dialects);
  if (enabledAll.has("mcp-2026-core")) {
    if (!MCP_TOOL_NAME_RE.test(tool.name)) {
      issues.push({
        ruleId: "MSB001",
        dialect: "mcp-2026-core",
        severity: "error",
        toolName: tool.name,
        schemaPath: "/name",
        message: `Tool name "${tool.name}" must match /^[A-Za-z0-9_.-]{1,128}$/ per MCP specification`
      });
    }
    if (requireDescriptions && (!tool.description || tool.description.trim().length === 0)) {
      issues.push({
        ruleId: "MSB002",
        dialect: "mcp-2026-core",
        severity: "warning",
        toolName: tool.name,
        schemaPath: "/description",
        message: `Tool "${tool.name}" has an empty description, degrading tool selection accuracy`
      });
    }
  }
  if (enabledAll.has("openai-strict") && !OPENAI_TOOL_NAME_RE.test(tool.name)) {
    issues.push({
      ruleId: "MSB304",
      dialect: "openai-strict",
      severity: "error",
      toolName: tool.name,
      schemaPath: "/name",
      message: `OpenAI function names must match /^[A-Za-z0-9_-]{1,64}$/ (found "${tool.name}")`
    });
  }
  const hasAnthropic = enabledAll.has("anthropic-claude") || enabledAll.has("anthropic-strict");
  const anthropicDialect = enabledAll.has("anthropic-strict") ? "anthropic-strict" : "anthropic-claude";
  if (hasAnthropic && !ANTHROPIC_TOOL_NAME_RE.test(tool.name)) {
    issues.push({
      ruleId: "MSB402",
      dialect: anthropicDialect,
      severity: "error",
      toolName: tool.name,
      schemaPath: "/name",
      message: `Anthropic Claude tool names must match /^[A-Za-z0-9_-]{1,128}$/ (found "${tool.name}")`
    });
  }
  const hasGemini = enabledAll.has("google-gemini") || enabledAll.has("google-gemini-openapi");
  const geminiDialect = enabledAll.has("google-gemini") ? "google-gemini" : "google-gemini-openapi";
  if (hasGemini && !GEMINI_TOOL_NAME_RE.test(tool.name)) {
    issues.push({
      ruleId: "MSB204",
      dialect: geminiDialect,
      severity: "error",
      toolName: tool.name,
      schemaPath: "/name",
      message: `Gemini FunctionDeclaration names must match /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/ (found "${tool.name}")`
    });
  }
  const root = tool.inputSchema;
  if (!isPlainObj(root)) {
    issues.push({
      ruleId: "MSB003",
      dialect: "mcp-2026-core",
      severity: "error",
      toolName: tool.name,
      schemaPath: "/inputSchema",
      message: "inputSchema must be a JSON object"
    });
    return issues;
  }
  if (enabledAll.has("mcp-2026-core") && root["type"] !== "object") {
    issues.push({
      ruleId: "MSB004",
      dialect: "mcp-2026-core",
      severity: "error",
      toolName: tool.name,
      schemaPath: "/inputSchema/type",
      message: `MCP root inputSchema.type must be "object" (found ${JSON.stringify(root["type"])})`
    });
  }
  if (hasAnthropic || enabledAll.has("openai-strict")) {
    for (const rootComb of ["oneOf", "anyOf", "allOf"]) {
      if (root[rootComb] !== void 0) {
        const dialect = hasAnthropic ? anthropicDialect : "openai-strict";
        issues.push({
          ruleId: "MSB005",
          dialect,
          severity: "error",
          toolName: tool.name,
          schemaPath: `/inputSchema/${rootComb}`,
          message: `Root-level "${rootComb}" on inputSchema is rejected by strict Claude and OpenAI function-calling parsers`
        });
      }
    }
  }
  const validateSchemaTree = (schemaRoot, rootPath, enforceDescriptionChecks, enabled) => {
    const defs = collectLocalDefinitions(schemaRoot);
    const visitingRefs = /* @__PURE__ */ new Set();
    const activeObjects = /* @__PURE__ */ new WeakSet();
    const deepestValidatedDepth = /* @__PURE__ */ new WeakMap();
    const walk = (node, path, depth) => {
      if (activeObjects.has(node)) {
        issues.push({
          ruleId: "MSB104",
          dialect: "mcp-2026-core",
          severity: "error",
          toolName: tool.name,
          schemaPath: path,
          message: "Direct circular JavaScript object reference in schema"
        });
        return;
      }
      if (depth > MAX_SCHEMA_DEPTH) {
        issues.push({
          ruleId: "MSB105",
          dialect: "mcp-2026-core",
          severity: "error",
          toolName: tool.name,
          schemaPath: path,
          message: `Schema nesting depth exceeds maximum safe limit (${MAX_SCHEMA_DEPTH})`
        });
        return;
      }
      const prevMaxDepth = deepestValidatedDepth.get(node);
      if (prevMaxDepth !== void 0 && depth <= prevMaxDepth) {
        return;
      }
      const alreadyValidatedStructure = prevMaxDepth !== void 0;
      deepestValidatedDepth.set(node, depth);
      activeObjects.add(node);
      const pushNodeIssue = (issue) => {
        if (!alreadyValidatedStructure) {
          issues.push(issue);
        } else if ((issue.ruleId === "MSB306" || issue.ruleId === "MSB401") && prevMaxDepth <= 5) {
          issues.push(issue);
        }
      };
      try {
        if (typeof node["$ref"] === "string") {
          const ref = node["$ref"];
          const siblingKeys = Object.keys(node).filter((k) => k !== "$ref");
          if (enabled.has("openai-strict") && siblingKeys.length > 0) {
            pushNodeIssue({
              ruleId: "MSB305",
              dialect: "openai-strict",
              severity: "error",
              toolName: tool.name,
              schemaPath: `${path}/$ref`,
              message: `OpenAI strict schemas reject sibling keywords alongside "$ref" (found: ${siblingKeys.join(", ")})`
            });
          }
          const isLocalPointer = ref === "#" || ref.startsWith("#/");
          const treeHasGemini = enabled.has("google-gemini") || enabled.has("google-gemini-openapi");
          const treeGeminiDialect = enabled.has("google-gemini") ? "google-gemini" : "google-gemini-openapi";
          if (!isLocalPointer) {
            if (treeHasGemini || enabled.has("mcp-2026-core")) {
              pushNodeIssue({
                ruleId: "MSB101",
                dialect: treeHasGemini ? treeGeminiDialect : "mcp-2026-core",
                severity: "error",
                toolName: tool.name,
                schemaPath: `${path}/$ref`,
                message: `External $ref "${ref}" is unsupported by LLM tool parsers; inline all definitions`
              });
            }
            return;
          }
          if (enabled.has("google-gemini-openapi")) {
            pushNodeIssue({
              ruleId: "MSB102",
              dialect: "google-gemini-openapi",
              severity: "error",
              toolName: tool.name,
              schemaPath: `${path}/$ref`,
              message: `Legacy Gemini OpenAPI functionDeclarations.parameters rejects $ref ("${ref}"); use parametersJsonSchema or inline definitions`
            });
          }
          const target = defs.get(ref) ?? resolveJsonPointer(schemaRoot, ref);
          if (!target) {
            if (enabled.has("mcp-2026-core")) {
              pushNodeIssue({
                ruleId: "MSB103",
                dialect: "mcp-2026-core",
                severity: "error",
                toolName: tool.name,
                schemaPath: `${path}/$ref`,
                message: `Unresolved JSON Pointer $ref "${ref}"`
              });
            }
            return;
          }
          if (visitingRefs.has(ref) || activeObjects.has(target)) {
            pushNodeIssue({
              ruleId: "MSB104",
              dialect: "mcp-2026-core",
              severity: "error",
              toolName: tool.name,
              schemaPath: `${path}/$ref`,
              message: `Cyclic/recursive $ref "${ref}" causes schema rejection in OpenAI Strict, Gemini, and Claude tool compilers`
            });
            return;
          }
          visitingRefs.add(ref);
          walk(target, `${path}->$ref`, depth + 1);
          visitingRefs.delete(ref);
        }
        if (enabled.has("google-gemini") || enabled.has("google-gemini-openapi")) {
          const gemD = enabled.has("google-gemini") ? "google-gemini" : "google-gemini-openapi";
          if (node["patternProperties"] !== void 0) {
            pushNodeIssue({
              ruleId: "MSB201",
              dialect: gemD,
              severity: "error",
              toolName: tool.name,
              schemaPath: `${path}/patternProperties`,
              message: 'Gemini tool declarations reject "patternProperties"'
            });
          }
          if (Array.isArray(node["enum"]) && node["enum"].length === 0) {
            pushNodeIssue({
              ruleId: "MSB202",
              dialect: gemD,
              severity: "error",
              toolName: tool.name,
              schemaPath: `${path}/enum`,
              message: 'Empty "enum" array is invalid in Gemini and OpenAI tool schemas'
            });
          }
          if (enabled.has("google-gemini-openapi") && (isPlainObj(node["additionalProperties"]) || node["additionalProperties"] === true)) {
            pushNodeIssue({
              ruleId: "MSB203",
              dialect: "google-gemini-openapi",
              severity: "error",
              toolName: tool.name,
              schemaPath: `${path}/additionalProperties`,
              message: 'Legacy Gemini OpenAPI parameters reject open or map-typed "additionalProperties" schemas'
            });
          }
        }
        if (enabled.has("openai-strict")) {
          if (depth > 5) {
            pushNodeIssue({
              ruleId: "MSB306",
              dialect: "openai-strict",
              severity: "warning",
              toolName: tool.name,
              schemaPath: path,
              message: `Schema nesting depth ${depth} exceeds OpenAI Structured Outputs recommended 5-level object nesting limit`
            });
          }
          for (const kw of OPENAI_STRICT_FORBIDDEN_KEYWORDS) {
            if (node[kw] !== void 0) {
              if (depth === 1 && (kw === "oneOf" || kw === "allOf")) continue;
              pushNodeIssue({
                ruleId: "MSB303",
                dialect: "openai-strict",
                severity: "error",
                toolName: tool.name,
                schemaPath: `${path}/${kw}`,
                message: `OpenAI strict structured outputs reject keyword "${kw}"`
              });
            }
          }
        }
        if (enabled.has("anthropic-claude") || enabled.has("anthropic-strict")) {
          const anthD = enabled.has("anthropic-strict") ? "anthropic-strict" : "anthropic-claude";
          for (const kw of ANTHROPIC_UNSUPPORTED_KEYWORDS) {
            if (node[kw] !== void 0) {
              if (depth === 1 && kw === "oneOf") continue;
              pushNodeIssue({
                ruleId: "MSB403",
                dialect: anthD,
                severity: "error",
                toolName: tool.name,
                schemaPath: `${path}/${kw}`,
                message: `Anthropic Claude structured tool schemas reject keyword "${kw}"`
              });
            }
          }
          if (typeof node["minItems"] === "number" && node["minItems"] > 1) {
            pushNodeIssue({
              ruleId: "MSB403",
              dialect: anthD,
              severity: "error",
              toolName: tool.name,
              schemaPath: `${path}/minItems`,
              message: `Anthropic Claude structured tool schemas only support "minItems" of 0 or 1 (found ${node["minItems"]})`
            });
          }
          if (node["anyOf"] !== void 0 && (node["type"] !== void 0 || node["properties"] !== void 0)) {
            pushNodeIssue({
              ruleId: "MSB404",
              dialect: anthD,
              severity: "error",
              toolName: tool.name,
              schemaPath: `${path}/anyOf`,
              message: 'Anthropic Claude tool schemas reject combining "anyOf" with sibling "type" or "properties"'
            });
          }
          if (enabled.has("anthropic-strict")) {
            const isObjHere = hasJsonType(node, "object") || isPlainObj(node["properties"]);
            if (isObjHere && node["additionalProperties"] !== false) {
              pushNodeIssue({
                ruleId: "MSB405",
                dialect: "anthropic-strict",
                severity: "error",
                toolName: tool.name,
                schemaPath: `${path}/additionalProperties`,
                message: 'Anthropic Claude strict: true tool schemas require "additionalProperties: false" on every object node'
              });
            }
          } else if (node["additionalProperties"] === true || isPlainObj(node["additionalProperties"])) {
            pushNodeIssue({
              ruleId: "MSB405",
              dialect: "anthropic-claude",
              severity: "warning",
              toolName: tool.name,
              schemaPath: `${path}/additionalProperties`,
              message: 'Open or map-typed "additionalProperties" cannot be compiled in Anthropic Claude strict mode'
            });
          }
        }
        const isObjectNode = hasJsonType(node, "object") || isPlainObj(node["properties"]);
        if (isObjectNode) {
          const props = isPlainObj(node["properties"]) ? node["properties"] : {};
          const propNames = Object.keys(props);
          const reqList = Array.isArray(node["required"]) ? node["required"].filter((x) => typeof x === "string") : [];
          const reqSet = new Set(reqList);
          if (enabled.has("mcp-2026-core")) {
            for (const r of reqList) {
              if (!Object.hasOwn(props, r)) {
                pushNodeIssue({
                  ruleId: "MSB006",
                  dialect: "mcp-2026-core",
                  severity: "error",
                  toolName: tool.name,
                  schemaPath: `${path}/required`,
                  message: `Required property "${r}" is not declared in properties`
                });
              }
            }
          }
          if (enabled.has("openai-strict")) {
            if (node["additionalProperties"] !== false) {
              pushNodeIssue({
                ruleId: "MSB301",
                dialect: "openai-strict",
                severity: "error",
                toolName: tool.name,
                schemaPath: `${path}/additionalProperties`,
                message: 'OpenAI strict tool schemas require "additionalProperties: false" on every object node'
              });
            }
            const missingFromRequired = propNames.filter((p) => !reqSet.has(p));
            if (missingFromRequired.length > 0) {
              pushNodeIssue({
                ruleId: "MSB302",
                dialect: "openai-strict",
                severity: "error",
                toolName: tool.name,
                schemaPath: `${path}/required`,
                message: `OpenAI strict mode requires all properties in "required" (use nullable type for optional fields: ${missingFromRequired.join(", ")})`
              });
            }
          }
          for (const [propName, propSchema] of Object.entries(props)) {
            if (isPlainObj(propSchema)) {
              if (enforceDescriptionChecks && requireDescriptions && enabled.has("mcp-2026-core") && propSchema["$ref"] === void 0 && (typeof propSchema["description"] !== "string" || propSchema["description"].trim().length === 0)) {
                pushNodeIssue({
                  ruleId: "MSB007",
                  dialect: "mcp-2026-core",
                  severity: "warning",
                  toolName: tool.name,
                  schemaPath: `${path}/properties/${propName}`,
                  message: `Property "${propName}" is missing a description`
                });
              }
              walk(propSchema, `${path}/properties/${propName}`, depth + 1);
            }
          }
        }
        if (hasJsonType(node, "array")) {
          const hasItems = node["items"] !== void 0;
          const hasPrefixItems = Array.isArray(node["prefixItems"]) && node["prefixItems"].length > 0;
          if (!hasItems && !hasPrefixItems) {
            const strictArrayDialect = enabled.has("openai-strict") ? "openai-strict" : enabled.has("google-gemini") ? "google-gemini" : enabled.has("google-gemini-openapi") ? "google-gemini-openapi" : enabled.has("anthropic-strict") ? "anthropic-strict" : void 0;
            if (strictArrayDialect) {
              pushNodeIssue({
                ruleId: "MSB008",
                dialect: strictArrayDialect,
                severity: "error",
                toolName: tool.name,
                schemaPath: `${path}/items`,
                message: 'Array schema is missing "items" (or non-empty "prefixItems"), which fails strict LLM function compilers'
              });
            } else if (enabled.has("mcp-2026-core")) {
              pushNodeIssue({
                ruleId: "MSB008",
                dialect: "mcp-2026-core",
                severity: "warning",
                toolName: tool.name,
                schemaPath: `${path}/items`,
                message: 'Array schema omits "items" (valid in JSON Schema 2020-12, but recommended for cross-client compatibility)'
              });
            }
          }
          if (isPlainObj(node["items"])) {
            walk(node["items"], `${path}/items`, depth + 1);
          }
        }
        if (Array.isArray(node["prefixItems"])) {
          node["prefixItems"].forEach((itemSchema, idx) => {
            if (isPlainObj(itemSchema)) {
              walk(itemSchema, `${path}/prefixItems/${idx}`, depth + 1);
            }
          });
        }
        if (isPlainObj(node["additionalProperties"])) {
          walk(node["additionalProperties"], `${path}/additionalProperties`, depth + 1);
        }
        for (const comb of ["anyOf", "oneOf", "allOf"]) {
          if (Array.isArray(node[comb])) {
            if ((enabled.has("anthropic-claude") || enabled.has("anthropic-strict")) && depth > 5) {
              pushNodeIssue({
                ruleId: "MSB401",
                dialect: "anthropic-claude",
                severity: "warning",
                toolName: tool.name,
                schemaPath: `${path}/${comb}`,
                message: `Deeply nested "${comb}" at depth ${depth} slows grammar compilation and increases hallucinated tool arguments`
              });
            }
            node[comb].forEach((branch, idx) => {
              if (isPlainObj(branch)) {
                walk(branch, `${path}/${comb}/${idx}`, depth + 1);
              }
            });
          }
        }
        for (const condKw of ["not", "if", "then", "else"]) {
          if (isPlainObj(node[condKw])) {
            walk(node[condKw], `${path}/${condKw}`, depth + 1);
          }
        }
        for (const defContainer of ["$defs", "definitions"]) {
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
      } finally {
        activeObjects.delete(node);
      }
    };
    walk(schemaRoot, rootPath, 1);
  };
  validateSchemaTree(root, "/inputSchema", true, enabledAll);
  if (tool.outputSchema !== void 0) {
    if (!isPlainObj(tool.outputSchema)) {
      issues.push({
        ruleId: "MSB009",
        dialect: "mcp-2026-core",
        severity: "error",
        toolName: tool.name,
        schemaPath: "/outputSchema",
        message: "outputSchema must be a JSON object when present"
      });
    } else {
      const outputDialects = /* @__PURE__ */ new Set(["mcp-2026-core"]);
      validateSchemaTree(tool.outputSchema, "/outputSchema", false, outputDialects);
    }
  }
  return issues;
}
function collectLocalDefinitions(root) {
  const map = /* @__PURE__ */ new Map();
  map.set("#", root);
  for (const containerKey of ["$defs", "definitions"]) {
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
function isPlainObj(val) {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

// src/budget.ts
var MCP_SCHEMA_BUDGET_VERSION = "0.1.3";
function extractToolsFromPayload(payload) {
  let rawList;
  if (Array.isArray(payload)) {
    rawList = payload;
  } else if (isObj(payload)) {
    if (Array.isArray(payload["tools"])) {
      rawList = payload["tools"];
    } else if (isObj(payload["result"]) && Array.isArray(payload["result"]["tools"])) {
      rawList = payload["result"]["tools"];
    }
  }
  if (!Array.isArray(rawList)) {
    throw new Error("Expected an MCP tools array, { tools: [...] }, or JSON-RPC { result: { tools: [...] } }");
  }
  return rawList.map((entry, idx) => {
    if (!isObj(entry) || typeof entry["name"] !== "string") {
      throw new Error(`Invalid MCP tool entry at index ${idx}: missing string "name"`);
    }
    const rawInputSchema = entry["inputSchema"] !== void 0 ? entry["inputSchema"] : entry["parameters"];
    const inputSchema = rawInputSchema;
    return {
      name: entry["name"],
      ...typeof entry["description"] === "string" ? { description: entry["description"] } : {},
      inputSchema,
      ...isObj(entry["outputSchema"]) ? { outputSchema: entry["outputSchema"] } : {},
      ...isObj(entry["annotations"]) ? { annotations: entry["annotations"] } : {},
      ...isObj(entry["_meta"]) ? { _meta: entry["_meta"] } : {}
    };
  });
}
function createBudgetLockfile(tools) {
  const sorted = [...tools].sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  const entries = /* @__PURE__ */ Object.create(null);
  let totalTokens = 0;
  for (const tool of sorted) {
    let measured;
    let schemaHash;
    try {
      measured = measureToolTokens(tool);
      schemaHash = fnv1a64Hex(
        canonicalJsonStringify({
          d: tool.description ?? "",
          i: tool.inputSchema,
          o: tool.outputSchema ?? null
        })
      );
    } catch (err) {
      if (err instanceof TypeError || err instanceof RangeError) {
        measured = {
          name: tool.name,
          nameTokens: 1,
          descriptionTokens: 0,
          inputSchemaTokens: 0,
          outputSchemaTokens: 0,
          framingOverheadTokens: 12,
          totalTokens: 13,
          propertyCount: 0,
          maxDepth: 0
        };
        schemaHash = err instanceof RangeError ? "excessive-depth-error" : "circular-schema-error";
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
      schemaHash
    };
  }
  return {
    version: 1,
    totalTokens,
    toolCount: sorted.length,
    tools: entries
  };
}
function validateBudgetLockfile(raw) {
  if (!isObj(raw) || raw["version"] !== 1 || typeof raw["totalTokens"] !== "number" || !Number.isFinite(raw["totalTokens"]) || typeof raw["toolCount"] !== "number" || !Number.isFinite(raw["toolCount"]) || !isObj(raw["tools"])) {
    throw new Error("Invalid .mcp-budget.json baseline lockfile: expected { version: 1, totalTokens, toolCount, tools }");
  }
  for (const [name, entry] of Object.entries(raw["tools"])) {
    if (!isObj(entry) || typeof entry["totalTokens"] !== "number" || !Number.isFinite(entry["totalTokens"]) || typeof entry["schemaHash"] !== "string") {
      throw new Error(`Invalid .mcp-budget.json entry for tool "${name}"`);
    }
  }
  return raw;
}
function diffBudgetLockfile(baseline, current) {
  validateBudgetLockfile(baseline);
  validateBudgetLockfile(current);
  const allNames = Array.from(/* @__PURE__ */ new Set([...Object.keys(baseline.tools), ...Object.keys(current.tools)])).sort();
  const entries = [];
  for (const name of allNames) {
    const prev = Object.hasOwn(baseline.tools, name) ? baseline.tools[name] : void 0;
    const next = Object.hasOwn(current.tools, name) ? current.tools[name] : void 0;
    if (!prev && next) {
      entries.push({
        name,
        status: "added",
        beforeTokens: 0,
        afterTokens: next.totalTokens,
        deltaTokens: next.totalTokens,
        deltaPercent: null
      });
    } else if (prev && !next) {
      entries.push({
        name,
        status: "removed",
        beforeTokens: prev.totalTokens,
        afterTokens: 0,
        deltaTokens: -prev.totalTokens,
        deltaPercent: -100
      });
    } else if (prev && next) {
      const delta = next.totalTokens - prev.totalTokens;
      const pct = prev.totalTokens > 0 ? Number((delta / prev.totalTokens * 100).toFixed(2)) : null;
      entries.push({
        name,
        status: delta === 0 && prev.schemaHash === next.schemaHash ? "unchanged" : "modified",
        beforeTokens: prev.totalTokens,
        afterTokens: next.totalTokens,
        deltaTokens: delta,
        deltaPercent: pct
      });
    }
  }
  const deltaTotal = current.totalTokens - baseline.totalTokens;
  const deltaPct = baseline.totalTokens > 0 ? Number((deltaTotal / baseline.totalTokens * 100).toFixed(2)) : null;
  return {
    beforeTotalTokens: baseline.totalTokens,
    afterTotalTokens: current.totalTokens,
    deltaTokens: deltaTotal,
    deltaPercent: deltaPct,
    entries
  };
}
function checkSchemaBudget(tools, policy = {}, baseline) {
  const dialects = policy.targetDialects ?? DEFAULT_DIALECTS;
  const requireDescriptions = policy.requireDescriptions ?? true;
  const dialectIssues = tools.flatMap((t) => validateToolDialects(t, dialects, requireDescriptions));
  const measuredTools = tools.map((t) => {
    try {
      return measureToolTokens(t);
    } catch (err) {
      if (err instanceof TypeError || err instanceof RangeError) {
        const ruleId = err instanceof RangeError ? "MSB105" : "MSB104";
        if (!dialectIssues.some((d) => d.toolName === t.name && d.ruleId === ruleId)) {
          dialectIssues.push({
            ruleId,
            dialect: "mcp-2026-core",
            severity: "error",
            toolName: t.name,
            schemaPath: "/inputSchema",
            message: err.message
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
          maxDepth: 0
        };
      }
      throw err;
    }
  });
  const totalTokens = measuredTools.reduce((acc, t) => acc + t.totalTokens, 0);
  const budgetViolations = [];
  const seenNames = /* @__PURE__ */ new Set();
  for (const t of tools) {
    if (seenNames.has(t.name)) {
      budgetViolations.push({
        ruleId: "MSB500",
        severity: "error",
        toolName: t.name,
        message: `Duplicate MCP tool name "${t.name}" in tools/list`
      });
    }
    seenNames.add(t.name);
  }
  if (policy.maxToolCount !== void 0 && tools.length > policy.maxToolCount) {
    budgetViolations.push({
      ruleId: "MSB501",
      severity: "error",
      message: `Tool count ${tools.length} exceeds maxToolCount budget of ${policy.maxToolCount}`
    });
  }
  if (policy.maxTotalTokens !== void 0 && totalTokens > policy.maxTotalTokens) {
    budgetViolations.push({
      ruleId: "MSB502",
      severity: "error",
      message: `Total server schema footprint (${totalTokens} tokens) exceeds maxTotalTokens budget (${policy.maxTotalTokens} tokens)`
    });
  }
  for (const m of measuredTools) {
    if (policy.maxToolTokens !== void 0 && m.totalTokens > policy.maxToolTokens) {
      budgetViolations.push({
        ruleId: "MSB503",
        severity: "error",
        toolName: m.name,
        message: `Tool "${m.name}" (${m.totalTokens} tokens) exceeds maxToolTokens budget (${policy.maxToolTokens} tokens)`
      });
    }
    if (policy.maxSchemaDepth !== void 0 && m.maxDepth > policy.maxSchemaDepth) {
      budgetViolations.push({
        ruleId: "MSB504",
        severity: "warning",
        toolName: m.name,
        message: `Tool "${m.name}" schema depth (${m.maxDepth}) exceeds maxSchemaDepth (${policy.maxSchemaDepth})`
      });
    }
  }
  let diff;
  if (baseline) {
    const currentLock = createBudgetLockfile(tools);
    diff = diffBudgetLockfile(baseline, currentLock);
    if (policy.maxGrowthTokens !== void 0 && diff.deltaTokens > policy.maxGrowthTokens) {
      budgetViolations.push({
        ruleId: "MSB505",
        severity: "error",
        message: `Schema token growth (+${diff.deltaTokens} tokens) exceeds maxGrowthTokens (+${policy.maxGrowthTokens})`
      });
    }
    if (policy.maxGrowthPercent !== void 0 && diff.deltaPercent !== null && diff.deltaPercent > policy.maxGrowthPercent) {
      budgetViolations.push({
        ruleId: "MSB506",
        severity: "error",
        message: `Schema token growth (+${diff.deltaPercent}%) exceeds maxGrowthPercent (+${policy.maxGrowthPercent}%)`
      });
    }
  }
  const hasErrorDialect = dialectIssues.some((d) => d.severity === "error");
  const hasErrorBudget = budgetViolations.some((b) => b.severity === "error");
  return {
    passed: !hasErrorDialect && !hasErrorBudget,
    totalTokens,
    toolCount: tools.length,
    tools: measuredTools,
    dialectIssues,
    budgetViolations,
    ...diff ? { diff } : {}
  };
}
function escapeMdInline(raw) {
  return raw.replace(/\r?\n/g, " ").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/\|/g, "\\|").replace(/`/g, "'");
}
function formatMarkdownPrReport(report) {
  const statusBadge = report.passed ? "PASSED" : "FAILED";
  const lines = [
    `## MCP Schema & Token Budget Report \u2014 ${statusBadge}`,
    "",
    `- **Tools audited:** ${report.toolCount}`,
    `- **Total context footprint:** ${report.totalTokens} tokens`
  ];
  if (report.diff) {
    const sign = report.diff.deltaTokens >= 0 ? "+" : "";
    const pctStr = report.diff.deltaPercent !== null ? ` (${sign}${report.diff.deltaPercent}%)` : "";
    lines.push(
      `- **Delta vs baseline:** ${sign}${report.diff.deltaTokens} tokens${pctStr} (was ${report.diff.beforeTotalTokens} tokens)`
    );
  }
  lines.push("", "| Tool | Total Tokens | Schema Tokens | Description Tokens | Properties | Max Depth |");
  lines.push("|---|---:|---:|---:|---:|---:|");
  for (const t of [...report.tools].sort((a, b) => b.totalTokens - a.totalTokens)) {
    lines.push(
      `| \`${escapeMdInline(t.name)}\` | ${t.totalTokens} | ${t.inputSchemaTokens + t.outputSchemaTokens} | ${t.descriptionTokens} | ${t.propertyCount} | ${t.maxDepth} |`
    );
  }
  if (report.budgetViolations.length > 0 || report.dialectIssues.length > 0) {
    lines.push("", "### Findings");
    for (const b of report.budgetViolations) {
      lines.push(`- **[${b.severity.toUpperCase()}] \`${escapeMdInline(b.ruleId)}\`**: ${escapeMdInline(b.message)}`);
    }
    for (const d of report.dialectIssues) {
      lines.push(
        `- **[${d.severity.toUpperCase()}] \`${escapeMdInline(d.ruleId)}\` (${d.dialect})** on \`${escapeMdInline(d.toolName)}\` (\`${escapeMdInline(d.schemaPath)}\`): ${escapeMdInline(d.message)}`
      );
    }
  }
  return lines.join("\n") + "\n";
}
function budgetReportToSarif(report, sourceFile = "mcp-tools.json") {
  const builder = new SarifBuilder({
    toolName: "mcp-schema-budget",
    toolVersion: MCP_SCHEMA_BUDGET_VERSION,
    informationUri: "https://github.com/vovanmix-oss/mcp-schema-budget"
  });
  for (const b of report.budgetViolations) {
    builder.addRule({
      id: b.ruleId,
      shortDescription: { text: "MCP schema token budget violation" },
      defaultConfiguration: { level: b.severity }
    });
    builder.addFinding({
      ruleId: b.ruleId,
      level: b.severity,
      message: b.message,
      file: sourceFile,
      startLine: 1,
      lineContentForFingerprint: `${b.ruleId}:${b.toolName ?? "server"}`
    });
  }
  for (const d of report.dialectIssues) {
    builder.addRule({
      id: d.ruleId,
      shortDescription: { text: `Cross-client MCP schema dialect check (${d.dialect})` },
      defaultConfiguration: { level: d.severity }
    });
    builder.addFinding({
      ruleId: d.ruleId,
      level: d.severity,
      message: `[${d.dialect}] ${d.toolName} (${d.schemaPath}): ${d.message}`,
      file: sourceFile,
      startLine: 1,
      lineContentForFingerprint: `${d.ruleId}:${d.dialect}:${d.toolName}:${d.schemaPath}`
    });
  }
  return builder.build();
}
function budgetReportToJUnit(report, sourceFile = "mcp-tools.json") {
  return sarifToJUnit(budgetReportToSarif(report, sourceFile), { failOnLevel: "error" });
}
function isObj(val) {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

// src/introspect.ts
import { spawn } from "node:child_process";
function splitCommand(cmdLine) {
  const args = [];
  let cur = "";
  let inTok = false;
  let quote = null;
  for (let i = 0; i < cmdLine.length; i++) {
    const ch = cmdLine[i];
    if (quote) {
      inTok = true;
      if (ch === "\\" && quote === '"' && i + 1 < cmdLine.length) cur += cmdLine[++i];
      else if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      inTok = true;
    } else if (/\s/.test(ch)) {
      if (inTok) {
        args.push(cur);
        cur = "";
        inTok = false;
      }
    } else {
      cur += ch;
      inTok = true;
    }
  }
  if (quote) {
    throw new Error(`Unterminated ${quote} quote in --stdio command`);
  }
  if (inTok) args.push(cur);
  return args;
}
async function introspectStdioMcpTools(commandLine, timeoutMs = 15e3) {
  const parts = splitCommand(commandLine);
  if (parts.length === 0) throw new Error("Empty --stdio command");
  const [cmd, ...args] = parts;
  return await new Promise((resolve2, reject) => {
    const child = spawn(cmd, args, { stdio: ["pipe", "pipe", "pipe"] });
    let buf = "";
    let settled = false;
    child.stderr.resume();
    child.stdin.on("error", () => {
    });
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        try {
          child.kill("SIGTERM");
        } catch {
        }
        reject(new Error(`Timed out after ${timeoutMs}ms waiting for MCP tools/list from stdio command`));
      }
    }, timeoutMs);
    const finish = (err, tools) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        child.kill("SIGTERM");
      } catch {
      }
      if (err) reject(err);
      else resolve2(tools ?? []);
    };
    child.on("error", (err) => finish(err instanceof Error ? err : new Error(String(err))));
    child.once("close", (code, signal) => {
      finish(new Error(`MCP stdio process exited before tools/list (code=${String(code)}, signal=${String(signal)})`));
    });
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      buf += chunk;
      let nl = buf.indexOf("\n");
      while (nl !== -1) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        nl = buf.indexOf("\n");
        if (!line.startsWith("{")) continue;
        try {
          const msg = JSON.parse(line);
          if (msg["id"] === 1) {
            child.stdin.write(
              JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n" + JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n"
            );
          } else if (msg["id"] === 2) {
            if (msg["error"]) {
              finish(new Error(`MCP stdio tools/list returned JSON-RPC error: ${JSON.stringify(msg["error"])}`));
              return;
            }
            try {
              finish(void 0, extractToolsFromPayload(msg));
            } catch (extractErr) {
              finish(extractErr instanceof Error ? extractErr : new Error(String(extractErr)));
            }
            return;
          }
        } catch {
        }
      }
    });
    child.stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "mcp-schema-budget", version: MCP_SCHEMA_BUDGET_VERSION }
        }
      }) + "\n"
    );
  });
}
async function introspectHttpMcpTools(url, timeoutMs = 15e3) {
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream"
  };
  const initRes = await fetch(url, {
    method: "POST",
    headers,
    signal: AbortSignal.timeout(timeoutMs),
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "mcp-schema-budget", version: MCP_SCHEMA_BUDGET_VERSION }
      }
    })
  });
  if (!initRes.ok) {
    throw new Error(`MCP HTTP initialize failed with HTTP ${initRes.status}`);
  }
  const sessionId = initRes.headers.get("mcp-session-id");
  if (sessionId) headers["Mcp-Session-Id"] = sessionId;
  await initRes.text();
  const listRes = await fetch(url, {
    method: "POST",
    headers,
    signal: AbortSignal.timeout(timeoutMs),
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} })
  });
  if (!listRes.ok) {
    throw new Error(`MCP HTTP tools/list failed with HTTP ${listRes.status}`);
  }
  const raw = await listRes.text();
  const contentType = (listRes.headers.get("content-type") ?? "").toLowerCase();
  if (contentType.includes("text/event-stream")) {
    const dataLines = raw.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim()).filter((d) => d.length > 0 && d !== "[DONE]");
    for (const d of dataLines) {
      let parsed;
      try {
        parsed = JSON.parse(d);
      } catch {
        continue;
      }
      if (parsed["id"] === 2 && parsed["error"]) {
        throw new Error(`MCP HTTP tools/list returned JSON-RPC error: ${JSON.stringify(parsed["error"])}`);
      }
      if (parsed["id"] === 2 || parsed["result"]) {
        return extractToolsFromPayload(parsed);
      }
    }
    throw new Error("MCP HTTP SSE stream ended without a tools/list JSON-RPC response");
  }
  const parsedJson = JSON.parse(raw);
  if (parsedJson && typeof parsedJson === "object" && !Array.isArray(parsedJson) && parsedJson["error"]) {
    throw new Error(`MCP HTTP tools/list returned JSON-RPC error: ${JSON.stringify(parsedJson["error"])}`);
  }
  return extractToolsFromPayload(parsedJson);
}

// src/optimizer.ts
var PURE_METADATA_KEYS = /* @__PURE__ */ new Set([
  "$schema",
  "$id",
  "$comment",
  "examples",
  "example",
  "externalDocs"
]);
var FALSE_DEFAULT_ANNOTATION_KEYS = /* @__PURE__ */ new Set([
  "deprecated",
  "readOnly",
  "writeOnly",
  "nullable"
]);
function isPlainObject(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function deepCloneJson(val) {
  return JSON.parse(JSON.stringify(val));
}
function cleanDescriptionText(raw, maxChars) {
  let text = raw.replace(/```[\s\S]*?```/g, " ").replace(/^\s*#+\s*/gm, "").replace(/\s+/g, " ").trim();
  text = text.replace(/^(?:Use this (?:tool|parameter|field|property) to|This (?:tool|parameter|field|property) (?:is used to|allows you to|will))\s+/i, "").trim();
  if (text.length > 0 && /^[a-z]/.test(text)) {
    text = text[0].toUpperCase() + text.slice(1);
  }
  if (maxChars !== void 0 && maxChars > 0 && text.length > maxChars) {
    return truncateAtBoundary(text, maxChars);
  }
  return text;
}
function truncateAtBoundary(text, maxChars) {
  if (text.length <= maxChars) return text;
  const firstSentenceEnd = text.search(/[.!?](?:\s|$)/);
  if (firstSentenceEnd >= 8 && firstSentenceEnd + 1 <= maxChars) {
    return text.slice(0, firstSentenceEnd + 1).trim();
  }
  const slice = text.slice(0, maxChars);
  const lastSpace = slice.lastIndexOf(" ");
  const cut = lastSpace >= Math.floor(maxChars * 0.6) ? slice.slice(0, lastSpace) : slice;
  return cut.replace(/[,;:\s]+$/, "").trim();
}
function countLocalRefUsages(root) {
  const counts = /* @__PURE__ */ new Map();
  const walk = (node) => {
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    if (!isPlainObject(node)) return;
    if (typeof node["$ref"] === "string") {
      const ref = node["$ref"];
      counts.set(ref, (counts.get(ref) ?? 0) + 1);
    }
    for (const val of Object.values(node)) {
      walk(val);
    }
  };
  walk(root);
  return counts;
}
function containsSelfOrNestedRef(node, targetRef) {
  if (Array.isArray(node)) {
    return node.some((item) => containsSelfOrNestedRef(item, targetRef));
  }
  if (!isPlainObject(node)) return false;
  if (node["$ref"] === targetRef) return true;
  return Object.values(node).some((v) => containsSelfOrNestedRef(v, targetRef));
}
function compactSchemaAst(rootInput, options, actions) {
  const root = deepCloneJson(rootInput);
  const defMaps = [];
  if (isPlainObject(root["$defs"])) {
    defMaps.push({ bucketKey: "$defs", prefix: "#/$defs/", map: root["$defs"] });
  }
  if (isPlainObject(root["definitions"])) {
    defMaps.push({ bucketKey: "definitions", prefix: "#/definitions/", map: root["definitions"] });
  }
  const refCounts = countLocalRefUsages(root);
  const inlineableDefs = /* @__PURE__ */ new Map();
  for (const { prefix, map } of defMaps) {
    for (const [defName, defSchema] of Object.entries(map)) {
      const pointer = `${prefix}${defName.replace(/~/g, "~0").replace(/\//g, "~1")}`;
      const uses = refCounts.get(pointer) ?? 0;
      if (uses === 1 && isPlainObject(defSchema) && !containsSelfOrNestedRef(defSchema, pointer)) {
        inlineableDefs.set(pointer, defSchema);
      }
    }
  }
  const isStrippedKey = (k, v) => v === void 0 || PURE_METADATA_KEYS.has(k) || k.startsWith("x-") || k === "title" && typeof v === "string" || FALSE_DEFAULT_ANNOTATION_KEYS.has(k) && v === false || k === "default" && options.stripDefaults;
  const transformNode = (node, isRoot) => {
    if (typeof node["$ref"] === "string" && inlineableDefs.has(node["$ref"])) {
      const target = deepCloneJson(inlineableDefs.get(node["$ref"]));
      if (typeof node["description"] === "string" && node["description"].trim() && !target["description"]) {
        target["description"] = node["description"];
      }
      actions.add("inline-single-use-$defs");
      return transformNode(target, isRoot);
    }
    const out = {};
    for (const [key, val] of Object.entries(node)) {
      if (val === void 0) continue;
      if (PURE_METADATA_KEYS.has(key) || key.startsWith("x-")) {
        actions.add("strip-metadata-annotations");
        continue;
      }
      if (key === "title" && typeof val === "string") {
        actions.add("strip-redundant-titles");
        continue;
      }
      if (FALSE_DEFAULT_ANNOTATION_KEYS.has(key) && val === false) {
        actions.add("strip-false-flags");
        continue;
      }
      if (key === "default" && options.stripDefaults) {
        actions.add("strip-defaults");
        continue;
      }
      if (key === "description" && typeof val === "string") {
        const cleaned = cleanDescriptionText(val, options.maxDescriptionChars);
        if (cleaned.length === 0) {
          actions.add("strip-empty-descriptions");
          continue;
        }
        if (cleaned !== val) {
          actions.add("compact-descriptions");
        }
        out[key] = cleaned;
        continue;
      }
      if (key === "required" && Array.isArray(val)) {
        const deduped = Array.from(new Set(val.filter((x) => typeof x === "string")));
        if (deduped.length === 0) {
          actions.add("strip-empty-required");
          continue;
        }
        if (deduped.length !== val.length) {
          actions.add("dedupe-required");
        }
        out[key] = deduped;
        continue;
      }
      if ((key === "properties" || key === "patternProperties" || key === "dependentSchemas") && isPlainObject(val)) {
        const nextMap = {};
        for (const [pKey, pVal] of Object.entries(val)) {
          nextMap[pKey] = isPlainObject(pVal) ? transformNode(pVal, false) : pVal;
        }
        out[key] = nextMap;
        continue;
      }
      if ((key === "$defs" || key === "definitions") && isPlainObject(val)) {
        out[key] = val;
        continue;
      }
      if ((key === "anyOf" || key === "oneOf" || key === "allOf") && Array.isArray(val)) {
        const nextBranches = val.map((b) => isPlainObject(b) ? transformNode(b, false) : b);
        const seenCanon = /* @__PURE__ */ new Set();
        const uniqueBranches = [];
        for (const b of nextBranches) {
          const canon = canonicalJsonStringify(b);
          if (!seenCanon.has(canon)) {
            seenCanon.add(canon);
            uniqueBranches.push(b);
          } else {
            actions.add("dedupe-union-branches");
          }
        }
        const remainingSemanticSiblings = Object.keys(node).filter(
          (k) => k !== key && k !== "description" && !isStrippedKey(k, node[k])
        );
        if (uniqueBranches.length === 1 && isPlainObject(uniqueBranches[0]) && remainingSemanticSiblings.length === 0) {
          const unwrapped = { ...uniqueBranches[0] };
          if (typeof node["description"] === "string" && node["description"].trim() && !unwrapped["description"]) {
            const cleanedDesc = cleanDescriptionText(node["description"], options.maxDescriptionChars);
            if (cleanedDesc) unwrapped["description"] = cleanedDesc;
          }
          actions.add(`unwrap-single-${key}`);
          return unwrapped;
        }
        out[key] = uniqueBranches;
        continue;
      }
      if (key === "items") {
        if (isPlainObject(val)) {
          out[key] = transformNode(val, false);
        } else if (Array.isArray(val)) {
          out[key] = val.map((item) => isPlainObject(item) ? transformNode(item, false) : item);
        } else {
          out[key] = val;
        }
        continue;
      }
      if (key === "prefixItems" && Array.isArray(val)) {
        out[key] = val.map((item) => isPlainObject(item) ? transformNode(item, false) : item);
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
  for (const bucketKey of ["$defs", "definitions"]) {
    if (isPlainObject(transformedRoot[bucketKey])) {
      const prefix = bucketKey === "$defs" ? "#/$defs/" : "#/definitions/";
      const rawDefs = transformedRoot[bucketKey];
      const cleanedDefs = {};
      for (const [dName, dVal] of Object.entries(rawDefs)) {
        cleanedDefs[dName] = isPlainObject(dVal) ? transformNode(dVal, false) : dVal;
      }
      const remainingRefs = countLocalRefUsages({ ...transformedRoot, [bucketKey]: cleanedDefs });
      const keptDefs = {};
      for (const [dName, dVal] of Object.entries(cleanedDefs)) {
        const pointer = `${prefix}${dName.replace(/~/g, "~0").replace(/\//g, "~1")}`;
        if ((remainingRefs.get(pointer) ?? 0) > 0) {
          keptDefs[dName] = dVal;
        } else {
          actions.add("prune-unused-$defs");
        }
      }
      if (Object.keys(keptDefs).length === 0) {
        delete transformedRoot[bucketKey];
        actions.add("prune-unused-$defs");
      } else {
        transformedRoot[bucketKey] = keptDefs;
      }
    }
  }
  return transformedRoot;
}
function tightenDescriptionsInPlace(tool, capChars) {
  if (typeof tool.description === "string" && tool.description.length > capChars) {
    tool.description = truncateAtBoundary(tool.description, capChars);
  }
  const walk = (node) => {
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    if (!isPlainObject(node)) return;
    if (typeof node["description"] === "string" && node["description"].length > capChars) {
      node["description"] = truncateAtBoundary(node["description"], capChars);
    }
    for (const val of Object.values(node)) {
      walk(val);
    }
  };
  walk(tool.inputSchema);
  if (tool.outputSchema) walk(tool.outputSchema);
}
function optimizeToolSchemas(tools, options = {}) {
  const dialects = options.targetDialects ?? DEFAULT_DIALECTS;
  const stripDefaults = options.stripDefaults ?? false;
  const stripOutputSchemas = options.stripOutputSchemas ?? false;
  const beforeBreakdowns = tools.map((t) => measureToolTokens(t));
  const beforeTotalTokens = beforeBreakdowns.reduce((s, b) => s + b.totalTokens, 0);
  const dialectErrorsBefore = tools.flatMap((t) => validateToolDialects(t, dialects, false)).filter((d) => d.severity === "error").length;
  const actionSets = [];
  const optimizedTools = tools.map((orig) => {
    const actions = /* @__PURE__ */ new Set();
    actionSets.push(actions);
    const cloned = deepCloneJson(orig);
    if (typeof cloned.description === "string") {
      const cleaned = cleanDescriptionText(cloned.description, options.maxDescriptionChars);
      if (cleaned !== cloned.description) {
        actions.add("compact-tool-description");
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
        actions
      );
    }
    if (cloned.outputSchema) {
      if (stripOutputSchemas) {
        delete cloned.outputSchema;
        actions.add("strip-output-schema");
      } else if (isPlainObject(cloned.outputSchema)) {
        cloned.outputSchema = compactSchemaAst(
          cloned.outputSchema,
          { maxDescriptionChars: options.maxDescriptionChars, stripDefaults },
          actions
        );
      }
    }
    const origErrs = validateToolDialects(orig, dialects, false).filter((d) => d.severity === "error").length;
    const nextErrs = validateToolDialects(cloned, dialects, false).filter((d) => d.severity === "error").length;
    if (nextErrs > origErrs) {
      actions.clear();
      return deepCloneJson(orig);
    }
    return cloned;
  });
  if (options.targetTotalTokens !== void 0) {
    const caps = [140, 96, 64, 40, 24];
    for (const cap of caps) {
      const currentTotal = optimizedTools.reduce((s, t) => s + measureToolTokens(t).totalTokens, 0);
      if (currentTotal <= options.targetTotalTokens) break;
      for (let i = 0; i < optimizedTools.length; i++) {
        tightenDescriptionsInPlace(optimizedTools[i], cap);
        actionSets[i].add("target-budget-description-tightening");
      }
    }
  }
  const afterBreakdowns = optimizedTools.map((t) => measureToolTokens(t));
  const afterTotalTokens = afterBreakdowns.reduce((s, b) => s + b.totalTokens, 0);
  const savedTokens = Math.max(0, beforeTotalTokens - afterTotalTokens);
  const savedPercent = beforeTotalTokens > 0 ? Number((savedTokens / beforeTotalTokens * 100).toFixed(2)) : 0;
  const dialectErrorsAfter = optimizedTools.flatMap((t) => validateToolDialects(t, dialects, false)).filter((d) => d.severity === "error").length;
  const perTool = optimizedTools.map((t, idx) => {
    const before = beforeBreakdowns[idx].totalTokens;
    const after = afterBreakdowns[idx].totalTokens;
    return {
      name: t.name,
      beforeTokens: before,
      afterTokens: after,
      savedTokens: Math.max(0, before - after),
      actions: Array.from(actionSets[idx]).sort()
    };
  });
  return {
    tools: optimizedTools,
    beforeTotalTokens,
    afterTotalTokens,
    savedTokens,
    savedPercent,
    ...options.targetTotalTokens !== void 0 ? { targetTotalTokens: options.targetTotalTokens } : {},
    targetTokensMet: options.targetTotalTokens === void 0 ? true : afterTotalTokens <= options.targetTotalTokens,
    dialectErrorsBefore,
    dialectErrorsAfter,
    perTool
  };
}
function coerceToLockfileAndTools(input) {
  if (isPlainObject(input) && input["version"] === 1 && isPlainObject(input["tools"])) {
    return { lockfile: validateBudgetLockfile(input) };
  }
  const tools = extractToolsFromPayload(input);
  return { lockfile: createBudgetLockfile(tools), tools };
}
function diffToolSchemaBudgets(baseInput, headInput, options = {}) {
  const base = coerceToLockfileAndTools(baseInput);
  const head = coerceToLockfileAndTools(headInput);
  const diff = diffBudgetLockfile(base.lockfile, head.lockfile);
  const dialects = options.targetDialects ?? DEFAULT_DIALECTS;
  const dialectErrors = head.tools ? head.tools.flatMap((t) => validateToolDialects(t, dialects, false)).filter((d) => d.severity === "error") : [];
  const violations = [];
  if (options.maxTotalTokens !== void 0 && diff.afterTotalTokens > options.maxTotalTokens) {
    violations.push(
      `Head total schema footprint (${diff.afterTotalTokens} tokens) exceeds maxTotalTokens (${options.maxTotalTokens}).`
    );
  }
  if (options.maxGrowthTokens !== void 0 && diff.deltaTokens > options.maxGrowthTokens) {
    violations.push(
      `Schema token growth (+${diff.deltaTokens} tokens) exceeds maxGrowthTokens (+${options.maxGrowthTokens}).`
    );
  }
  if (options.maxGrowthPercent !== void 0 && diff.deltaPercent !== null && diff.deltaPercent > options.maxGrowthPercent) {
    violations.push(
      `Schema token growth (+${diff.deltaPercent}%) exceeds maxGrowthPercent (+${options.maxGrowthPercent}%).`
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
    if (e.status === "added") addedCount++;
    else if (e.status === "removed") removedCount++;
    else if (e.status === "modified") modifiedCount++;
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
    violations
  };
}
function escapeMdCell(raw) {
  return raw.replace(/\r?\n/g, " ").replace(/\|/g, "\\|").replace(/`/g, "'");
}
function formatStickyPrDiffMarkdown(report) {
  const sign = report.deltaTokens > 0 ? "+" : "";
  const pct = report.deltaPercent !== null ? ` (${sign}${report.deltaPercent}%)` : "";
  const badge = report.passed ? "PASSED" : "FAILED";
  const lines = [
    "<!-- vovanmix-oss:mcp-schema-budget-diff -->",
    `## MCP Schema Token Delta \u2014 ${badge}`,
    "",
    `- **Context footprint:** ${report.beforeTotalTokens} -> **${report.afterTotalTokens} tokens** (**${sign}${report.deltaTokens} tokens**${pct})`,
    `- **Tools:** ${report.beforeToolCount} -> ${report.afterToolCount} (+${report.addedCount} added, ~${report.modifiedCount} modified, -${report.removedCount} removed, =${report.unchangedCount} unchanged)`
  ];
  const changed = [...report.entries].filter((e) => e.status !== "unchanged").sort((a, b) => Math.abs(b.deltaTokens) - Math.abs(a.deltaTokens));
  if (changed.length > 0) {
    lines.push("", "| Tool | Status | Before | After | Delta |");
    lines.push("|---|---|---:|---:|---:|");
    for (const e of changed) {
      const dSign = e.deltaTokens > 0 ? "+" : "";
      const dPct = e.deltaPercent !== null ? ` (${dSign}${e.deltaPercent}%)` : "";
      lines.push(
        `| \`${escapeMdCell(e.name)}\` | ${e.status} | ${e.beforeTokens} | ${e.afterTokens} | ${dSign}${e.deltaTokens}${dPct} |`
      );
    }
  } else {
    lines.push("", "_No tool schema token deltas between base and head._");
  }
  if (report.violations.length > 0) {
    lines.push("", "### Budget & Dialect Gates");
    for (const v of report.violations) {
      lines.push(`- ${escapeMdCell(v)}`);
    }
  }
  return lines.join("\n") + "\n";
}

// src/cli.ts
var HELP = `mcp-schema-budget v${MCP_SCHEMA_BUDGET_VERSION} \u2014 Deterministic MCP tool-schema compatibility, AST token optimizer & token-budget CI gate

Usage:
  mcp-schema-budget check [<tools.json>] [--stdio "<cmd>" | --url <mcp-url>] [--baseline <.mcp-budget.json>] [--max-total <tokens>] [--max-tool <tokens>] [--max-count <tools>] [--max-depth <depth>] [--max-growth-tokens <tokens>] [--max-growth-pct <pct>] [--dialects mcp-2026-core,anthropic-claude,anthropic-strict,openai-strict,google-gemini,google-gemini-openapi] [--format markdown|json|sarif|junit] [--json] [-o <out>]
  mcp-schema-budget snapshot [<tools.json>] [--stdio "<cmd>" | --url <mcp-url>] [--json] [-o .mcp-budget.json]
  mcp-schema-budget optimize [<tools.json>] [--stdio "<cmd>" | --url <mcp-url>] [--target-tokens <tokens>] [--max-desc-chars <chars>] [--strip-defaults] [--strip-output-schemas] [--dialects ...] [--json] [-o <optimized-tools.json>]
  mcp-schema-budget diff <base.json> <head.json> [--max-growth-tokens <tokens>] [--max-growth-pct <pct>] [--max-total <tokens>] [--dialects ...] [--format markdown|json] [--json] [-o <diff.out>]
`;
var CHECK_VALUE_FLAGS = /* @__PURE__ */ new Set([
  "-o",
  "--output",
  "--baseline",
  "--max-total",
  "--max-tool",
  "--max-count",
  "--max-depth",
  "--max-growth-tokens",
  "--max-growth-pct",
  "--dialects",
  "--format",
  "--stdio",
  "--url"
]);
var SNAPSHOT_VALUE_FLAGS = /* @__PURE__ */ new Set(["-o", "--output", "--stdio", "--url"]);
var OPTIMIZE_VALUE_FLAGS = /* @__PURE__ */ new Set([
  "-o",
  "--output",
  "--stdio",
  "--url",
  "--target-tokens",
  "--max-desc-chars",
  "--dialects"
]);
var DIFF_VALUE_FLAGS = /* @__PURE__ */ new Set([
  "-o",
  "--output",
  "--max-growth-tokens",
  "--max-growth-pct",
  "--max-total",
  "--dialects",
  "--format"
]);
var BOOLEAN_FLAGS = /* @__PURE__ */ new Set(["--json", "--strip-defaults", "--strip-output-schemas"]);
var VALID_FORMATS = /* @__PURE__ */ new Set(["markdown", "json", "sarif", "junit"]);
var VALID_DIALECTS = new Set(ALL_DIALECTS);
function normalizeArgv(args) {
  const out = [];
  for (const arg of args) {
    if (arg.startsWith("--") && arg.includes("=")) {
      const eq = arg.indexOf("=");
      out.push(arg.slice(0, eq), arg.slice(eq + 1));
    } else if (arg.startsWith("-o=")) {
      out.push("-o", arg.slice(3));
    } else {
      out.push(arg);
    }
  }
  return out;
}
function wantsJsonFromArgv(argv) {
  const norm = normalizeArgv(argv);
  for (let i = 0; i < norm.length; i++) {
    if (norm[i] === "--json") return true;
    if (norm[i] === "--format" && norm[i + 1] === "json") return true;
  }
  return false;
}
function parseCommandArgs(rawArgs, allowedValueFlags) {
  const args = normalizeArgv(rawArgs);
  const positional = [];
  const flags = /* @__PURE__ */ new Map();
  const boolFlags = /* @__PURE__ */ new Set();
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg.startsWith("-")) {
      if (BOOLEAN_FLAGS.has(arg)) {
        boolFlags.add(arg);
        continue;
      }
      if (!allowedValueFlags.has(arg)) {
        throw new Error(`Unknown or unsupported flag "${arg}". Run with --help for usage.`);
      }
      if (i + 1 >= args.length || !args[i + 1]) {
        throw new Error(`Flag ${arg} requires a non-empty value`);
      }
      flags.set(arg, args[++i]);
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags, boolFlags };
}
function parseNonNegativeInt(raw, flagName) {
  if (!/^\d+$/.test(raw.trim())) {
    throw new Error(`Invalid ${flagName} "${raw}"; expected a non-negative integer`);
  }
  const n = Number.parseInt(raw.trim(), 10);
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new Error(`Invalid ${flagName} "${raw}"; expected a safe non-negative integer`);
  }
  return n;
}
function parseNonNegativeFloat(raw, flagName) {
  const n = Number(raw.trim());
  if (!raw.trim() || !Number.isFinite(n) || n < 0) {
    throw new Error(`Invalid ${flagName} "${raw}"; expected a non-negative number`);
  }
  return n;
}
function parseDialectsFlag(dialectsRaw) {
  if (dialectsRaw === void 0) return void 0;
  const parsedDialects = dialectsRaw.split(",").map((s) => s.trim()).filter(Boolean);
  if (parsedDialects.length === 0) {
    throw new Error("--dialects requires at least one dialect name");
  }
  for (const d of parsedDialects) {
    if (!VALID_DIALECTS.has(d)) {
      throw new Error(`Unknown dialect "${d}"; expected one of: ${ALL_DIALECTS.join(", ")}`);
    }
  }
  return parsedDialects;
}
async function runCli(argv) {
  if (argv.includes("--version") || argv.includes("-v")) {
    process.stdout.write(`${MCP_SCHEMA_BUDGET_VERSION}
`);
    return 0;
  }
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
    process.stdout.write(HELP);
    return 0;
  }
  const cmd = argv[0];
  const jsonRequested = wantsJsonFromArgv(argv);
  try {
    if (cmd === "diff") {
      const { positional: positional2, flags: flags2, boolFlags: boolFlags2 } = parseCommandArgs(argv.slice(1), DIFF_VALUE_FLAGS);
      if (positional2.length !== 2) {
        throw new Error("diff requires exactly two positional files: <base.json> <head.json>");
      }
      const [baseFile, headFile] = positional2;
      const baseJson = JSON.parse(await readFile(baseFile, "utf8"));
      const headJson = JSON.parse(await readFile(headFile, "utf8"));
      const maxGrowthTokens2 = flags2.get("--max-growth-tokens");
      const maxGrowthPct2 = flags2.get("--max-growth-pct");
      const maxTotal2 = flags2.get("--max-total");
      const targetDialects = parseDialectsFlag(flags2.get("--dialects"));
      const format2 = flags2.get("--format") ?? (boolFlags2.has("--json") ? "json" : "markdown");
      if (format2 !== "markdown" && format2 !== "json") {
        throw new Error(`Invalid diff --format "${format2}"; expected markdown or json`);
      }
      const diffReport = diffToolSchemaBudgets(baseJson, headJson, {
        ...maxGrowthTokens2 !== void 0 ? { maxGrowthTokens: parseNonNegativeInt(maxGrowthTokens2, "--max-growth-tokens") } : {},
        ...maxGrowthPct2 !== void 0 ? { maxGrowthPercent: parseNonNegativeFloat(maxGrowthPct2, "--max-growth-pct") } : {},
        ...maxTotal2 !== void 0 ? { maxTotalTokens: parseNonNegativeInt(maxTotal2, "--max-total") } : {},
        ...targetDialects ? { targetDialects } : {}
      });
      const rendered2 = format2 === "json" ? JSON.stringify(diffReport, null, 2) + "\n" : formatStickyPrDiffMarkdown(diffReport);
      const outPath2 = flags2.get("-o") ?? flags2.get("--output");
      if (outPath2) {
        await mkdir(dirname(resolve(outPath2)), { recursive: true });
        await writeFile(outPath2, rendered2, "utf8");
      } else {
        process.stdout.write(rendered2);
      }
      return diffReport.passed ? 0 : 1;
    }
    if (cmd !== "check" && cmd !== "snapshot" && cmd !== "optimize") {
      throw new Error(`Unknown command "${String(cmd)}". Run with --help for usage.`);
    }
    const allowedFlags = cmd === "check" ? CHECK_VALUE_FLAGS : cmd === "optimize" ? OPTIMIZE_VALUE_FLAGS : SNAPSHOT_VALUE_FLAGS;
    const { positional, flags, boolFlags } = parseCommandArgs(argv.slice(1), allowedFlags);
    if (positional.length > 1) {
      throw new Error(`Unexpected extra positional argument "${positional[1]}"`);
    }
    const stdioCmd = flags.get("--stdio");
    const httpUrl = flags.get("--url");
    const fileTarget = positional[0];
    const sourceCount = [Boolean(fileTarget), Boolean(stdioCmd), Boolean(httpUrl)].filter(Boolean).length;
    if (sourceCount === 0) {
      throw new Error(`${cmd} requires a <tools.json> path, --stdio "<cmd>", or --url "<http-url>"`);
    }
    if (sourceCount > 1) {
      throw new Error(`${cmd} accepts only one input source (<tools.json>, --stdio, or --url)`);
    }
    const target = fileTarget ?? (stdioCmd ? `stdio:${stdioCmd}` : `http:${httpUrl}`);
    const tools = stdioCmd ? await introspectStdioMcpTools(stdioCmd) : httpUrl ? await introspectHttpMcpTools(httpUrl) : extractToolsFromPayload(JSON.parse(await readFile(fileTarget, "utf8")));
    const outPath = flags.get("-o") ?? flags.get("--output");
    if (cmd === "optimize") {
      const targetTokensRaw = flags.get("--target-tokens");
      const maxDescRaw = flags.get("--max-desc-chars");
      const targetDialects = parseDialectsFlag(flags.get("--dialects"));
      const optReport = optimizeToolSchemas(tools, {
        ...targetTokensRaw !== void 0 ? { targetTotalTokens: parseNonNegativeInt(targetTokensRaw, "--target-tokens") } : {},
        ...maxDescRaw !== void 0 ? { maxDescriptionChars: parseNonNegativeInt(maxDescRaw, "--max-desc-chars") } : {},
        stripDefaults: boolFlags.has("--strip-defaults"),
        stripOutputSchemas: boolFlags.has("--strip-output-schemas"),
        ...targetDialects ? { targetDialects } : {}
      });
      const payloadJson = JSON.stringify({ tools: optReport.tools }, null, 2) + "\n";
      if (outPath) {
        await mkdir(dirname(resolve(outPath)), { recursive: true });
        await writeFile(outPath, payloadJson, "utf8");
        if (boolFlags.has("--json")) {
          const { tools: _omitted, ...summary } = optReport;
          process.stdout.write(JSON.stringify({ ...summary, output: resolve(outPath) }, null, 2) + "\n");
        } else {
          process.stdout.write(
            `Optimized ${optReport.tools.length} MCP tools: ${optReport.beforeTotalTokens} -> ${optReport.afterTotalTokens} tokens (-${optReport.savedTokens} tokens, -${optReport.savedPercent}%) -> ${outPath}
`
          );
        }
      } else if (boolFlags.has("--json")) {
        process.stdout.write(JSON.stringify(optReport, null, 2) + "\n");
      } else {
        process.stdout.write(payloadJson);
      }
      return optReport.targetTokensMet ? 0 : 1;
    }
    if (cmd === "snapshot") {
      const lock = createBudgetLockfile(tools);
      const serialized = JSON.stringify(lock, null, 2) + "\n";
      const dest = outPath ?? ".mcp-budget.json";
      await mkdir(dirname(resolve(dest)), { recursive: true });
      await writeFile(dest, serialized, "utf8");
      if (boolFlags.has("--json")) {
        process.stdout.write(
          JSON.stringify(
            { output: resolve(dest), toolCount: lock.toolCount, totalTokens: lock.totalTokens },
            null,
            2
          ) + "\n"
        );
      } else {
        process.stdout.write(
          `Wrote MCP budget lockfile (${lock.toolCount} tools, ${lock.totalTokens} tokens) -> ${dest}
`
        );
      }
      return 0;
    }
    const policy = {};
    const maxTotal = flags.get("--max-total");
    if (maxTotal !== void 0) policy.maxTotalTokens = parseNonNegativeInt(maxTotal, "--max-total");
    const maxTool = flags.get("--max-tool");
    if (maxTool !== void 0) policy.maxToolTokens = parseNonNegativeInt(maxTool, "--max-tool");
    const maxCount = flags.get("--max-count");
    if (maxCount !== void 0) policy.maxToolCount = parseNonNegativeInt(maxCount, "--max-count");
    const maxDepth = flags.get("--max-depth");
    if (maxDepth !== void 0) policy.maxSchemaDepth = parseNonNegativeInt(maxDepth, "--max-depth");
    const maxGrowthTokens = flags.get("--max-growth-tokens");
    if (maxGrowthTokens !== void 0) {
      policy.maxGrowthTokens = parseNonNegativeInt(maxGrowthTokens, "--max-growth-tokens");
    }
    const maxGrowthPct = flags.get("--max-growth-pct");
    if (maxGrowthPct !== void 0) policy.maxGrowthPercent = parseNonNegativeFloat(maxGrowthPct, "--max-growth-pct");
    const parsedDialects = parseDialectsFlag(flags.get("--dialects"));
    if (parsedDialects) policy.targetDialects = parsedDialects;
    const format = flags.get("--format") ?? (boolFlags.has("--json") ? "json" : "markdown");
    if (!VALID_FORMATS.has(format)) {
      throw new Error(`Invalid --format "${format}"; expected markdown, json, sarif, or junit`);
    }
    let baseline;
    const baselinePath = flags.get("--baseline");
    if (baselinePath) {
      baseline = validateBudgetLockfile(JSON.parse(await readFile(baselinePath, "utf8")));
    }
    const report = checkSchemaBudget(tools, policy, baseline);
    let rendered;
    if (format === "json") {
      rendered = JSON.stringify(report, null, 2) + "\n";
    } else if (format === "sarif") {
      rendered = JSON.stringify(budgetReportToSarif(report, target), null, 2) + "\n";
    } else if (format === "junit") {
      rendered = serializeJUnit(budgetReportToJUnit(report, target));
    } else {
      rendered = formatMarkdownPrReport(report);
    }
    if (process.env["GITHUB_STEP_SUMMARY"]) {
      try {
        const md = "<!-- vovanmix-oss:mcp-schema-budget -->\n" + formatMarkdownPrReport(report);
        await writeFile(process.env["GITHUB_STEP_SUMMARY"], md, { encoding: "utf8", flag: "a" });
      } catch {
      }
    }
    if (outPath) {
      await mkdir(dirname(resolve(outPath)), { recursive: true });
      await writeFile(outPath, rendered, "utf8");
      if (boolFlags.has("--json") && format !== "json") {
        process.stdout.write(
          JSON.stringify(
            {
              passed: report.passed,
              output: resolve(outPath),
              format,
              toolCount: report.toolCount,
              totalTokens: report.totalTokens
            },
            null,
            2
          ) + "\n"
        );
      }
    } else {
      process.stdout.write(rendered);
    }
    return report.passed ? 0 : 1;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (jsonRequested) {
      process.stdout.write(JSON.stringify({ passed: false, error: msg }, null, 2) + "\n");
    } else {
      process.stderr.write(`mcp-schema-budget error: ${msg}
`);
    }
    return 2;
  }
}
function isDirectCliExecution(metaUrl, argv1) {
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
export {
  runCli
};
