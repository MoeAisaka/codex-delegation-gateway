import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, mkdirSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, parse, relative, sep } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { contractFingerprint, decideDynamicProgramming, DYNAMIC_POLICY_VERSION, readQuotaSnapshot } from "./dynamic-policy.js";

const TOOL_NAMES = Object.freeze([
  "codex_delegate_submit",
  "codex_delegate_status",
  "codex_delegate_cancel",
  "codex_delegate_result",
  "claude_delegate_submit",
  "claude_delegate_status",
  "claude_delegate_cancel",
  "claude_delegate_result",
  "programming_delegate_submit",
  "programming_delegate_status",
  "programming_delegate_cancel",
  "programming_delegate_result",
]);

const CLAUDE_EXECUTION_PROFILE = Object.freeze({
  provider: "anthropic",
  model: "sonnet",
  reasoningEffort: "xhigh",
  outputFormat: "stream-json",
  sessionPersistence: false,
});

const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const BASE_REF_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._/@{}^~:+-]{0,255}$/;
const SECRET_KEY_PATTERN = /(?:authorization|cookie|credential|password|passwd|private[_-]?key|secret|token|api[_-]?key|access[_-]?key)/i;
const RAW_OUTPUT_KEY_PATTERN = /^(?:diff|patch|stdout|stderr|transcript|environment|env|rawPrompt|raw_prompt)$/i;
const LOCAL_PATH_KEY_PATTERN = /(?:path|root|directory|dir)$/i;
const TOKEN_PATTERNS = [
  /\b(?:sk|glpat|xox[baprs])-[-_A-Za-z0-9]{12,}\b/g,
  /\b(?:ghp|gho|ghu|ghs|github_pat)_[-_A-Za-z0-9]{12,}\b/g,
  /\bAKIA[A-Z0-9]{16}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /\bBearer\s+[-._~+/A-Za-z0-9]+=*/gi,
  /\b[A-Z][A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_KEY)\s*=\s*[^\s,;]+/g,
  /\b(?:authorization|cookie|credential|password|passwd|secret|token|api[_-]?key|access[_-]?key)\s*[:=]\s*["']?[^"'\s,;]+["']?/gi,
];

function redactPrivateKeyBlocks(value) {
  const beginPrefix = "-----BEGIN ";
  const keySuffix = "PRIVATE KEY-----";
  let cursor = 0;
  let output = "";
  while (cursor < value.length) {
    const begin = value.indexOf(beginPrefix, cursor);
    if (begin === -1) return output + value.slice(cursor);
    const labelStart = begin + beginPrefix.length;
    const boundedHeader = value.slice(labelStart, labelStart + 48 + keySuffix.length);
    const relativeSuffix = boundedHeader.indexOf(keySuffix);
    const suffix = relativeSuffix === -1 ? -1 : labelStart + relativeSuffix;
    const rawAlgorithm = suffix === -1 ? "" : value.slice(labelStart, suffix).trim();
    const validAlgorithm = suffix !== -1
      && rawAlgorithm.length <= 48
      && [...rawAlgorithm].every((character) => character === " " || (character >= "A" && character <= "Z") || (character >= "0" && character <= "9"));
    if (!validAlgorithm) {
      const next = labelStart;
      output += value.slice(cursor, next);
      cursor = next;
      continue;
    }
    const endMarker = `-----END ${rawAlgorithm ? `${rawAlgorithm} ` : ""}${keySuffix}`;
    const end = value.indexOf(endMarker, suffix + keySuffix.length);
    output += `${value.slice(cursor, begin)}[REDACTED]`;
    if (end === -1) return output;
    cursor = end + endMarker.length;
  }
  return output;
}

const PROGRAMMING_ACTION_PATTERN = /(?:\b(?:implement|develop|code|debug|fix|refactor|test|review|audit|patch|build|add|create|update|upgrade|enable|integrate|optimize|remove|replace|migrate)\b|(?:实现|开发|编程|写代码|改代码|修改|修复|调试|诊断|排查|定位|重构|测试|补测试|写测试|审查|审计|检查|新增|添加|加个?|升级|启用|开启|接入|处理|优化|调整|删除|移除|替换|迁移|搭建))/i;
const PROGRAMMING_OBJECT_PATTERN = /(?:\b(?:code|source|repo(?:sitory)?|function|class|module|api|cli|sdk|bug|logic|handler|script|test|flow|config(?:uration)?|typescript|javascript|python|golang|rust|swift|java|html|css|sql)\b|(?:代码|源码|仓库|函数|类|模块|接口|逻辑|处理器|脚本|流程|配置|程序|编译|单元测试|集成测试))/i;
const READ_ONLY_PROGRAMMING_PATTERN = /(?:\b(?:review|audit|inspect|analy[sz]e|diagnose)\b|(?:审查|审计|检查|分析|诊断|排查|定位))/i;
const DIAGNOSE_PROGRAMMING_PATTERN = /(?:\b(?:debug|diagnose|investigate|root cause)\b|(?:调试|诊断|排查|定位|根因))/i;
const SENSITIVE_DOMAIN_CODE_PATTERN = /(?:\b(?:gold(?:en)?[ _-]?strateg(?:y|ies)|trading|broker|mt5|production[ _-]?(?:code|source)|deploy(?:ment)?[ _-]?(?:script|code|source)|live[ _-]?service[ _-]?(?:code|source))\b|(?:黄金策略|交易(?:策略|代码|系统)|券商(?:代码|接口|系统)|MT5|生产代码|部署脚本|部署代码|线上服务(?:代码|源码)))/iu;
// Match requested effects, not domain nouns. Isolated code work may discuss these
// systems, but the gateway must never turn an effectful request into a task.
const EFFECTFUL_OPERATION_PATTERNS = Object.freeze([
  /\b(?:push|merge)(?:\s+(?:the|this|my|our))?\s+(?:branch|commit|change|pr|pull request|code)\b/iu,
  /\b(?:deploy|publish|release)(?![ _-]?(?:script|code|source|test|config|configuration)\b)(?:\s+(?:the|this|to|into|on|our|my|a|an))?\b/iu,
  /\b(?:place|submit|send|cancel|close)\s+(?:an?\s+|the\s+|my\s+|our\s+)?(?:live\s+)?(?:(?:gold|xauusd|stocks?|futures?|forex|crypto(?:currenc(?:y|ies))?|bitcoin|btc|eth(?:ereum)?)\s+)?orders?\b/iu,
  /\b(?:buy|sell)\s+(?:gold|xauusd|stocks?|futures?|forex|crypto(?:currenc(?:y|ies))?|bitcoin|btc|eth(?:ereum)?)\b/iu,
  /\b(?:alter|change|modify|close|liquidate)\s+(?:a\s+|the\s+|live\s+|our\s+|my\s+)*(?:positions?|stop[ _-]?loss|take[ _-]?profit|protection)\b/iu,
  /\b(?:enable|disable|start|stop)\s+(?:live|real[ _-]?money)\s+trading\b/iu,
  /\b(?:start|restart|stop)\s+(?:the\s+|a\s+)?(?:production|live)?[ _-]?(?:service|daemon|server|launchd|launchctl)\b/iu,
  /\b(?:install|load|unload|enable|disable|change|modify)\s+(?:a\s+|the\s+)?(?:launchd|launchctl|sudo(?:ers)?)(?:\s+state|\s+config(?:uration)?)?\b/iu,
  /\b(?:access|read|show|reveal|fetch|retrieve|use|change|modify|update|rotate|replace|reset|create|delete)\s+(?:a\s+|the\s+|our\s+|my\s+)*(?:credential(?:s)?|secret(?:s)?|token(?:s)?|password(?:s)?|private[ _-]?keys?|api[ _-]?keys?)\b/iu,
  /(?:推送|合并)(?:分支|提交|代码|改动|合并请求)/u,
  /(?:部署|发布|上线)(?!脚本|代码|源码|测试|配置)/u,
  /(?:(?:下|提交|发送|撤销|取消|关闭)(?:一个|该|这笔)?(?:实盘)?(?:黄金|XAUUSD|股票|期货|外汇|加密货币|比特币|BTC|ETH)?(?:订单|挂单)|下单|挂单|撤单|取消订单|平仓|买入|卖出|(?:修改|调整)(?:实盘)?(?:仓位|止损|止盈|保护)|启用实盘交易|开启实盘交易|关闭实盘交易)/iu,
  /(?:启动|重启|停止)(?:生产|线上|实盘)?(?:服务|进程|守护进程)/u,
  /(?:启用|禁用|修改|加载|卸载)(?:launchd|launchctl|sudo|sudoers)/iu,
  /(?:访问|读取|查看|显示|获取|使用|修改|更新|轮换|替换|重置|创建|删除)(?:凭证|密钥|密码|令牌|token|私钥)/iu,
]);
const ADJACENT_CHINESE_CODE_QUALIFIER = /(?:代码|源码|逻辑|函数|方法|模块|处理器|脚本|测试|单测|流程|配置|实现|审查|重构|修复|调试|模拟)/u;
const SEPARATED_ENGLISH_CODE_QUALIFIER = /(?:code|source|logic|function|method|module|handler|script|test|unit[ _-]?test|flow|config(?:uration)?|implementation|review|refactor|fix|debug|simulation|fixture)/iu;

function hasUnqualifiedEffect(text, pattern) {
  const matcher = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`);
  for (const match of text.matchAll(matcher)) {
    const start = match.index ?? 0;
    const before = text.slice(0, start);
    const after = text.slice(start + match[0].length);
    const chineseQualified = new RegExp(`${ADJACENT_CHINESE_CODE_QUALIFIER.source}$`, "u").test(before)
      || new RegExp(`^${ADJACENT_CHINESE_CODE_QUALIFIER.source}`, "u").test(after);
    const englishQualified = new RegExp(`(?:^|[\\s:：,/_-])${SEPARATED_ENGLISH_CODE_QUALIFIER.source}[\\s:：,/_-]+$`, "iu").test(before)
      || new RegExp(`^[\\s:：,/_-]+${SEPARATED_ENGLISH_CODE_QUALIFIER.source}\\b`, "iu").test(after);
    if (!chineseQualified && !englishQualified) return true;
  }
  return false;
}
const CONTROL_PLANE_QUERY_PATTERN = /(?:\b(?:status|progress|result|report|summary|quota|task[ _-]?id|cancel task|fetch result)\b|(?:进度|状态|结果|报告|总结|结论|额度|任务编号|取消任务|取回结果|委派是否))/i;
const CHAT_ACK_PATTERN = /^(?:ok(?:ay)?|thanks?|continue|stop|got it|好|好的|可以|谢谢|收到|明白|继续|停止|不用了|先这样)[!！.。…\s]*$/i;
const AMBIGUOUS_ENGINEERING_PATTERN = /(?:\b(?:project|feature|strategy|dependency|dependencies|cache|button|login|build|package|component|endpoint|migration)\b|(?:项目|功能|策略|依赖|缓存|按钮|登录|构建|软件包|组件|端点|迁移))/iu;
const SYSTEM_INTENT_PATTERN = /(?:\b(?:system|machine|macos|linux|host|disk|memory|cpu|process|service|daemon|launchd|package|firewall|network)\b|(?:系统|电脑|主机|磁盘|内存|进程|服务|守护进程|软件包|防火墙|网络))/iu;
const SYSTEM_PLAN_PATTERN = /(?:\b(?:plan|commands?|steps?|runbook)\b|(?:计划|命令|步骤|方案))/iu;
const SYSTEM_ACTION_PATTERN = /(?:\b(?:diagnose|inspect|check|troubleshoot|investigate|restart|start|stop|install|kill|configure|change)\b|(?:诊断|检查|排查|定位|重启|启动|停止|安装|杀死|配置|修改))/iu;
const SYSTEM_EFFECT_REQUEST_PATTERN = /(?:\b(?:sudo|install|uninstall|kill|restart|start|stop|enable|disable|write|create|copy|delete|move|rename|firewall|launchctl)\b|(?:安装|卸载|杀死|重启|启动|停止|启用|禁用|写入|创建|复制|删除|移动|重命名|防火墙))/iu;
const BROWSER_INTENT_PATTERN = /(?:\b(?:browser|chrome|chromium|web page|website|form|tab|dom)\b|(?:浏览器|网页|网站|表单|页面))/iu;
const BROWSER_PLAN_PATTERN = /(?:\b(?:plan|steps?|instructions?|handoff)\b|(?:计划|步骤|方案|交接))/iu;
const SCRIPT_INTENT_PATTERN = /(?:\b(?:script|automation utility|one[ -]?off tool)\b|(?:脚本|自动化工具|一次性工具))/iu;

const SubmitSchema = {
  type: "object",
  additionalProperties: false,
  required: ["project_id", "objective", "mode", "risk", "idempotency_key"],
  properties: {
    project_id: { type: "string", pattern: IDENTIFIER_PATTERN.source },
    objective: { type: "string", minLength: 1, maxLength: 20000 },
    mode: { type: "string", enum: ["change", "review", "diagnose"] },
    risk: { type: "string", enum: ["low", "medium", "high"] },
    idempotency_key: { type: "string", pattern: IDENTIFIER_PATTERN.source },
    base_ref: { type: "string", pattern: BASE_REF_PATTERN.source },
  },
};

const TaskSchema = {
  type: "object",
  additionalProperties: false,
  required: ["project_id", "task_id"],
  properties: {
    project_id: { type: "string", pattern: IDENTIFIER_PATTERN.source },
    task_id: { type: "string", pattern: IDENTIFIER_PATTERN.source },
  },
};

const CancelSchema = {
  type: "object",
  additionalProperties: false,
  required: ["project_id", "task_id"],
  properties: {
    ...TaskSchema.properties,
    reason: { type: "string", maxLength: 2000 },
  },
};

const DynamicTaskSchema = {
  type: "object",
  additionalProperties: false,
  required: ["objective", "idempotency_key", "target_path", "mode", "risk", "required_tools", "complexity", "context_bytes", "write_scope", "verification_commands"],
  properties: {
    objective: { type: "string", minLength: 1, maxLength: 50000 },
    idempotency_key: { type: "string", pattern: IDENTIFIER_PATTERN.source },
    target_path: { type: "string", minLength: 1, maxLength: 4096 },
    mode: { type: "string", enum: ["change", "review", "diagnose", "plan"] },
    risk: { type: "string", enum: ["low", "medium", "high"] },
    required_tools: { type: "array", maxItems: 30, items: { type: "string", enum: ["Read", "Edit", "Write", "Glob", "Grep", "Bash", "Git", "Test", "Lint", "Build", "GitCommit", "PackageInstall", "Network", "Sudo", "ServiceControl", "Deploy", "ExternalSend"] } },
    complexity: { type: "array", maxItems: 20, items: { type: "string", enum: ["repo_scale_medium", "repo_scale_large", "cross_module", "cross_repo", "concurrency_or_state_machine", "migration", "unfamiliar_tech", "architecture_required", "independent_final_review_high_stakes"] } },
    context_bytes: { type: "integer", minimum: 0, maximum: 20000000 },
    write_scope: { type: "array", maxItems: 100, items: { type: "string", minLength: 1, maxLength: 4096 } },
    exclude_paths: { type: "array", maxItems: 100, items: { type: "string", minLength: 1, maxLength: 4096 } },
    verification_commands: { type: "array", maxItems: 20, items: { type: "object", additionalProperties: false, required: ["id", "argv"], properties: { id: { type: "string", pattern: IDENTIFIER_PATTERN.source }, argv: { type: "array", minItems: 1, maxItems: 64, items: { type: "string", minLength: 1, maxLength: 4096 } }, timeout_ms: { type: "integer", minimum: 50, maximum: 3600000 } } } },
    base_ref: { type: "string", pattern: BASE_REF_PATTERN.source },
  },
};

const DynamicHandleSchema = {
  type: "object",
  additionalProperties: false,
  required: ["delegation_id"],
  properties: { delegation_id: { type: "string", pattern: IDENTIFIER_PATTERN.source }, reason: { type: "string", maxLength: 2000 } },
};

class IntegrationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "IntegrationError";
    this.code = code;
  }
}

function asRecord(value, label = "parameters") {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new IntegrationError("INVALID_ARGUMENT", `${label} must be an object`);
  }
  return value;
}

function assertOnlyKeys(record, keys) {
  const allowed = new Set(keys);
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) throw new IntegrationError("INVALID_ARGUMENT", `unsupported parameter: ${key}`);
  }
}

function requiredString(record, key, { maxLength = 20000, pattern } = {}) {
  const value = record[key];
  if (typeof value !== "string" || value.length === 0 || value.length > maxLength || value.includes("\0")) {
    throw new IntegrationError("INVALID_ARGUMENT", `${key} is invalid`);
  }
  if (pattern && !pattern.test(value)) throw new IntegrationError("INVALID_ARGUMENT", `${key} is invalid`);
  return value;
}

function optionalString(record, key, options) {
  if (record[key] === undefined) return undefined;
  return requiredString(record, key, options);
}

function requiredEnum(record, key, values) {
  const value = requiredString(record, key, { maxLength: 64 });
  if (!values.includes(value)) throw new IntegrationError("INVALID_ARGUMENT", `${key} is invalid`);
  return value;
}

function canonicalFile(value, label) {
  if (typeof value !== "string" || !isAbsolute(value) || value.includes("\0")) {
    throw new IntegrationError("INVALID_CONFIG", `${label} must be an absolute path`);
  }
  let canonical;
  try {
    canonical = realpathSync(value);
    if (!statSync(canonical).isFile()) throw new Error("not a file");
  } catch {
    throw new IntegrationError("INVALID_CONFIG", `${label} must reference an existing file`);
  }
  return canonical;
}

function canonicalDirectory(value, label) {
  if (typeof value !== "string" || !isAbsolute(value) || value.includes("\0")) {
    throw new IntegrationError("INVALID_CONFIG", `${label} must be an absolute path`);
  }
  let canonical;
  try {
    canonical = realpathSync(value);
    if (!statSync(canonical).isDirectory()) throw new Error("not a directory");
  } catch {
    throw new IntegrationError("INVALID_CONFIG", `${label} must reference an existing directory`);
  }
  if (canonical === parse(canonical).root) {
    throw new IntegrationError("INVALID_CONFIG", `${label} must not be a filesystem root`);
  }
  return canonical;
}

function repositoryBindingHash(path) {
  const stats = statSync(path, { bigint: true });
  const identity = stats.ino !== 0n
    ? `dev=${stats.dev};ino=${stats.ino}`
    : `path=${process.platform === "win32" ? realpathSync(path).toLocaleLowerCase("en-US") : realpathSync(path)}`;
  return createHash("sha256").update(`repository-entity-v1\n${identity}`).digest("hex");
}

function boundedInteger(value, fallback, minimum, maximum, label) {
  const resolved = value === undefined ? fallback : value;
  if (!Number.isInteger(resolved) || resolved < minimum || resolved > maximum) {
    throw new IntegrationError("INVALID_CONFIG", `${label} is invalid`);
  }
  return resolved;
}

function boundedStringArray(value, label, { minimum = 0, maximum = 100, itemMaximum = 4096 } = {}) {
  if (!Array.isArray(value) || value.length < minimum || value.length > maximum) {
    throw new IntegrationError("INVALID_CONFIG", `${label} must contain ${minimum}-${maximum} strings`);
  }
  return Object.freeze(value.map((entry) => {
    if (typeof entry !== "string" || entry.length === 0 || entry.length > itemMaximum || entry.includes("\0")) {
      throw new IntegrationError("INVALID_CONFIG", `${label} contains an invalid string`);
    }
    return entry;
  }));
}

function resolveGateProfile(value, projectId) {
  const raw = asRecord(value, `gateProfile for ${projectId}`);
  assertOnlyKeys(raw, ["id", "include", "exclude", "verificationCommands"]);
  const id = requiredString(raw, "id", { maxLength: 81, pattern: IDENTIFIER_PATTERN });
  const include = boundedStringArray(raw.include, `gateProfile.include for ${projectId}`, { minimum: 1 });
  const exclude = boundedStringArray(raw.exclude ?? [], `gateProfile.exclude for ${projectId}`);
  for (const pattern of [...include, ...exclude]) {
    if (pattern.startsWith("/") || pattern.split("/").includes("..")) {
      throw new IntegrationError("INVALID_CONFIG", `gateProfile for ${projectId} contains an unsafe scope pattern`);
    }
  }
  if (!Array.isArray(raw.verificationCommands) || raw.verificationCommands.length < 1 || raw.verificationCommands.length > 20) {
    throw new IntegrationError("INVALID_CONFIG", `gateProfile for ${projectId} requires 1-20 verification commands`);
  }
  const commandIds = new Set();
  const verificationCommands = Object.freeze(raw.verificationCommands.map((entry) => {
    const command = asRecord(entry, `verification command for ${projectId}`);
    assertOnlyKeys(command, ["id", "argv", "timeoutMs"]);
    const commandId = requiredString(command, "id", { maxLength: 81, pattern: IDENTIFIER_PATTERN });
    if (commandIds.has(commandId)) throw new IntegrationError("INVALID_CONFIG", `duplicate verification command id: ${commandId}`);
    commandIds.add(commandId);
    const argv = boundedStringArray(command.argv, `verification argv ${commandId}`, { minimum: 1, maximum: 64 });
    const timeoutMs = boundedInteger(command.timeoutMs, 600000, 50, 3600000, `verification timeout ${commandId}`);
    return Object.freeze({ id: commandId, argv, timeoutMs });
  }));
  return Object.freeze({ id, include, exclude, verificationCommands });
}

function resolveExecutionProfile(value, projectId) {
  const raw = asRecord(value, `executionProfile for ${projectId}`);
  assertOnlyKeys(raw, ["model", "reasoningEffort", "serviceTier", "fast"]);
  if (raw.model !== "gpt-5.6-sol" || !["xhigh", "max"].includes(raw.reasoningEffort)
    || raw.serviceTier !== "default" || raw.fast !== false) {
    throw new IntegrationError("INVALID_CONFIG", `executionProfile for ${projectId} is unsupported`);
  }
  return Object.freeze({ model: raw.model, reasoningEffort: raw.reasoningEffort, serviceTier: raw.serviceTier, fast: false });
}

export function resolvePluginConfig(rawConfig = {}) {
  const raw = rawConfig && typeof rawConfig === "object" && !Array.isArray(rawConfig) ? rawConfig : {};
  const enabled = raw.enabled === true;
  if (!enabled) return Object.freeze({ enabled: false });
  assertOnlyKeys(raw, ["enabled", "gatewayCliPath", "nodePath", "stateDir", "timeoutMs", "maxOutputBytes", "allowedProjects", "autoDelegate", "claude", "dynamicDelegate"]);

  const gatewayCliPath = canonicalFile(raw.gatewayCliPath, "gatewayCliPath");
  const nodePath = canonicalFile(raw.nodePath ?? process.execPath, "nodePath");
  const stateDir = canonicalDirectory(raw.stateDir, "stateDir");
  const projectRows = Array.isArray(raw.allowedProjects) ? raw.allowedProjects : [];
  if (projectRows.length > 100) {
    throw new IntegrationError("INVALID_CONFIG", "allowedProjects must contain at most 100 projects");
  }

  const projects = new Map();
  for (const entry of projectRows) {
    const row = asRecord(entry, "allowedProjects entry");
    assertOnlyKeys(row, ["id", "repoPath", "gateProfile", "executionProfile"]);
    const projectId = requiredString(row, "id", { maxLength: 128, pattern: IDENTIFIER_PATTERN });
    if (projects.has(projectId)) throw new IntegrationError("INVALID_CONFIG", `duplicate project id: ${projectId}`);
    const repoPath = canonicalDirectory(row.repoPath, `repoPath for ${projectId}`);
    projects.set(projectId, Object.freeze({
      repoPath,
      repoPathHash: repositoryBindingHash(repoPath),
      gateProfile: resolveGateProfile(row.gateProfile, projectId),
      executionProfile: resolveExecutionProfile(row.executionProfile, projectId),
    }));
  }

  const autoDelegate = resolveAutoDelegate(raw.autoDelegate, projects);
  const claude = resolveClaudeConfig(raw.claude, stateDir);
  const dynamicDelegate = resolveDynamicDelegate(raw.dynamicDelegate, stateDir);
  if (projects.size === 0 && !autoDelegate.enabled && !dynamicDelegate.enabled) {
    throw new IntegrationError("INVALID_CONFIG", "enabled plugin requires registered projects, universal auto delegation, or central dynamic delegation");
  }

  return Object.freeze({
    enabled: true,
    gatewayCliPath,
    nodePath,
    stateDir,
    timeoutMs: boundedInteger(raw.timeoutMs, 5000, 250, 30000, "timeoutMs"),
    maxOutputBytes: boundedInteger(raw.maxOutputBytes, 131072, 4096, 1048576, "maxOutputBytes"),
    projects,
    autoDelegate,
    claude,
    dynamicDelegate,
  });
}

function resolveDynamicDelegate(value, codexStateDir) {
  const raw = value === undefined ? {} : asRecord(value, "dynamicDelegate");
  assertOnlyKeys(raw, ["enabled", "allowedLocalRoots", "claudeStateDir", "claudeHomeDir", "codexQuotaStatePath", "claudeUsageProbePath", "registryPath", "decisionLogPath", "codexQuotaMaxAgeSeconds", "claudeQuotaMaxAgeSeconds", "providerAuthMaxAgeSeconds"]);
  if (raw.enabled !== true) return Object.freeze({ enabled: false });
  const allowedLocalRoots = resolveAllowedLocalRoots(raw.allowedLocalRoots ?? []);
  if (allowedLocalRoots.length === 0) throw new IntegrationError("INVALID_CONFIG", "dynamicDelegate requires at least one narrow allowedLocalRoot");
  const claudeStateDir = canonicalDirectory(raw.claudeStateDir, "dynamicDelegate.claudeStateDir");
  const claudeHomeDir = canonicalDirectory(raw.claudeHomeDir, "dynamicDelegate.claudeHomeDir");
  if (pathsOverlap(claudeStateDir, codexStateDir) || claudeStateDir === claudeHomeDir) {
    throw new IntegrationError("INVALID_CONFIG", "dynamic Claude state must be independent from Codex state and Claude home");
  }
  const codexQuotaStatePath = canonicalFile(raw.codexQuotaStatePath, "dynamicDelegate.codexQuotaStatePath");
  const claudeUsageProbePath = canonicalFile(raw.claudeUsageProbePath, "dynamicDelegate.claudeUsageProbePath");
  const registryPath = controlledOutputPath(raw.registryPath, "dynamicDelegate.registryPath");
  const decisionLogPath = controlledOutputPath(raw.decisionLogPath, "dynamicDelegate.decisionLogPath");
  return Object.freeze({
    enabled: true,
    allowedLocalRoots,
    claudeStateDir,
    claudeHomeDir,
    codexQuotaStatePath,
    claudeUsageProbePath,
    registryPath,
    decisionLogPath,
    codexQuotaMaxAgeSeconds: boundedInteger(raw.codexQuotaMaxAgeSeconds, 180, 30, 3600, "dynamicDelegate.codexQuotaMaxAgeSeconds"),
    claudeQuotaMaxAgeSeconds: boundedInteger(raw.claudeQuotaMaxAgeSeconds, 1800, 300, 3600, "dynamicDelegate.claudeQuotaMaxAgeSeconds"),
    providerAuthMaxAgeSeconds: boundedInteger(raw.providerAuthMaxAgeSeconds, 180, 30, 3600, "dynamicDelegate.providerAuthMaxAgeSeconds"),
  });
}

function controlledOutputPath(value, label) {
  if (typeof value !== "string" || !isAbsolute(value) || value.includes("\0")) throw new IntegrationError("INVALID_CONFIG", `${label} must be an absolute path`);
  const parent = canonicalDirectory(dirname(value), `${label} parent`);
  const resolved = `${parent}/${value.slice(dirname(value).length + 1)}`;
  if (resolved === parent || parse(resolved).root === resolved) throw new IntegrationError("INVALID_CONFIG", `${label} is too broad`);
  return resolved;
}

function resolveClaudeConfig(value, codexStateDir) {
  const raw = value === undefined ? {} : asRecord(value, "claude");
  assertOnlyKeys(raw, ["enabled", "stateDir", "homeDir"]);
  if (raw.enabled !== true) return Object.freeze({ enabled: false });
  const stateDir = canonicalDirectory(raw.stateDir, "claude.stateDir");
  const homeDir = canonicalDirectory(raw.homeDir, "claude.homeDir");
  if (pathsOverlap(stateDir, codexStateDir)) {
    throw new IntegrationError("INVALID_CONFIG", "claude.stateDir must be independent and non-nested relative to the Codex stateDir");
  }
  if (homeDir === stateDir) {
    throw new IntegrationError("INVALID_CONFIG", "claude.homeDir must not be the Claude task state directory");
  }
  return Object.freeze({ enabled: true, stateDir, homeDir });
}

function pathsOverlap(first, second) {
  const firstToSecond = relative(first, second);
  const secondToFirst = relative(second, first);
  const contained = (value) => value === "" || (value !== ".." && !value.startsWith(`..${sep}`) && !isAbsolute(value));
  return contained(firstToSecond) || contained(secondToFirst);
}

function resolveAutoDelegate(value, projects) {
  const raw = value === undefined ? {} : asRecord(value, "autoDelegate");
  assertOnlyKeys(raw, ["enabled", "allowSensitiveDomainCode", "sessionBindings", "workspaceBindings", "allowedLocalRoots", "quotaFallback"]);
  if (raw.allowSensitiveDomainCode !== undefined && typeof raw.allowSensitiveDomainCode !== "boolean") {
    throw new IntegrationError("INVALID_CONFIG", "autoDelegate.allowSensitiveDomainCode must be a boolean");
  }
  const enabled = raw.enabled === true;
  const allowSensitiveDomainCode = raw.allowSensitiveDomainCode === true;
  const quotaFallback = resolveQuotaFallback(raw.quotaFallback);
  if (!enabled) return Object.freeze({ enabled: false, allowSensitiveDomainCode, quotaFallback, sessionBindings: new Map(), workspaceBindings: new Map(), allowedLocalRoots: Object.freeze([]) });
  const sessionBindings = resolveBindings(raw.sessionBindings ?? [], "sessionBindings", "sessionKey", projects, false);
  const workspaceBindings = resolveBindings(raw.workspaceBindings ?? [], "workspaceBindings", "workspaceDir", projects, true);
  const allowedLocalRoots = resolveAllowedLocalRoots(raw.allowedLocalRoots ?? []);
  return Object.freeze({ enabled: true, allowSensitiveDomainCode, quotaFallback, sessionBindings, workspaceBindings, allowedLocalRoots });
}

function resolveQuotaFallback(value) {
  const raw = value === undefined ? {} : asRecord(value, "autoDelegate.quotaFallback");
  assertOnlyKeys(raw, ["mainModelTakeover"]);
  if (raw.mainModelTakeover !== undefined && typeof raw.mainModelTakeover !== "boolean") {
    throw new IntegrationError("INVALID_CONFIG", "autoDelegate.quotaFallback.mainModelTakeover must be a boolean");
  }
  // Fail-closed by default: an exhausted Codex pool blocks unless the owner opts into
  // letting the OpenClaw main model execute the programming request directly.
  return Object.freeze({ mainModelTakeover: raw.mainModelTakeover === true });
}

function resolveAllowedLocalRoots(value) {
  if (!Array.isArray(value) || value.length > 100) throw new IntegrationError("INVALID_CONFIG", "autoDelegate.allowedLocalRoots must contain at most 100 directories");
  const roots = [];
  const seen = new Set();
  for (const entry of value) {
    const canonical = canonicalDirectory(entry, "autoDelegate.allowedLocalRoots entry");
    const broad = new Set([parse(canonical).root, homedir(), "/Users", "/home", "/tmp", "/private/tmp", "/var", "/etc", "/usr", "/opt", "/Applications", "/Library"].map(canonicalRootAlias));
    if (broad.has(canonical)) throw new IntegrationError("INVALID_CONFIG", "autoDelegate.allowedLocalRoots contains a broad filesystem root");
    if (seen.has(canonical)) throw new IntegrationError("INVALID_CONFIG", `duplicate allowed local root: ${canonical}`);
    seen.add(canonical);
    roots.push(canonical);
  }
  return Object.freeze(roots);
}

function canonicalRootAlias(path) {
  try {
    return realpathSync(path);
  } catch {
    return path;
  }
}

function resolveBindings(value, label, key, projects, canonicalize) {
  if (!Array.isArray(value) || value.length > 200) throw new IntegrationError("INVALID_CONFIG", `${label} must be an array with at most 200 entries`);
  const bindings = new Map();
  for (const entry of value) {
    const row = asRecord(entry, `${label} entry`);
    assertOnlyKeys(row, [key, "projectId"]);
    const projectId = requiredString(row, "projectId", { maxLength: 128, pattern: IDENTIFIER_PATTERN });
    if (!projects.has(projectId)) throw new IntegrationError("INVALID_CONFIG", `${label} references unknown project ${projectId}`);
    const rawBinding = requiredString(row, key, { maxLength: 4096 });
    const binding = canonicalize ? canonicalDirectory(rawBinding, key) : rawBinding;
    if (bindings.has(binding)) throw new IntegrationError("INVALID_CONFIG", `duplicate ${key} binding: ${binding}`);
    bindings.set(binding, projectId);
  }
  return bindings;
}

function safeEnvironment() {
  const env = {};
  for (const key of ["HOME", "LANG", "LC_ALL", "PATH", "TMPDIR", "TZ"]) {
    if (typeof process.env[key] === "string") env[key] = process.env[key];
  }
  return env;
}

function appendBounded(chunks, chunk, state, limit, child) {
  const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
  state.bytes += buffer.byteLength;
  if (state.bytes > limit) {
    child.kill("SIGKILL");
    return false;
  }
  chunks.push(buffer);
  return true;
}

export function invokeGatewayCli(config, action, request) {
  if (!config.enabled) return Promise.reject(new IntegrationError("DISABLED", "delegation plugin is disabled"));
  if (!new Set(["submit", "auto-submit", "route", "status", "cancel", "result"]).has(action)) {
    return Promise.reject(new IntegrationError("INVALID_ACTION", "unsupported gateway action"));
  }

  return new Promise((resolvePromise, reject) => {
    const child = spawn(
      config.nodePath,
      [
        config.gatewayCliPath,
        "integration",
        action,
        "--json",
        "--state", config.stateDir,
        ...(config.executor === "claude" ? ["--executor", "claude", "--claude-home", config.claudeHome] : []),
      ],
      {
        cwd: dirname(config.gatewayCliPath),
        env: safeEnvironment(),
        shell: false,
        stdio: ["pipe", "pipe", "pipe"],
      },
    );
    const stdout = [];
    const stderr = [];
    const outputState = { bytes: 0 };
    let settled = false;
    let outputExceeded = false;

    const finish = (callback) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      callback();
    };

    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      finish(() => reject(new IntegrationError("GATEWAY_TIMEOUT", "delegation gateway request timed out")));
    }, config.timeoutMs);

    child.once("error", () => {
      finish(() => reject(new IntegrationError("GATEWAY_UNAVAILABLE", "delegation gateway could not be started")));
    });
    child.stdout.on("data", (chunk) => {
      if (!appendBounded(stdout, chunk, outputState, config.maxOutputBytes, child)) outputExceeded = true;
    });
    child.stderr.on("data", (chunk) => {
      if (!appendBounded(stderr, chunk, outputState, config.maxOutputBytes, child)) outputExceeded = true;
    });
    child.once("close", (code, signal) => {
      finish(() => {
        if (outputExceeded) {
          reject(new IntegrationError("OUTPUT_LIMIT", "delegation gateway output exceeded the configured limit"));
          return;
        }
        if (code !== 0) {
          const stdoutText = Buffer.concat(stdout).toString("utf8");
          const stderrText = Buffer.concat(stderr).toString("utf8");
          let structuredMessage = "";
          try {
            const response = JSON.parse(stdoutText);
            structuredMessage = typeof response?.error?.message === "string" ? response.error.message : "";
          } catch {
            structuredMessage = "";
          }
          const detail = sanitizeString(structuredMessage || stderrText, 1000);
          reject(new IntegrationError("GATEWAY_ERROR", detail || `delegation gateway exited with ${signal ?? code}`));
          return;
        }
        try {
          resolvePromise(JSON.parse(Buffer.concat(stdout).toString("utf8")));
        } catch {
          reject(new IntegrationError("INVALID_RESPONSE", "delegation gateway returned invalid JSON"));
        }
      });
    });

    child.stdin.once("error", () => undefined);
    child.stdin.end(`${JSON.stringify(request)}\n`);
  });
}

export function sanitizeString(value, limit = 8000) {
  let text = redactPrivateKeyBlocks(String(value ?? ""));
  for (const pattern of TOKEN_PATTERNS) text = text.replace(pattern, "[REDACTED]");
  return text.slice(0, limit);
}

export function sanitizeConfiguredString(value, config, limit = 8000) {
  let text = sanitizeString(value, limit);
  if (config?.projects instanceof Map) {
    for (const [projectId, project] of config.projects) {
      text = text.replaceAll(project.repoPath, `<repo:${projectId}>`);
    }
  }
  for (const [pathKey, replacement] of [
    ["stateDir", "<gateway-state>"],
    ["claudeHome", "<claude-home>"],
    ["gatewayCliPath", "<gateway-cli>"],
    ["nodePath", "<node-runtime>"],
  ]) {
    const configuredPath = config?.[pathKey];
    if (typeof configuredPath === "string") text = text.replaceAll(configuredPath, replacement);
  }
  if (typeof config?.claude?.stateDir === "string") text = text.replaceAll(config.claude.stateDir, "<claude-state>");
  if (typeof config?.claude?.homeDir === "string") text = text.replaceAll(config.claude.homeDir, "<claude-home>");
  return text;
}

export function sanitizeOutput(value, config, key = "", depth = 0) {
  if (SECRET_KEY_PATTERN.test(key)) return "[REDACTED]";
  if (RAW_OUTPUT_KEY_PATTERN.test(key)) return "[REDACTED_OUTPUT]";
  if (LOCAL_PATH_KEY_PATTERN.test(key) && typeof value === "string") return "[REDACTED_LOCAL_PATH]";
  if (depth > 8) return "[TRUNCATED]";
  if (typeof value === "string") {
    const sanitized = sanitizeConfiguredString(value, config);
    return isAbsolute(sanitized) ? "[REDACTED_LOCAL_PATH]" : sanitized;
  }
  if (Array.isArray(value)) return value.slice(0, 200).map((entry) => sanitizeOutput(entry, config, key, depth + 1));
  if (!value || typeof value !== "object") return value;
  const result = {};
  for (const [entryKey, entryValue] of Object.entries(value).slice(0, 200)) {
    result[entryKey] = sanitizeOutput(entryValue, config, entryKey, depth + 1);
  }
  return result;
}

function toolResult(payload) {
  return {
    content: [{ type: "text", text: JSON.stringify(payload) }],
    details: payload,
  };
}

function projectRequest(config, params, allowedKeys, allowTaskScoped = false) {
  const raw = asRecord(params);
  assertOnlyKeys(raw, allowedKeys);
  const projectId = requiredString(raw, "project_id", { maxLength: 128, pattern: IDENTIFIER_PATTERN });
  const project = config.projects.get(projectId);
  const taskScoped = allowTaskScoped && !project && /^(?:repo-|scratch-|system_scratch-|browser_scratch-)[A-Za-z0-9._-]+$/.test(projectId);
  if (!project && !taskScoped) {
    throw new IntegrationError("PROJECT_NOT_ALLOWED", `project is not allowlisted for ${config.executor === "claude" ? "Claude" : "Codex"} delegation`);
  }
  return { raw, projectId, project, taskScoped };
}

function createTool(config, namespace, displayName, action, schema, invoke) {
  const suffix = action[0].toUpperCase() + action.slice(1);
  return {
    name: `${namespace}_delegate_${action}`,
    label: `${displayName} Delegate ${suffix}`,
    description: `Owner-only ${action} operation for the configured local ${displayName} delegation gateway.`,
    parameters: schema,
    execute: async (_toolCallId, params) => {
      try {
        const request = invoke(config, params);
        const response = await config.gatewayInvoker(config, action, request);
        return toolResult({ ok: true, action, response: sanitizeOutput(response, config) });
      } catch (error) {
        const code = error instanceof IntegrationError ? error.code : "INTEGRATION_ERROR";
        const message = error instanceof Error ? sanitizeConfiguredString(error.message, config, 1000) : "integration request failed";
        return toolResult({ ok: false, action, error: { code, message } });
      }
    },
  };
}

function submitRequest(config, params) {
  const { raw, projectId, project } = projectRequest(config, params, [
    "project_id",
    "objective",
    "mode",
    "risk",
    "idempotency_key",
    "base_ref",
  ]);
  return {
    projectId,
    repositoryPathHash: project.repoPathHash,
    objective: requiredString(raw, "objective", { maxLength: 20000 }),
    mode: requiredEnum(raw, "mode", ["change", "review", "diagnose"]),
    risk: requiredEnum(raw, "risk", ["low", "medium", "high"]),
    idempotencyKey: requiredString(raw, "idempotency_key", { maxLength: 128, pattern: IDENTIFIER_PATTERN }),
    include: project.gateProfile.include,
    exclude: project.gateProfile.exclude,
    verificationCommands: project.gateProfile.verificationCommands,
    executionProfile: config.executor === "claude" ? CLAUDE_EXECUTION_PROFILE : project.executionProfile,
    ...(raw.base_ref === undefined
      ? {}
      : { baseRef: optionalString(raw, "base_ref", { maxLength: 256, pattern: BASE_REF_PATTERN }) }),
  };
}

function taskRequest(config, params) {
  const { raw, projectId, project, taskScoped } = projectRequest(config, params, ["project_id", "task_id"], true);
  return {
    projectId,
    taskId: requiredString(raw, "task_id", { maxLength: 128, pattern: IDENTIFIER_PATTERN }),
    ...(taskScoped ? { taskScopedBinding: true } : { repositoryPathHash: project.repoPathHash }),
  };
}

function cancelRequest(config, params) {
  const { raw, projectId, project, taskScoped } = projectRequest(config, params, ["project_id", "task_id", "reason"], true);
  return {
    projectId,
    taskId: requiredString(raw, "task_id", { maxLength: 128, pattern: IDENTIFIER_PATTERN }),
    ...(taskScoped ? { taskScopedBinding: true } : { repositoryPathHash: project.repoPathHash }),
    ...(raw.reason === undefined ? {} : { reason: optionalString(raw, "reason", { maxLength: 2000 }) }),
  };
}

export function classifyProgrammingIntent(prompt, conservativeProjectDefault = false) {
  const text = typeof prompt === "string" ? prompt.trim() : "";
  if (!text) {
    return Object.freeze({ matched: false });
  }
  const forbidden = EFFECTFUL_OPERATION_PATTERNS.some((pattern) => hasUnqualifiedEffect(text, pattern));
  const explicitProgramming = PROGRAMMING_ACTION_PATTERN.test(text) && PROGRAMMING_OBJECT_PATTERN.test(text);
  if (!explicitProgramming && !conservativeProjectDefault) return Object.freeze({ matched: false });
  if (!explicitProgramming && conservativeProjectDefault && !forbidden && !AMBIGUOUS_ENGINEERING_PATTERN.test(text)) return Object.freeze({ matched: false });
  if (!explicitProgramming && (CHAT_ACK_PATTERN.test(text) || (CONTROL_PLANE_QUERY_PATTERN.test(text) && !PROGRAMMING_ACTION_PATTERN.test(text)))) {
    return Object.freeze({ matched: false });
  }
  const mode = DIAGNOSE_PROGRAMMING_PATTERN.test(text)
    ? "diagnose"
    : READ_ONLY_PROGRAMMING_PATTERN.test(text)
      ? "review"
      : "change";
  return Object.freeze({
    matched: true,
    mode,
    forbidden,
    sensitiveDomainCode: SENSITIVE_DOMAIN_CODE_PATTERN.test(text),
  });
}

export function classifyDelegationIntent(prompt, conservativeProjectDefault = false) {
  const text = typeof prompt === "string" ? prompt.trim() : "";
  if (!text) return Object.freeze({ matched: false });
  if (SCRIPT_INTENT_PATTERN.test(text) && PROGRAMMING_ACTION_PATTERN.test(text)) {
    return Object.freeze({
      matched: true,
      capability: "script_build",
      forbidden: EFFECTFUL_OPERATION_PATTERNS.some((pattern) => hasUnqualifiedEffect(text, pattern)),
      sensitiveDomainCode: SENSITIVE_DOMAIN_CODE_PATTERN.test(text),
    });
  }
  const explicitProgramming = classifyProgrammingIntent(text, false);
  if (explicitProgramming.matched) return programmingCapability(explicitProgramming);
  if (BROWSER_INTENT_PATTERN.test(text)) {
    return Object.freeze({
      matched: true,
      capability: BROWSER_PLAN_PATTERN.test(text) ? "browser_automation_plan" : "browser_automation_execute",
      sensitiveDomainCode: false,
    });
  }
  if (SYSTEM_INTENT_PATTERN.test(text) && (PROGRAMMING_ACTION_PATTERN.test(text) || SYSTEM_ACTION_PATTERN.test(text) || SYSTEM_PLAN_PATTERN.test(text))) {
    return Object.freeze({
      matched: true,
      capability: SYSTEM_PLAN_PATTERN.test(text) ? "system_plan" : "system_diagnose",
      sensitiveDomainCode: false,
    });
  }
  const programming = classifyProgrammingIntent(text, conservativeProjectDefault);
  if (!programming.matched) return programming;
  return programmingCapability(programming);
}

function programmingCapability(programming) {
  return Object.freeze({
    matched: true,
    capability: programming.mode === "change" ? "code_change" : programming.mode === "review" ? "code_review" : "code_diagnose",
    forbidden: programming.forbidden,
    sensitiveDomainCode: programming.sensitiveDomainCode,
  });
}

// Runtime plugins (e.g. project-model-router) prepend bracketed system blocks to the
// user prompt before this hook runs. Those blocks contain engineering-flavoured tokens
// ("project=", "report", ...) that are NOT user intent and must never influence
// delegation classification or leak into a delegated objective.
const SYSTEM_INJECTION_BLOCK_PATTERN = /\[([A-Z][A-Z0-9_]{2,64})\][\s\S]*?\[\/\1\]\s*/gu;
const SYSTEM_LINE_PREFIX_PATTERN = /^\[System\][^\n]*\n?/gmu;

export function stripSystemInjections(text) {
  return String(text ?? "")
    .replace(SYSTEM_INJECTION_BLOCK_PATTERN, "")
    .replace(SYSTEM_LINE_PREFIX_PATTERN, "")
    .trim();
}

// Legacy auto-hook complexity routing. Production v0.5 keeps this hook disabled;
// central dynamic tools select Codex, Sonnet, or Opus explicitly.
const COMPLEXITY_OVERRIDE_PATTERN = /\[complexity[:：]\s*(high|standard|low|高|中|低)\s*\]/iu;
const HIGH_COMPLEXITY_PATTERN = /(?:\b(?:architect(?:ure)?|redesign|overhaul|rewrite|migrat(?:e|ion)|refactor|distributed|concurren(?:t|cy)|race[ -]condition|deadlock|security[ -]audit|end[ -]to[ -]end|cross[ -]cutting|multi[ -](?:file|module)|root[ -]cause)\b|(?:架构|重构|迁移|重写|重新设计|端到端|跨模块|跨文件|并发|竞态|死锁|安全审计|根因|机制|大规模|疑难))/iu;
const HIGH_COMPLEXITY_LENGTH_THRESHOLD = 800;

export function classifyTaskComplexity(prompt) {
  const text = typeof prompt === "string" ? prompt : "";
  const override = COMPLEXITY_OVERRIDE_PATTERN.exec(text);
  if (override) {
    return /^(?:high|高)$/iu.test(override[1]) ? "high" : "standard";
  }
  if (HIGH_COMPLEXITY_PATTERN.test(text) || text.length > HIGH_COMPLEXITY_LENGTH_THRESHOLD) return "high";
  return "standard";
}

// Every fixed user-facing gate message MUST be classifier-neutral: feeding it back
// into classifyDelegationIntent must not match as a programming/system/browser intent
// and must not trip an effectful pattern. Otherwise quoting a gate message back to the
// agent re-triggers the gate (self-referential loop) or spawns a nonsense task.
// Covered by the "gate messages are classifier-neutral" test.
export const GATE_MESSAGES = Object.freeze({
  ownerRequired: "该请求命中受控入口,但缺少可信 Owner 身份;已 fail-closed,未交给主模型,也未创建受控任务。",
  unattended: "该请求来自无人值守入口;全局规则禁止其回落到主模型,需由 Owner 在受控会话中重新触发。",
  forbidden: "该请求命中受控执行边界(生产环境、实盘操作、凭证访问或对外副作用);已 fail-closed,未交给主模型,也未创建受控任务。",
  sensitiveDisabled: "该请求属于敏感领域的受控隔离作业,但运行时的对应许可开关(allowSensitiveDomainCode)为关;已 fail-closed,未创建受控任务。",
  ambiguousProject: "会话与工作区绑定解析到了不同目标;已 fail-closed,未猜测目标路径。",
  needsTarget: "委派需要 OpenClaw 明确唯一的本地目标;网关没有猜测路径,也没有创建受控任务。",
  browserUnavailable: "本地受控执行环境未证明存在可调用的 web 驱动工具;OpenClaw 保持控制并采用网关返回的交接安排。",
  approvalRequired: "该请求包含隔离边界之外的副作用;受控执行器未动作。OpenClaw 会在副作用发生前复核结构化提案。",
  hardBlocked: "委派网关按硬边界拒绝了该请求;未创建受控任务。",
  quotaExhausted: "受控执行池的用量窗口已全部见底;主模型接管开关(mainModelTakeover)为关,已 fail-closed,未创建受控任务。等待窗口恢复,或由 Owner 打开该开关。",
  submitFailed: (detail) => `检测到受控范围内的请求,但委派网关未能受理;已 fail-closed:${detail}`,
  delegated: (label, taskId) => taskId
    ? `该请求已进入受控 ${label} 工作树,任务 ID:${taskId}。主模型不再介入,进度可用状态查询获取。`
    : `该请求已进入受控 ${label} 工作树。主模型不再介入,进度可用状态查询获取。`,
});

function readOnlySystemCommands(prompt, capability) {
  if (capability !== "system_diagnose" || SYSTEM_EFFECT_REQUEST_PATTERN.test(prompt)) return [];
  const commands = [["uname", "-a"], ["uptime"]];
  if (/(?:\b(?:disk|filesystem|storage)\b|(?:磁盘|文件系统|存储))/iu.test(prompt)) commands.push(["df", "-h"]);
  if (/(?:\b(?:process|daemon|service)\b|(?:进程|守护进程|服务))/iu.test(prompt)) commands.push(["ps", "-axo", "pid,ppid,user,state,etime,comm"]);
  return commands;
}

export function isUnattendedRun(event, context) {
  if (event?.system === true) return true;
  const marker = [event?.source, event?.trigger, context?.source, context?.trigger, context?.sessionKey]
    .filter((value) => typeof value === "string")
    .join(" ")
    .toLowerCase();
  return /(?:^|[:/_-])(cron|heartbeat|system)(?:$|[:/_-])/.test(marker);
}

function resolveBoundProject(config, context) {
  const sessionKey = typeof context?.sessionKey === "string" ? context.sessionKey : "";
  const bySession = sessionKey ? config.autoDelegate.sessionBindings.get(sessionKey) : undefined;
  let byWorkspace;
  if (typeof context?.workspaceDir === "string") {
    try {
      byWorkspace = config.autoDelegate.workspaceBindings.get(canonicalDirectory(context.workspaceDir, "runtime workspaceDir"));
    } catch {
      byWorkspace = undefined;
    }
  }
  if (bySession && byWorkspace && bySession !== byWorkspace) {
    throw new IntegrationError("AMBIGUOUS_PROJECT", "session and workspace bindings resolve to different projects");
  }
  return bySession ?? byWorkspace;
}

function taskIdFromResponse(response) {
  const candidates = [response?.result?.task?.taskId, response?.result?.taskId, response?.task?.taskId, response?.taskId];
  return candidates.find((value) => typeof value === "string") ?? null;
}

export function createAutoDelegateHook(config) {
  return async (event, context) => {
    // OpenClaw's current fail-closed gate runner normalizes an omitted result
    // as an invalid decision even though the public type still documents void
    // as pass. Return an explicit pass decision so non-programming turns are
    // safe across both runtime interpretations.
    if (!config.autoDelegate.enabled) return { outcome: "pass" };
    const prompt = stripSystemInjections(typeof event?.prompt === "string" ? event.prompt : "");
    let projectId;
    let projectResolutionError;
    try {
      projectId = resolveBoundProject(config, context);
    } catch (error) {
      projectResolutionError = error;
    }
    const intent = classifyDelegationIntent(prompt, Boolean(projectId) || Boolean(projectResolutionError));
    if (!intent.matched) return { outcome: "pass" };
    if (event?.senderIsOwner !== true) {
      return {
        outcome: "block",
        reason: "AUTO_DELEGATION_OWNER_REQUIRED",
        message: GATE_MESSAGES.ownerRequired,
        category: "policy",
      };
    }
    if (isUnattendedRun(event, context)) {
      return {
        outcome: "block",
        reason: "AUTO_DELEGATION_UNATTENDED_BLOCKED",
        message: GATE_MESSAGES.unattended,
        category: "policy",
      };
    }
    if (intent.forbidden) {
      return {
        outcome: "block",
        reason: "AUTO_DELEGATION_FORBIDDEN_SCOPE",
        message: GATE_MESSAGES.forbidden,
        category: "policy",
      };
    }
    if (intent.sensitiveDomainCode && !config.autoDelegate.allowSensitiveDomainCode) {
      return {
        outcome: "block",
        reason: "AUTO_DELEGATION_SENSITIVE_DOMAIN_CODE_DISABLED",
        message: GATE_MESSAGES.sensitiveDisabled,
        category: "policy",
      };
    }
    if (projectResolutionError) {
      return {
        outcome: "block",
        reason: projectResolutionError instanceof IntegrationError ? projectResolutionError.code : "AMBIGUOUS_PROJECT",
        message: GATE_MESSAGES.ambiguousProject,
        category: "policy",
      };
    }
    const project = projectId ? config.projects.get(projectId) : undefined;
    const targetRequired = ["code_change", "code_review", "code_diagnose", "script_build"].includes(intent.capability);
    const routedProject = targetRequired ? project : undefined;
    const runId = typeof context?.runId === "string" ? context.runId : "no-run-id";
    const digest = createHash("sha256").update(`${projectId ?? "unbound"}\n${runId}\n${prompt}`).digest("hex").slice(0, 48);
    let workspaceTarget;
    if (targetRequired && !routedProject && typeof context?.workspaceDir === "string") {
      try {
        workspaceTarget = canonicalDirectory(context.workspaceDir, "runtime workspaceDir");
      } catch {
        workspaceTarget = undefined;
      }
    }
    const baseRequest = {
      objective: prompt,
      capability: intent.capability,
      risk: "medium",
      idempotencyKey: `auto-${digest}`,
      ownerInitiated: true,
      attended: true,
      actorId: "openclaw-auto-delegate",
      ...(intent.capability === "system_diagnose" ? { systemCommands: readOnlySystemCommands(prompt, intent.capability) } : {}),
      ...(routedProject
        ? {
            projectId,
            repositoryPathHash: routedProject.repoPathHash,
            include: routedProject.gateProfile.include,
            exclude: routedProject.gateProfile.exclude,
            verificationCommands: routedProject.gateProfile.verificationCommands,
          }
        : targetRequired ? {
            targetPaths: workspaceTarget ? [workspaceTarget] : [],
            allowedLocalRoots: config.autoDelegate.allowedLocalRoots,
          } : {}),
    };
    // Legacy auto-hook chain (disabled in production): high-complexity work
    // prefers Claude Sonnet; standard work prefers Codex. Either pool being
    // exhausted or unavailable falls through to the other, so a single provider
    // outage never stalls the delegation chain. Policy outcomes return immediately;
    // only quota exhaustion and gateway availability failures fall through.
    const complexity = classifyTaskComplexity(prompt);
    const claudeAttempt = config.claude?.enabled ? {
      executor: "claude",
      label: "Claude Sonnet 5",
      reason: "AUTO_DELEGATED_TO_CLAUDE",
      cfg: { ...config, executor: "claude", stateDir: config.claude.stateDir, claudeHome: config.claude.homeDir },
      request: routedProject ? { ...baseRequest, executionProfile: CLAUDE_EXECUTION_PROFILE } : baseRequest,
    } : null;
    const codexAttempt = {
      executor: "codex",
      label: "Codex",
      reason: "AUTO_DELEGATED_TO_CODEX",
      cfg: config,
      request: routedProject ? { ...baseRequest, executionProfile: routedProject.executionProfile } : baseRequest,
    };
    const attempts = (complexity === "high"
      ? [claudeAttempt, codexAttempt]
      : [codexAttempt, claudeAttempt]).filter(Boolean);
    let lastQuota = null;
    let lastError = null;
    for (const attempt of attempts) {
      let routed;
      let response;
      try {
        response = await config.gatewayInvoker(attempt.cfg, "route", attempt.request);
        routed = response?.result ?? response;
      } catch (error) {
        lastError = error;
        continue;
      }
      const taskId = taskIdFromResponse(response);
      const routedProjectId = typeof routed?.task?.projectId === "string" ? routed.task.projectId : targetRequired ? projectId : undefined;
      if (routed?.outcome === "pass") return { outcome: "pass" };
      if (routed?.outcome === "needs_target") {
        return {
          outcome: "block",
          reason: "AUTO_DELEGATION_NEEDS_TARGET",
          message: GATE_MESSAGES.needsTarget,
          category: "needs_target",
          metadata: { capability: intent.capability, executor: attempt.executor, targetReason: routed.reason },
        };
      }
      if (routed?.outcome === "browser_tool_unavailable") {
        return {
          outcome: "block",
          reason: "BROWSER_TOOL_UNAVAILABLE",
          message: GATE_MESSAGES.browserUnavailable,
          category: "capability_unavailable",
          metadata: { capability: intent.capability, executor: attempt.executor, handoffPlan: routed.handoffPlan },
        };
      }
      if (routed?.outcome === "approval_required") {
        return {
          outcome: "block",
          reason: "OPENCLAW_APPROVAL_REQUIRED",
          message: GATE_MESSAGES.approvalRequired,
          category: "approval",
          metadata: { capability: intent.capability, executor: attempt.executor, proposal: routed.proposal },
        };
      }
      if (routed?.outcome === "blocked") {
        return {
          outcome: "block",
          reason: routed.code,
          message: GATE_MESSAGES.hardBlocked,
          category: "policy",
        };
      }
      if (routed?.outcome === "quota_exhausted") {
        lastQuota = routed;
        continue;
      }
      return {
        outcome: "block",
        reason: attempt.reason,
        message: GATE_MESSAGES.delegated(attempt.label, taskId),
        category: "delegated",
        metadata: { ...(routedProjectId ? { projectId: routedProjectId } : {}), capability: intent.capability, executor: attempt.executor, complexity, ...(taskId ? { taskId } : {}) },
      };
    }
    if (lastQuota) {
      if (config.autoDelegate.quotaFallback.mainModelTakeover === true) {
        // Owner opted in: every enabled delegation pool is out of quota, so the OpenClaw
        // main model handles this programming request directly. All owner/forbidden/
        // sensitive gates already ran before any route call, so only the delegation is
        // relaxed — not the security boundary.
        return { outcome: "pass" };
      }
      return {
        outcome: "block",
        reason: "AUTO_DELEGATION_QUOTA_EXHAUSTED",
        message: GATE_MESSAGES.quotaExhausted,
        category: "availability",
        metadata: { capability: intent.capability, pool: lastQuota.pool, source: lastQuota.source, expiresAt: lastQuota.expiresAt },
      };
    }
    return {
      outcome: "block",
      reason: "AUTO_DELEGATION_SUBMIT_FAILED",
      message: GATE_MESSAGES.submitFailed(sanitizeConfiguredString(lastError instanceof Error ? lastError.message : "unknown error", config, 500)),
      category: "availability",
    };
  };
}

function createDynamicTools(config) {
  const submit = {
    name: "programming_delegate_submit",
    label: "Dynamic Programming Delegate Submit",
    description: "Owner-only central-orchestrator entry. Freezes a task contract, selects Codex Sol or complexity-matched Claude Sonnet/Opus from exact quota evidence, and queues one isolated task. Fable is never an execution candidate.",
    parameters: DynamicTaskSchema,
    execute: async (_toolCallId, params) => {
      try {
        const prepared = prepareDynamicContract(config, params);
        const quotas = readQuotaSnapshot(config.dynamicDelegate);
        const decision = decideDynamicProgramming(prepared.contract, quotas);
        appendDynamicDecision(config, prepared.contract, quotas, decision);
        if (!decision.selected) {
          return toolResult({ ok: false, action: "submit", outcome: "wait", reason: decision.reason, decision: sanitizeOutput(decision, config) });
        }
        const prior = reserveDynamicDispatch(config, prepared.delegationId, prepared.requestHash, decision);
        if (prior) return toolResult({ ok: true, action: "submit", replayed: true, delegation: sanitizeOutput(prior, config) });
        const runtime = dynamicRuntimeConfig(config, decision.selected.executor);
        const response = await config.gatewayInvoker(runtime, "route", {
          objective: prepared.contract.objective,
          capability: prepared.capability,
          risk: prepared.contract.risk,
          idempotencyKey: `dynamic-${prepared.delegationId}`,
          ownerInitiated: true,
          attended: true,
          actorId: "openclaw-dynamic-delegate",
          targetPaths: [prepared.targetPath],
          allowedLocalRoots: config.dynamicDelegate.allowedLocalRoots,
          include: prepared.include,
          exclude: prepared.exclude,
          verificationCommands: prepared.verificationCommands,
          executionProfile: decision.selected.executionProfile,
          metadata: {
            dynamicPolicyVersion: DYNAMIC_POLICY_VERSION,
            dynamicDecisionHash: decision.decisionHash,
            taskContractFingerprint: decision.taskFingerprint,
            requiredTools: prepared.contract.requiredTools,
            complexity: prepared.contract.complexity,
            contextBytes: prepared.contract.contextBytes,
            fableGeneralCandidate: false,
          },
          ...(prepared.baseRef ? { baseRef: prepared.baseRef } : {}),
        });
        const routed = response?.result ?? response;
        if (routed?.outcome !== "delegated" || typeof routed?.task?.taskId !== "string" || typeof routed?.task?.projectId !== "string") {
          failDynamicDispatch(config, prepared.delegationId, routed?.outcome ?? "route_failed");
          return toolResult({ ok: false, action: "submit", outcome: routed?.outcome ?? "route_failed", response: sanitizeOutput(response, config), decision: sanitizeOutput(decision, config) });
        }
        const handle = completeDynamicDispatch(config, prepared.delegationId, decision, routed.task.projectId, routed.task.taskId);
        return toolResult({ ok: true, action: "submit", replayed: false, delegation: sanitizeOutput(handle, config), response: sanitizeOutput(response, config) });
      } catch (error) {
        const code = error instanceof IntegrationError ? error.code : "DYNAMIC_DELEGATION_ERROR";
        const message = error instanceof Error ? sanitizeConfiguredString(error.message, config, 1000) : "dynamic delegation failed";
        return toolResult({ ok: false, action: "submit", error: { code, message } });
      }
    },
  };
  const handleTool = (action) => ({
    name: `programming_delegate_${action}`,
    label: `Dynamic Programming Delegate ${action[0].toUpperCase()}${action.slice(1)}`,
    description: `Owner-only ${action} lookup for a dynamic programming delegation handle.`,
    parameters: DynamicHandleSchema,
    execute: async (_toolCallId, params) => {
      try {
        const raw = asRecord(params);
        assertOnlyKeys(raw, action === "cancel" ? ["delegation_id", "reason"] : ["delegation_id"]);
        const delegationId = requiredString(raw, "delegation_id", { maxLength: 128, pattern: IDENTIFIER_PATTERN });
        const row = getDynamicDispatch(config, delegationId);
        if (!row || row.state !== "delegated") throw new IntegrationError("DELEGATION_NOT_FOUND", "dynamic delegation handle is not active");
        const runtime = dynamicRuntimeConfig(config, row.executor);
        const request = { projectId: row.projectId, taskId: row.taskId, taskScopedBinding: true, ...(action === "cancel" && raw.reason ? { reason: optionalString(raw, "reason", { maxLength: 2000 }) } : {}) };
        const response = await config.gatewayInvoker(runtime, action, request);
        return toolResult({ ok: true, action, delegation: sanitizeOutput(row, config), response: sanitizeOutput(response, config) });
      } catch (error) {
        const code = error instanceof IntegrationError ? error.code : "DYNAMIC_DELEGATION_ERROR";
        const message = error instanceof Error ? sanitizeConfiguredString(error.message, config, 1000) : "dynamic delegation lookup failed";
        return toolResult({ ok: false, action, error: { code, message } });
      }
    },
  });
  return [submit, handleTool("status"), handleTool("cancel"), handleTool("result")];
}

function prepareDynamicContract(config, params) {
  const raw = asRecord(params);
  assertOnlyKeys(raw, ["objective", "idempotency_key", "target_path", "mode", "risk", "required_tools", "complexity", "context_bytes", "write_scope", "exclude_paths", "verification_commands", "base_ref"]);
  const objective = requiredString(raw, "objective", { maxLength: 50000 });
  const delegationId = requiredString(raw, "idempotency_key", { maxLength: 128, pattern: IDENTIFIER_PATTERN });
  const mode = requiredEnum(raw, "mode", ["change", "review", "diagnose", "plan"]);
  const risk = requiredEnum(raw, "risk", ["low", "medium", "high"]);
  const intent = classifyDelegationIntent(objective, true);
  if (!intent.matched || intent.forbidden) throw new IntegrationError("DYNAMIC_SCOPE_FORBIDDEN", "objective is not eligible isolated programming work or requests an external/control-plane effect");
  const targetPath = canonicalTargetPath(requiredString(raw, "target_path", { maxLength: 4096 }));
  if (!config.dynamicDelegate.allowedLocalRoots.some((root) => pathContained(targetPath, root))) throw new IntegrationError("DYNAMIC_TARGET_OUTSIDE_ALLOWED_ROOT", "target is outside the frozen dynamic delegation roots");
  const requiredTools = dynamicStringArray(raw.required_tools, "required_tools", 30);
  if (requiredTools.some((tool) => ["Sudo", "ServiceControl", "Deploy", "ExternalSend"].includes(tool))) throw new IntegrationError("DYNAMIC_CONTROL_PLANE_TOOL_FORBIDDEN", "control-plane-only tools cannot be delegated");
  const complexity = dynamicStringArray(raw.complexity, "complexity", 20);
  const contextBytes = raw.context_bytes;
  if (!Number.isInteger(contextBytes) || contextBytes < 0 || contextBytes > 20_000_000) throw new IntegrationError("INVALID_ARGUMENT", "context_bytes is invalid");
  const writeScope = safeScopeArray(raw.write_scope, "write_scope");
  const exclude = safeScopeArray(raw.exclude_paths ?? [], "exclude_paths");
  if (mode === "change" && writeScope.length === 0) throw new IntegrationError("WRITE_SCOPE_REQUIRED", "change tasks require a frozen non-empty write_scope");
  if (mode !== "change" && writeScope.length > 0) throw new IntegrationError("READ_ONLY_SCOPE_MISMATCH", "review/diagnose/plan tasks must not declare a write_scope");
  const verificationCommands = dynamicVerificationCommands(raw.verification_commands);
  if (mode === "change" && verificationCommands.length === 0) throw new IntegrationError("VERIFICATION_PLAN_REQUIRED", "change tasks require at least one deterministic verification command");
  const contract = Object.freeze({ objective, mode, risk, requiredTools, complexity, contextBytes, writeScope, verificationCommands });
  const requestHash = contractFingerprint({ ...contract, targetPath, exclude, baseRef: raw.base_ref ?? null });
  const capability = mode === "change" ? (intent.capability === "script_build" ? "script_build" : "code_change") : mode === "diagnose" ? "code_diagnose" : "code_review";
  return Object.freeze({ contract, delegationId, requestHash, targetPath, include: mode === "change" ? writeScope : ["**"], exclude, verificationCommands, capability, ...(raw.base_ref ? { baseRef: optionalString(raw, "base_ref", { maxLength: 256, pattern: BASE_REF_PATTERN }) } : {}) });
}

function dynamicStringArray(value, label, maximum) {
  if (!Array.isArray(value) || value.length > maximum || value.some((entry) => typeof entry !== "string" || !entry || entry.length > 128 || entry.includes("\0"))) throw new IntegrationError("INVALID_ARGUMENT", `${label} is invalid`);
  return Object.freeze([...new Set(value)]);
}

function safeScopeArray(value, label) {
  const values = dynamicStringArray(value, label, 100);
  for (const pattern of values) if (pattern.startsWith("/") || pattern.split("/").includes("..")) throw new IntegrationError("INVALID_ARGUMENT", `${label} contains an unsafe pattern`);
  return values;
}

function dynamicVerificationCommands(value) {
  if (!Array.isArray(value) || value.length > 20) throw new IntegrationError("INVALID_ARGUMENT", "verification_commands is invalid");
  const ids = new Set();
  return Object.freeze(value.map((entry) => {
    const row = asRecord(entry, "verification command");
    assertOnlyKeys(row, ["id", "argv", "timeout_ms"]);
    const id = requiredString(row, "id", { maxLength: 81, pattern: IDENTIFIER_PATTERN });
    if (ids.has(id)) throw new IntegrationError("INVALID_ARGUMENT", "verification command ids must be unique");
    ids.add(id);
    const argv = boundedStringArray(row.argv, `verification argv ${id}`, { minimum: 1, maximum: 64 });
    return Object.freeze({ id, argv, timeoutMs: boundedInteger(row.timeout_ms, 600000, 50, 3600000, `verification timeout ${id}`) });
  }));
}

function canonicalTargetPath(value) {
  if (!isAbsolute(value) || value.includes("\0")) throw new IntegrationError("INVALID_ARGUMENT", "target_path must be absolute");
  try { return realpathSync(value); } catch { throw new IntegrationError("DYNAMIC_TARGET_NOT_FOUND", "target_path must exist"); }
}

function pathContained(path, root) {
  const offset = relative(root, path);
  return offset === "" || (offset !== ".." && !offset.startsWith(`..${sep}`) && !isAbsolute(offset));
}

function dynamicRuntimeConfig(config, executor) {
  if (executor === "claude") return Object.freeze({ ...config, executor: "claude", stateDir: config.dynamicDelegate.claudeStateDir, claudeHome: config.dynamicDelegate.claudeHomeDir });
  return Object.freeze({ ...config, executor: "codex" });
}

function dynamicRegistry(config) {
  mkdirSync(dirname(config.dynamicDelegate.registryPath), { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(config.dynamicDelegate.registryPath);
  db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=30000; CREATE TABLE IF NOT EXISTS dispatches (delegation_id TEXT PRIMARY KEY, request_hash TEXT NOT NULL, state TEXT NOT NULL, executor TEXT, model TEXT, project_id TEXT, task_id TEXT, decision_json TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_error TEXT);");
  return db;
}

function reserveDynamicDispatch(config, delegationId, requestHash, decision) {
  const db = dynamicRegistry(config);
  try {
    db.exec("BEGIN IMMEDIATE");
    const row = db.prepare("SELECT * FROM dispatches WHERE delegation_id=?").get(delegationId);
    if (row) {
      if (row.request_hash !== requestHash) throw new IntegrationError("IDEMPOTENCY_CONFLICT", "delegation id was already used for a different frozen task contract");
      if (row.state === "delegated") { db.exec("COMMIT"); return dynamicRow(row); }
      throw new IntegrationError("DYNAMIC_DISPATCH_IN_PROGRESS", "the same dynamic delegation is already reserved or failed closed");
    }
    const now = new Date().toISOString();
    db.prepare("INSERT INTO dispatches(delegation_id,request_hash,state,executor,model,decision_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)").run(delegationId, requestHash, "dispatching", decision.selected.executor, decision.selected.model, JSON.stringify(decision), now, now);
    db.exec("COMMIT");
    return null;
  } catch (error) {
    try { db.exec("ROLLBACK"); } catch { /* no active transaction */ }
    throw error;
  } finally { db.close(); }
}

function completeDynamicDispatch(config, delegationId, decision, projectId, taskId) {
  const db = dynamicRegistry(config);
  try {
    const now = new Date().toISOString();
    db.prepare("UPDATE dispatches SET state='delegated',project_id=?,task_id=?,updated_at=? WHERE delegation_id=? AND state='dispatching'").run(projectId, taskId, now, delegationId);
    return dynamicRow(db.prepare("SELECT * FROM dispatches WHERE delegation_id=?").get(delegationId));
  } finally { db.close(); }
}

function failDynamicDispatch(config, delegationId, error) {
  const db = dynamicRegistry(config);
  try { db.prepare("UPDATE dispatches SET state='failed',last_error=?,updated_at=? WHERE delegation_id=? AND state='dispatching'").run(String(error).slice(0, 500), new Date().toISOString(), delegationId); }
  finally { db.close(); }
}

function getDynamicDispatch(config, delegationId) {
  const db = dynamicRegistry(config);
  try { const row = db.prepare("SELECT * FROM dispatches WHERE delegation_id=?").get(delegationId); return row ? dynamicRow(row) : null; }
  finally { db.close(); }
}

function dynamicRow(row) {
  return Object.freeze({ delegationId: row.delegation_id, state: row.state, executor: row.executor, model: row.model, projectId: row.project_id, taskId: row.task_id, decision: JSON.parse(row.decision_json), createdAt: row.created_at, updatedAt: row.updated_at });
}

function appendDynamicDecision(config, contract, quotas, decision) {
  mkdirSync(dirname(config.dynamicDelegate.decisionLogPath), { recursive: true, mode: 0o700 });
  const record = { at: new Date().toISOString(), policyVersion: DYNAMIC_POLICY_VERSION, taskFingerprint: contractFingerprint(contract), mode: contract.mode, risk: contract.risk, quotas, decision };
  appendFileSync(config.dynamicDelegate.decisionLogPath, `${JSON.stringify(record)}\n`, { encoding: "utf8", mode: 0o600 });
}

export function createCodexDelegationPlugin(dependencies = {}) {
  const gatewayInvoker = dependencies.gatewayInvoker ?? invokeGatewayCli;
  return {
    id: "codex-delegation-gateway",
    name: "Codex Delegation Gateway",
    description: "Owner-only, fail-closed bridge to the local Codex capability delegation gateway.",
    register(api) {
      const resolved = resolvePluginConfig(api.pluginConfig);
      if (!resolved.enabled) {
        api.logger.info?.("codex-delegation-gateway: disabled by config");
        return;
      }
      const config = Object.freeze({ ...resolved, executor: "codex", gatewayInvoker });
      const tools = [
        createTool(config, "codex", "Codex", "submit", SubmitSchema, submitRequest),
        createTool(config, "codex", "Codex", "status", TaskSchema, taskRequest),
        createTool(config, "codex", "Codex", "cancel", CancelSchema, cancelRequest),
        createTool(config, "codex", "Codex", "result", TaskSchema, taskRequest),
      ];
      if (resolved.claude.enabled) {
        const claudeConfig = Object.freeze({
          ...resolved,
          executor: "claude",
          stateDir: resolved.claude.stateDir,
          claudeHome: resolved.claude.homeDir,
          gatewayInvoker,
        });
        tools.push(
          createTool(claudeConfig, "claude", "Claude Sonnet 5", "submit", SubmitSchema, submitRequest),
          createTool(claudeConfig, "claude", "Claude Sonnet 5", "status", TaskSchema, taskRequest),
          createTool(claudeConfig, "claude", "Claude Sonnet 5", "cancel", CancelSchema, cancelRequest),
          createTool(claudeConfig, "claude", "Claude Sonnet 5", "result", TaskSchema, taskRequest),
        );
      }
      if (resolved.dynamicDelegate.enabled) tools.push(...createDynamicTools(config));
      for (const tool of tools) {
        api.registerTool((context) => (context.senderIsOwner === true ? tool : null), { name: tool.name });
      }
      if (config.autoDelegate.enabled) {
        if (typeof api.on !== "function") {
          throw new IntegrationError("HOOK_API_UNAVAILABLE", "autoDelegate requires the OpenClaw before_agent_run hook API");
        }
        api.on("before_agent_run", createAutoDelegateHook(config), { name: "codex-delegation-auto-route", priority: 1000 });
      }
      api.logger.info?.(`codex-delegation-gateway: registered ${tools.length} owner-only tools`);
    },
  };
}

export { TOOL_NAMES };
export default createCodexDelegationPlugin();
