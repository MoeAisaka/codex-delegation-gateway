import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

export const DYNAMIC_POLICY_VERSION = "2026-07-22.coding-delegation.v2.7";
export const RESET_PRIORITY_RESERVE_FLOOR_PCT = 10;
export const RESET_PRIORITY_LOOKAHEAD_SECONDS = 6 * 60 * 60;
export const WEEKLY_BALANCE_HYSTERESIS_PCT = 5;
export const WEEKLY_BALANCE_PERIOD_SECONDS = 7 * 24 * 60 * 60;
export const CLAUDE_PROFILES = Object.freeze({
  sonnet: Object.freeze({ provider: "anthropic", model: "sonnet", reasoningEffort: "xhigh", outputFormat: "stream-json", sessionPersistence: false }),
  opus: Object.freeze({ provider: "anthropic", model: "opus", reasoningEffort: "xhigh", outputFormat: "stream-json", sessionPersistence: false }),
});
export const CODEX_PROFILES = Object.freeze({
  xhigh: Object.freeze({ model: "gpt-5.6-sol", reasoningEffort: "xhigh", serviceTier: "default", fast: false }),
  max: Object.freeze({ model: "gpt-5.6-sol", reasoningEffort: "max", serviceTier: "default", fast: false }),
});

const COMPLEXITY_WEIGHTS = Object.freeze({
  repo_scale_medium: 1,
  repo_scale_large: 2,
  cross_module: 1,
  cross_repo: 2,
  concurrency_or_state_machine: 2,
  migration: 2,
  unfamiliar_tech: 1,
  architecture_required: 3,
  independent_final_review_high_stakes: 3,
});
const CLAUDE_NATIVE_TOOLS = new Set(["Read", "Edit", "Write", "Glob", "Grep"]);
const CLAUDE_SPLITTABLE_TOOLS = new Set(["Test", "Lint", "Build", "GitCommit"]);

export function readQuotaSnapshot(config, nowMs = Date.now()) {
  const codex = readCodexQuota(config.codexQuotaStatePath, nowMs, config.codexQuotaMaxAgeSeconds);
  const claudeAuth = readProviderAuth(config.codexQuotaStatePath, "claude-cli", nowMs, config.providerAuthMaxAgeSeconds);
  const claude = readClaudeQuota(config.claudeUsageProbePath, nowMs, config.claudeQuotaMaxAgeSeconds, claudeAuth);
  return Object.freeze({ observedAtMs: nowMs, codex, claude });
}

export function decideDynamicProgramming(contract, quotas, exclusions = []) {
  validateContract(contract);
  const excluded = new Set(exclusions);
  const complexity = complexityTier(contract.complexity, contract.contextBytes);
  const codex = candidate("codex", contract.risk === "high" ? "gpt-5.6-sol:max" : "gpt-5.6-sol:xhigh", quotas.codex, !excluded.has("codex"));
  const claudeModel = complexity.tier === "T2" ? "opus" : "sonnet";
  const claudeTools = claudeCompatibility(contract);
  const claude = candidate("claude", claudeModel, quotas.claude, !excluded.has("claude") && contract.risk !== "high" && claudeTools.eligible);
  claude.compatibility = claudeTools;
  const resetPriority = quotaResetPriority([codex, claude], quotas.observedAtMs);
  const weeklyBalance = weeklyQuotaBalance([codex, claude], quotas.observedAtMs);

  let chosen = null;
  let reason = "no_eligible_candidate";
  if (contract.risk === "high") {
    if (codex.eligible && codex.remainingPct !== null && codex.remainingPct >= 10) {
      chosen = codex;
      reason = "high_risk_codex_max";
    } else {
      reason = "high_risk_wait_for_codex_max";
    }
  } else if (resetPriority.selectedExecutor) {
    chosen = resetPriority.selectedExecutor === "codex" ? codex : claude;
    reason = `quota_reset_urgency_${chosen.executor}`;
  } else if (weeklyBalance.selectedExecutor) {
    chosen = weeklyBalance.selectedExecutor === "codex" ? codex : claude;
    reason = `weekly_quota_balance_${chosen.executor}`;
  } else if (contract.mode === "review" || contract.mode === "plan") {
    if (claude.eligible) {
      chosen = claude;
      reason = "read_oriented_complexity_matched_claude";
    } else if (codex.eligible && codex.remainingPct !== null && codex.remainingPct >= 10) {
      chosen = codex;
      reason = "claude_unavailable_codex_fallback";
    }
  } else if (codex.eligible && codex.remainingPct !== null && codex.remainingPct >= 20) {
    chosen = codex;
    reason = "codex_primary_normal_headroom";
  } else if (codex.eligible && codex.remainingPct !== null && codex.remainingPct >= 10) {
    if (claude.eligible) {
      chosen = claude;
      reason = "codex_conservation_band_yields_to_claude";
    } else {
      chosen = codex;
      reason = "codex_conservation_band_no_eligible_claude";
    }
  } else if (claude.eligible) {
    chosen = claude;
    reason = "codex_below_hard_floor_claude_fallback";
  }

  const selected = chosen ? Object.freeze({
    executor: chosen.executor,
    model: chosen.model,
    executionProfile: chosen.executor === "codex"
      ? (contract.risk === "high" ? CODEX_PROFILES.max : CODEX_PROFILES.xhigh)
      : CLAUDE_PROFILES[chosen.model],
  }) : null;
  const stable = {
    policyVersion: DYNAMIC_POLICY_VERSION,
    taskFingerprint: contractFingerprint(contract),
    complexity,
    candidates: [codex, claude],
    resetPriority,
    weeklyBalance,
    selected: selected ? {
      executor: selected.executor,
      model: selected.model,
      executionProfile: selected.executionProfile,
    } : null,
    reason,
  };
  return Object.freeze({
    ...stable,
    decisionHash: createHash("sha256").update(JSON.stringify(stable)).digest("hex"),
  });
}

export function contractFingerprint(contract) {
  return createHash("sha256").update(stableJson(contract)).digest("hex");
}

function readCodexQuota(path, nowMs, maxAgeSeconds = 180) {
  const raw = readJson(path);
  const checkedAtMs = numberOrNull(raw?.checkedAtMs);
  const fresh = checkedAtMs !== null && nowMs >= checkedAtMs && nowMs - checkedAtMs <= maxAgeSeconds * 1000;
  const windows = quotaWindows([
    ["h5", raw?.codex?.remaining5hPercent, raw?.codex?.resets5hAt],
    ["weekly", raw?.codex?.remainingWeeklyPercent, raw?.codex?.resetsWeeklyAt],
  ], nowMs);
  const healthy = raw?.healthy === true && raw?.codex?.exhausted !== true && fresh && windows.length > 0;
  const nextReset = earliestUpcomingReset(windows);
  return Object.freeze({
    source: typeof raw?.source === "string" ? raw.source : "unavailable",
    fresh,
    healthy,
    remainingPct: healthy ? Math.min(...windows.map((window) => window.remainingPct)) : null,
    observedWindows: windows.length,
    missing5hMeansNotExposed: raw?.codex?.remaining5hPercent == null,
    quotaWindows: Object.freeze(windows),
    auth: Object.freeze({ usable: true, fresh: true, status: "not_required", expiresAtMs: null }),
    nextResetAtMs: healthy ? nextReset?.resetAtMs ?? null : null,
    nextResetHorizon: healthy ? nextReset?.horizon ?? null : null,
  });
}

function readClaudeQuota(path, nowMs, maxAgeSeconds = 1800, auth = {}) {
  const raw = readJson(path);
  const fetchedAt = numberOrNull(raw?.fetched_at_epoch);
  const fresh = fetchedAt !== null && nowMs >= fetchedAt * 1000 && nowMs - fetchedAt * 1000 <= maxAgeSeconds * 1000;
  const sessionUsed = numberOrNull(raw?.session_used_pct);
  const weeklyUsed = numberOrNull(raw?.weekly_all_used_pct);
  const quotaHealthy = raw?.ok === true && fresh && sessionUsed !== null && weeklyUsed !== null;
  const healthy = quotaHealthy && auth?.usable === true && auth?.fresh === true;
  const windows = quotaWindows([
    ["h5", sessionUsed === null ? null : Math.max(0, 100 - sessionUsed), raw?.session_resets_at],
    ["weekly", weeklyUsed === null ? null : Math.max(0, 100 - weeklyUsed), raw?.weekly_all_resets_at],
  ], nowMs);
  const nextReset = earliestUpcomingReset(windows);
  return Object.freeze({
    source: "claude_subscription_usage",
    fresh,
    healthy,
    quotaHealthy,
    auth: Object.freeze({
      usable: auth?.usable === true,
      fresh: auth?.fresh === true,
      status: typeof auth?.status === "string" ? auth.status : "missing",
      expiresAtMs: auth?.expiresAtMs ?? null,
    }),
    remainingPct: healthy ? Math.min(100 - sessionUsed, 100 - weeklyUsed) : null,
    sessionRemainingPct: sessionUsed === null ? null : Math.max(0, 100 - sessionUsed),
    weeklyAllRemainingPct: weeklyUsed === null ? null : Math.max(0, 100 - weeklyUsed),
    quotaWindows: Object.freeze(windows),
    nextResetAtMs: healthy ? nextReset?.resetAtMs ?? null : null,
    nextResetHorizon: healthy ? nextReset?.horizon ?? null : null,
  });
}

function readProviderAuth(path, provider, nowMs, maxAgeSeconds = 180) {
  const raw = readJson(path);
  const row = raw?.providerAuth?.[provider];
  const checkedAtMs = numberOrNull(row?.checkedAtMs);
  const fresh = checkedAtMs !== null && nowMs >= checkedAtMs && nowMs - checkedAtMs <= maxAgeSeconds * 1000;
  const expiresAtMs = timestampMsOrNull(row?.expiresAt);
  const refreshable = row?.status === "refreshable";
  const acceptedStatus = row?.status === "ok" || row?.status === "expiring" || refreshable;
  const unexpired = refreshable || expiresAtMs === null || expiresAtMs > nowMs;
  return Object.freeze({
    usable: row?.usable === true && acceptedStatus && fresh && unexpired,
    fresh,
    status: typeof row?.status === "string" ? row.status : "missing",
    expiresAtMs,
  });
}

function candidate(executor, model, quota, allowed) {
  const weekly = quota?.quotaWindows?.find((entry) => entry.horizon === "weekly") ?? null;
  return {
    executor,
    model,
    eligible: Boolean(allowed && quota?.healthy && quota.remainingPct !== null && quota.remainingPct > 0),
    remainingPct: quota?.remainingPct ?? null,
    quotaFresh: quota?.fresh === true,
    authUsable: quota?.auth?.usable === true,
    authFresh: quota?.auth?.fresh === true,
    authStatus: quota?.auth?.status ?? "missing",
    authExpiresAtMs: quota?.auth?.expiresAtMs ?? null,
    weeklyRemainingPct: weekly?.remainingPct ?? null,
    weeklyResetAtMs: weekly?.resetAtMs ?? null,
    nextResetAtMs: quota?.nextResetAtMs ?? null,
    nextResetHorizon: quota?.nextResetHorizon ?? null,
  };
}

function weeklyQuotaBalance(candidates, nowMs) {
  const decisionNowMs = numberOrNull(nowMs) ?? Date.now();
  const comparable = candidates.filter((entry) => entry.eligible
    && entry.remainingPct !== null
    && entry.remainingPct >= RESET_PRIORITY_RESERVE_FLOOR_PCT
    && entry.quotaFresh
    && entry.weeklyRemainingPct !== null
    && entry.weeklyResetAtMs !== null
    && entry.weeklyResetAtMs > decisionNowMs);
  const rows = comparable.map((entry) => {
    const secondsUntilReset = Math.min(
      WEEKLY_BALANCE_PERIOD_SECONDS,
      Math.max(0, (entry.weeklyResetAtMs - decisionNowMs) / 1000),
    );
    const targetRemainingPct = RESET_PRIORITY_RESERVE_FLOOR_PCT
      + (100 - RESET_PRIORITY_RESERVE_FLOOR_PCT) * (secondsUntilReset / WEEKLY_BALANCE_PERIOD_SECONDS);
    return Object.freeze({
      executor: entry.executor,
      weeklyRemainingPct: entry.weeklyRemainingPct,
      weeklyResetAtMs: entry.weeklyResetAtMs,
      targetRemainingPct: Math.round(targetRemainingPct * 1000) / 1000,
      surplusPct: Math.round((entry.weeklyRemainingPct - targetRemainingPct) * 1000) / 1000,
    });
  }).sort((left, right) => right.surplusPct - left.surplusPct || left.executor.localeCompare(right.executor));
  const gapPct = rows.length === 2 ? Math.round(Math.abs(rows[0].surplusPct - rows[1].surplusPct) * 1000) / 1000 : null;
  const selected = rows.length === 2 && gapPct >= WEEKLY_BALANCE_HYSTERESIS_PCT ? rows[0] : null;
  return Object.freeze({
    applied: selected !== null,
    selectedExecutor: selected?.executor ?? null,
    reserveFloorPct: RESET_PRIORITY_RESERVE_FLOOR_PCT,
    hysteresisPct: WEEKLY_BALANCE_HYSTERESIS_PCT,
    periodSeconds: WEEKLY_BALANCE_PERIOD_SECONDS,
    surplusGapPct: gapPct,
    candidates: Object.freeze(rows),
  });
}

function quotaResetPriority(candidates, nowMs) {
  const decisionNowMs = numberOrNull(nowMs) ?? Date.now();
  const comparable = candidates.filter((entry) => entry.eligible);
  const urgent = comparable
    .filter((entry) => entry.remainingPct !== null && entry.remainingPct >= RESET_PRIORITY_RESERVE_FLOOR_PCT)
    .map((entry) => ({
      executor: entry.executor,
      remainingPct: entry.remainingPct,
      resetAtMs: entry.nextResetAtMs,
      resetHorizon: entry.nextResetHorizon,
      secondsUntilReset: entry.nextResetAtMs === null ? null : Math.floor((entry.nextResetAtMs - decisionNowMs) / 1000),
    }))
    .filter((entry) => entry.secondsUntilReset !== null
      && entry.secondsUntilReset > 0
      && entry.secondsUntilReset <= RESET_PRIORITY_LOOKAHEAD_SECONDS)
    .sort((left, right) => left.secondsUntilReset - right.secondsUntilReset || left.executor.localeCompare(right.executor));
  const selected = comparable.length >= 2 && urgent.length > 0 ? urgent[0] : null;
  return Object.freeze({
    applied: selected !== null,
    selectedExecutor: selected?.executor ?? null,
    selectedResetAtMs: selected?.resetAtMs ?? null,
    selectedResetHorizon: selected?.resetHorizon ?? null,
    selectedSecondsUntilReset: selected?.secondsUntilReset ?? null,
    reserveFloorPct: RESET_PRIORITY_RESERVE_FLOOR_PCT,
    lookaheadSeconds: RESET_PRIORITY_LOOKAHEAD_SECONDS,
    urgentCandidates: Object.freeze(urgent),
  });
}

function quotaWindows(rows, nowMs) {
  return Object.freeze(rows.flatMap(([horizon, remainingRaw, resetRaw]) => {
    const remainingPct = numberOrNull(remainingRaw);
    if (remainingPct === null) return [];
    const resetAtMs = timestampMsOrNull(resetRaw);
    return [Object.freeze({
      horizon,
      remainingPct,
      resetAtMs: resetAtMs !== null && resetAtMs > nowMs ? resetAtMs : null,
    })];
  }));
}

function earliestUpcomingReset(windows) {
  const known = windows.filter((window) => window.resetAtMs !== null);
  return known.length === 0 ? null : known.reduce((earliest, current) => current.resetAtMs < earliest.resetAtMs ? current : earliest);
}

function complexityTier(flags, contextBytes) {
  const factors = {};
  let score = 0;
  for (const flag of flags) {
    const weight = COMPLEXITY_WEIGHTS[flag] ?? 0;
    if (weight > 0) {
      factors[flag] = weight;
      score += weight;
    }
  }
  if (contextBytes > 400_000) {
    factors.context_over_400k_bytes = 2;
    score += 2;
  } else if (contextBytes > 200_000) {
    factors.context_over_200k_bytes = 1;
    score += 1;
  }
  return Object.freeze({ score, factors: Object.freeze(factors), tier: score <= 1 ? "T1" : "T2" });
}

function claudeCompatibility(contract) {
  const incompatible = [];
  const splittable = [];
  for (const tool of contract.requiredTools) {
    if (CLAUDE_NATIVE_TOOLS.has(tool)) continue;
    if (CLAUDE_SPLITTABLE_TOOLS.has(tool)) splittable.push(tool);
    else incompatible.push(tool);
  }
  const verificationReady = contract.mode !== "change" || contract.verificationCommands.length > 0;
  return Object.freeze({
    eligible: incompatible.length === 0 && verificationReady,
    outcome: incompatible.length > 0 ? "incompatible" : splittable.length > 0 ? "splittable" : "compatible",
    incompatible: Object.freeze(incompatible),
    splittable: Object.freeze(splittable),
  });
}

function validateContract(contract) {
  if (!contract || typeof contract !== "object" || Array.isArray(contract)) throw new Error("INVALID_DYNAMIC_CONTRACT");
  if (!["change", "review", "diagnose", "plan"].includes(contract.mode)) throw new Error("INVALID_DYNAMIC_MODE");
  if (!["low", "medium", "high"].includes(contract.risk)) throw new Error("INVALID_DYNAMIC_RISK");
  if (!Array.isArray(contract.complexity) || !Array.isArray(contract.requiredTools) || !Array.isArray(contract.verificationCommands)) throw new Error("INCOMPLETE_DYNAMIC_CONTRACT");
  if (!Number.isInteger(contract.contextBytes) || contract.contextBytes < 0 || contract.contextBytes > 20_000_000) throw new Error("INVALID_CONTEXT_BYTES");
  if (contract.mode === "change" && (!Array.isArray(contract.writeScope) || contract.writeScope.length === 0)) throw new Error("WRITE_SCOPE_REQUIRED");
  if (contract.mode === "change" && contract.verificationCommands.length === 0) throw new Error("VERIFICATION_PLAN_REQUIRED");
}

function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return null;
  }
}

function numberOrNull(value) {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function timestampMsOrNull(value) {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value < 100_000_000_000 ? Math.floor(value * 1000) : Math.floor(value);
  }
  if (typeof value === "string" && value.trim()) {
    const parsed = Date.parse(value);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

function stableJson(value) {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stableJson(value[key])}`).join(",")}}`;
  return JSON.stringify(value);
}
