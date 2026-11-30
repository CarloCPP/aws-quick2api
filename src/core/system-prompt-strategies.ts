import { jsonStringUtf8Bytes } from "./media-utils.js";
import {
  deepSanitizeClientSystemPrompt,
  extractCompactCustomSkillsFromRaw,
  normalizeSystemReminderTagsForUpstream,
  sanitizeClientSystemPromptForQuick,
  trimRedundantIdeBoilerplateWhenToolsActive,
} from "./tool-bridge.js";
import type { SanitizeClientSystemPromptMode } from "./types.js";

export interface SystemPromptStrategyContext {
  /** System prompt text (after billing-header stripping). */
  readonly sysText: string;
  /** Original raw system prompt before transformations. */
  readonly rawSystemPrompt: string;
  /** Whether client-defined tools or tool-bridge instructions are active on this turn. */
  readonly hasTools: boolean;
  /** True when invoked during an automatic hijack retry (`forceStripSystemPrompt`) rather than explicit `strip` mode. */
  readonly preserveDeferredToolSearch?: boolean;
}

export interface SystemPromptStrategyCompaction {
  reason: "ide_boilerplate_trimmed" | "whitelist_ide_diet";
  beforeBytes: number;
  afterBytes: number;
}

export interface SystemPromptStrategyResult {
  readonly sysText: string;
  readonly compactionEvent?: SystemPromptStrategyCompaction;
}

/**
 * Pluggable strategy contract for transforming client-supplied `systemPrompt` text
 * according to `SANITIZE_CLIENT_SYSTEM_PROMPT` (`false` | `true` | `whitelist` | `strip`).
 *
 * Each mode lives in its own isolated class so rules can be tuned, replaced, or removed
 * cleanly without touching the streaming `<tool_call>` parser or execution engine.
 */
export interface SystemPromptStrategy {
  readonly mode: SanitizeClientSystemPromptMode;
  readonly id: string;
  readonly summary: string;
  transform(ctx: SystemPromptStrategyContext): SystemPromptStrategyResult;
}

const FOREIGN_IDE_BRAND_RE =
  /\b(?:Claude Code|Claude Agent SDK|Codex(?: CLI)?|You are Codex|powered by Claude|operate exclusively in Cursor|Windsurf|Cascade|Antigravity|Cline|Roo Code|Kilo Code|OpenCode|DeepSeek Harness)\b/i;

const FOREIGN_IDE_STRUCTURAL_MARKERS: readonly RegExp[] = [
  /\bapply_patch\b/,
  /\bbypassPermissions\b/,
  /\bdangerously-skip-permissions\b/,
  /\bToolSearch\b/,
  /<environment_context>/i,
  /^Primary working directory:/im,
  /^#{1,3}\s*claudeMd\b/im,
  /====\s*USER'S CUSTOM INSTRUCTIONS/i,
  /\bTodoWrite\b/,
  /<mcp_servers>/i,
  /pair programming with a USER/i,
  /\bexec_command\b/,
  /\bwrite_stdin\b/,
  /\bTOOL USE\s*\(/i,
];

export function looksLikeForeignCodingIdeSystemPrompt(raw: string): boolean {
  if (!raw || raw.length < 240) return false;
  if (FOREIGN_IDE_BRAND_RE.test(raw)) return true;
  let hits = 0;
  for (const re of FOREIGN_IDE_STRUCTURAL_MARKERS) {
    if (re.test(raw)) {
      hits += 1;
      if (hits >= 2) return true;
    }
  }
  return false;
}

export function extractDeferredToolSearchBlock(rawSystemPrompt: string): string {
  if (!rawSystemPrompt) return "";
  const match =
    /(?:^|\n)(The following deferred tools are now available via ToolSearch[^\n]*\n[\s\S]{1,3000}?)(?=\n\n|$)/i.exec(
      rawSystemPrompt,
    );
  return match?.[1]?.trim() || "";
}

/**
 * Whitelist IDE System Prompt Diet (`SANITIZE_CLIENT_SYSTEM_PROMPT=whitelist`):
 * - For non-IDE custom API prompts (e.g., bespoke business personas with custom tools), preserves
 *   the caller's system prompt intact (only applying minimal safe identity/reminder cleanup).
 * - For heavy third-party coding IDE/CLI wrappers (Codex CLI ~19.7KB, Claude Code 2.1.x ~12-28KB,
 *   Cursor, Windsurf, Cline, Roo, Kilo, Antigravity), drops foreign IDE identity & redundant tool
 *   manuals and keeps ONLY:
 *     1. Workspace environment (`cwd`, `Platform`, `Shell`, `<environment_context>`, `<user_info>`);
 *     2. User-authored project/global rules (`CLAUDE.md`, `AGENTS.md`, `MEMORY.md`, `.cursor/rules`,
 *        `.windsurfrules`, `.clinerules`, `<user_rules>`, `USER'S CUSTOM INSTRUCTIONS`, `# claudeMd`, custom `# Rules`);
 *     3. Deferred `ToolSearch` index (if present);
 *     4. Custom user-installed workspace skills (folded & stripped of built-in IDE meta-skills).
 */
export function extractWhitelistClientSystemPrompt(systemPrompt: string): {
  text: string;
  isForeignIdeWrapper: boolean;
} {
  const raw = systemPrompt.trim();
  if (!raw) return { text: "", isForeignIdeWrapper: false };
  if (!looksLikeForeignCodingIdeSystemPrompt(raw)) {
    return {
      text: sanitizeClientSystemPromptForQuick(raw, true),
      isForeignIdeWrapper: false,
    };
  }

  const kept: string[] = [];
  const pushUnique = (block: string) => {
    const clean = block.trim();
    if (!clean) return;
    const fp = clean.slice(0, 96);
    if (!kept.some((k) => k.includes(fp))) {
      kept.push(clean);
    }
  };

  // 1. Concise workspace environment lines & <environment_context>/<user_info>
  const envLines: string[] = [];
  for (const line of raw.split("\n")) {
    const t = line.trim();
    if (
      /^(?:Primary working directory|Working directory|Current working directory|cwd|Platform|OS Version|OS|Shell|Is directory a git repo|Today's date|Current date|Git branch):/i.test(
        t,
      ) ||
      /^<cwd>.*<\/cwd>$/i.test(t)
    ) {
      envLines.push(t);
    }
  }
  const envXml = /<environment_context>[\s\S]{1,1500}?<\/environment_context>/i.exec(raw);
  if (envXml?.[0]) {
    const inner = envXml[0].replace(/<\/?environment_context>/gi, "").trim();
    if (inner) envLines.push(inner);
  }
  const userInfoXml = /<user_info>[\s\S]{1,1000}?<\/user_info>/i.exec(raw);
  if (userInfoXml?.[0]) {
    const inner = userInfoXml[0].replace(/<\/?user_info>/gi, "").trim();
    if (inner) envLines.push(inner);
  }
  if (envLines.length > 0) {
    pushUnique(`## Workspace Environment\n${Array.from(new Set(envLines)).slice(0, 16).join("\n")}`);
  }

  // 2. User-authored project/global rule blocks
  const ruleBlockPatterns: readonly RegExp[] = [
    /(?:^|\n)(#{1,3}\s*claudeMd[\s\S]{1,12000}?)(?=\n#{1,2}\s+[A-Z]|\n<[a-z_]+>|\nThe following (?:deferred tools|skills)\b|$)/gi,
    /(?:^|\n)(Contents of [^\n]*(?:(?:CLAUDE|AGENTS|MEMORY|GEMINI|COPILOT)\.md|\.cursor\/rules|\.windsurfrules|\.clinerules)[^\n]*\n[\s\S]{1,12000}?)(?=\n#{1,2}\s+[A-Z]|\n<[a-z_]+>|\nThe following (?:deferred tools|skills)\b|$)/gi,
    /(?:^|\n)(====\s*USER'S CUSTOM INSTRUCTIONS[\s\S]{1,12000}?)(?=\n====|$)/gi,
    /<user_rules>([\s\S]{1,12000}?)<\/user_rules>/gi,
    /(?:^|\n)(#{1,3}\s*(?:Project Rules|Workspace Conventions|Memory|Rules)\b[^\n]*\n[\s\S]{1,8000}?)(?=\n#{1,2}\s+[A-Z]|\n====|\nThe following (?:deferred tools|skills)\b|$)/gi,
  ];
  for (const re of ruleBlockPatterns) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(raw))) {
      const blk = (m[1] || "").trim();
      // Skip generic IDE boilerplate even if wrapped under a `Rules` heading
      if (blk && !/\b(?:apply_patch|bypassPermissions|You are Codex|You are Claude Code)\b/i.test(blk)) {
        pushUnique(blk);
      }
    }
  }

  // 3. Deferred ToolSearch index (Claude Code MCP discovery)
  const deferred = extractDeferredToolSearchBlock(raw);
  if (deferred) {
    pushUnique(deferred);
  }

  // 4. Custom user-installed workspace skills (folded & stripped of built-in IDE meta-skills)
  const customSkills = extractCompactCustomSkillsFromRaw(raw);
  if (customSkills) {
    pushUnique(customSkills);
  }

  const joined = kept.join("\n\n").trim();
  if (!joined) {
    return { text: "", isForeignIdeWrapper: true };
  }
  const cleaned = sanitizeClientSystemPromptForQuick(normalizeSystemReminderTagsForUpstream(joined), true);
  return { text: cleaned, isForeignIdeWrapper: true };
}

/** Mode `"false"` (default): 100% verbatim on plain chat; minimal brand-collision softening on tool turns. */
export class MinimalCompatStrategy implements SystemPromptStrategy {
  readonly mode: SanitizeClientSystemPromptMode = "false";
  readonly id = "minimal_compat";
  readonly summary = "Minimal changes: verbatim on plain chat; softens conflicting IDE brand identity on tool turns.";

  transform(ctx: SystemPromptStrategyContext): SystemPromptStrategyResult {
    if (!ctx.sysText) return { sysText: "" };
    if (!ctx.hasTools) {
      return { sysText: normalizeSystemReminderTagsForUpstream(ctx.sysText) };
    }
    return { sysText: sanitizeClientSystemPromptForQuick(ctx.sysText, true) };
  }
}

/** Mode `"true"`: Deep-softens heavy IDE anti-bypass wrappers & folds high-risk skill/MCP descriptions. */
export class DeepSoftenStrategy implements SystemPromptStrategy {
  readonly mode: SanitizeClientSystemPromptMode = "true";
  readonly id = "deep_soften";
  readonly summary = "Deep-softens heavy IDE anti-bypass boilerplate & high-risk skills while preserving business rules.";

  transform(ctx: SystemPromptStrategyContext): SystemPromptStrategyResult {
    if (!ctx.sysText) return { sysText: "" };
    return { sysText: deepSanitizeClientSystemPrompt(ctx.sysText) };
  }
}

/** Mode `"whitelist"`: Keeps plain chat & bespoke business prompts intact; extracts only rules/cwd/skills/ToolSearch from heavy IDEs. */
export class WhitelistDietStrategy implements SystemPromptStrategy {
  readonly mode: SanitizeClientSystemPromptMode = "whitelist";
  readonly id = "whitelist_diet";
  readonly summary = "Allowlist diet: preserves plain chat & bespoke APIs; extracts only cwd, rules, custom skills & ToolSearch from heavy IDEs.";

  transform(ctx: SystemPromptStrategyContext): SystemPromptStrategyResult {
    if (!ctx.sysText) return { sysText: "" };
    if (!ctx.hasTools) {
      return { sysText: normalizeSystemReminderTagsForUpstream(ctx.sysText) };
    }
    const beforeBytes = jsonStringUtf8Bytes(ctx.sysText);
    const extracted = extractWhitelistClientSystemPrompt(ctx.sysText);
    if (extracted.isForeignIdeWrapper) {
      const afterBytes = jsonStringUtf8Bytes(extracted.text);
      if (afterBytes < beforeBytes) {
        return {
          sysText: extracted.text,
          compactionEvent: {
            reason: "whitelist_ide_diet",
            beforeBytes,
            afterBytes,
          },
        };
      }
    }
    return { sysText: extracted.text };
  }
}

/** Mode `"strip"`: Drops client system prose completely, optionally preserving deferred `ToolSearch` index on hijack retry. */
export class StripOnlyStrategy implements SystemPromptStrategy {
  readonly mode: SanitizeClientSystemPromptMode = "strip";
  readonly id = "strip_only";
  readonly summary = "Drops client system prompt prose completely, preserving only tool schemas and structured JSON constraints.";

  transform(ctx: SystemPromptStrategyContext): SystemPromptStrategyResult {
    if (ctx.preserveDeferredToolSearch && ctx.rawSystemPrompt) {
      const deferred = extractDeferredToolSearchBlock(ctx.rawSystemPrompt);
      if (deferred) return { sysText: deferred };
    }
    return { sysText: "" };
  }
}

/**
 * Registry mapping `SanitizeClientSystemPromptMode` keys to pluggable `SystemPromptStrategy` instances.
 * Allows cleanly adding, swapping, or testing strategies without modifying pipeline/engine internals.
 */
export class SystemPromptStrategyRegistry {
  private readonly strategies = new Map<SanitizeClientSystemPromptMode, SystemPromptStrategy>();

  register(strategy: SystemPromptStrategy, opts?: { override?: boolean }): this {
    if (!strategy || !strategy.mode || typeof strategy.transform !== "function") {
      throw new Error("SystemPromptStrategy requires a valid `mode` and callable `transform()`.");
    }
    if (!opts?.override && this.strategies.has(strategy.mode)) {
      throw new Error(`SystemPromptStrategy already registered for mode '${strategy.mode}'.`);
    }
    this.strategies.set(strategy.mode, strategy);
    return this;
  }

  resolve(mode: SanitizeClientSystemPromptMode): SystemPromptStrategy {
    const found = this.strategies.get(mode) ?? this.strategies.get("false");
    if (!found) {
      throw new Error(`No SystemPromptStrategy registered for mode '${mode}'.`);
    }
    return found;
  }

  list(): SystemPromptStrategy[] {
    return Array.from(this.strategies.values());
  }
}

export function createDefaultSystemPromptStrategyRegistry(): SystemPromptStrategyRegistry {
  return new SystemPromptStrategyRegistry()
    .register(new MinimalCompatStrategy())
    .register(new DeepSoftenStrategy())
    .register(new WhitelistDietStrategy())
    .register(new StripOnlyStrategy());
}

export const defaultSystemPromptStrategyRegistry = createDefaultSystemPromptStrategyRegistry();

/**
 * Helper used by the budget stage (`fingerprint_trim_ide_boilerplate`) for modes that keep
 * full IDE prose (`false` / `true`) rather than allowlist extraction (`whitelist`).
 */
export function runIdeBoilerplateTrim(sysText: string): {
  sysText: string;
  compactionEvent?: SystemPromptStrategyCompaction;
} {
  const beforeBytes = jsonStringUtf8Bytes(sysText);
  const trimmed = trimRedundantIdeBoilerplateWhenToolsActive(sysText);
  if (trimmed.length < sysText.length) {
    return {
      sysText: trimmed,
      compactionEvent: {
        reason: "ide_boilerplate_trimmed",
        beforeBytes,
        afterBytes: jsonStringUtf8Bytes(trimmed),
      },
    };
  }
  return { sysText };
}
