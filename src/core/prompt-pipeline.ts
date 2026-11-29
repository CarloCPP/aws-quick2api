import { jsonStringUtf8Bytes, MAX_INLINE_CUSTOM_PROMPT_BYTES } from "./media-utils.js";
import {
  buildFastClientToolPromptReminder,
  compactOverflowingSystemPromptForCustomSlot,
  deepSanitizeClientSystemPrompt,
  normalizeSystemReminderTagsForUpstream,
  sanitizeClientSystemPromptForQuick,
  stripHighRiskClientHeaders,
  trimRedundantIdeBoilerplateWhenToolsActive,
} from "./tool-bridge.js";
import type { NormalizedTool, SanitizeClientSystemPromptMode } from "./types.js";

/**
 * Pluggable, deterministically ordered prompt-processing pipeline.
 *
 * Inspired by clean gateway/strategy separation:
 * - Every transformation is an explicit, named, toggleable stage with fail-fast registration validation.
 * - Default Attempt-1 user prompts (`user_message.text`) are NEVER mutated; transient retry notes
 *   are strictly non-stacking and applied only after an actual upstream hijack/refusal trigger.
 */
export interface PromptPipelineContext {
  readonly rawSystemPrompt: string;
  readonly structuredOutputPrompt: string;
  readonly toolBridgePrompt: string;
  readonly sanitizeMode: SanitizeClientSystemPromptMode;
  readonly hasActiveClientTools: boolean;
  readonly isRephraseRetry: boolean;
  readonly forceStripSystemPrompt: boolean;
  readonly slotId?: string;
  /** Mutable working system prompt text transformed across stages. */
  sysText: string;
  /** Trace of stages that actually modified `sysText`, for observability & telemetry. */
  appliedStages: string[];
  /** Non-empty when compaction reduced an overflowing/bloated system prompt. */
  compactionEvent?: {
    reason: "ide_boilerplate_trimmed" | "single_frame_budget";
    beforeBytes: number;
    afterBytes: number;
    maxSysBytes?: number;
  };
}

export interface PromptPipelineStage {
  readonly name: string;
  readonly phase: "pre_sanitize" | "sanitize" | "budget";
  readonly enabled: (ctx: PromptPipelineContext) => boolean;
  readonly apply: (ctx: PromptPipelineContext) => void;
}

export interface PromptPipelineResult {
  customPrompt: string | null;
  effectiveSystemPromptChars: number;
  appliedStages: string[];
  compactionEvent?: PromptPipelineContext["compactionEvent"];
}

export class PromptPipeline {
  private readonly stages: PromptPipelineStage[] = [];
  private readonly stageNames = new Set<string>();

  registerStage(stage: PromptPipelineStage): this {
    const name = stage?.name?.trim();
    if (!name) {
      throw new Error("PromptPipeline stage requires a non-empty `name`.");
    }
    if (this.stageNames.has(name)) {
      throw new Error(`PromptPipeline duplicate stage name '${name}'.`);
    }
    if (typeof stage.enabled !== "function" || typeof stage.apply !== "function") {
      throw new Error(`PromptPipeline stage '${name}' must provide callable enabled() and apply() hooks.`);
    }
    this.stageNames.add(name);
    this.stages.push({ ...stage, name });
    return this;
  }

  registeredStageNames(): string[] {
    return this.stages.map((s) => s.name);
  }

  run(input: {
    rawSystemPrompt?: string;
    structuredOutputPrompt?: string;
    toolBridgePrompt?: string;
    sanitizeMode: SanitizeClientSystemPromptMode;
    hasActiveClientTools: boolean;
    isRephraseRetry?: boolean;
    forceStripSystemPrompt?: boolean;
    slotId?: string;
    disabledStages?: ReadonlySet<string>;
  }): PromptPipelineResult {
    const structRule = input.structuredOutputPrompt?.trim() || "";
    const toolBridgePrompt = input.toolBridgePrompt || "";

    if (input.sanitizeMode === "strip" || input.forceStripSystemPrompt) {
      const parts: string[] = [];
      let effectiveSystemPromptChars = 0;
      // When auto-recovering from a soft refusal / cloud hijack (`forceStripSystemPrompt`),
      // preserve Claude Code's compact deferred-tool index (`The following deferred tools are now
      // available via ToolSearch:...`) so `ToolSearch` can still discover deferred MCP tools.
      if (input.forceStripSystemPrompt && input.sanitizeMode !== "strip" && input.rawSystemPrompt) {
        const deferredMatch =
          /(?:^|\n)(The following deferred tools are now available via ToolSearch[^\n]*\n[\s\S]{1,2500}?)(?=\n\n|$)/i.exec(
            input.rawSystemPrompt,
          );
        if (deferredMatch?.[1]?.trim()) {
          const deferredBlock = deferredMatch[1].trim();
          effectiveSystemPromptChars += deferredBlock.length;
          parts.push(deferredBlock);
        }
      }
      if (structRule) {
        effectiveSystemPromptChars += structRule.length;
        parts.push(structRule);
      }
      if (toolBridgePrompt) parts.push(toolBridgePrompt);
      return {
        customPrompt: parts.length > 0 ? parts.join("\n\n") : null,
        effectiveSystemPromptChars,
        appliedStages: ["strip_system_prompt"],
      };
    }

    const rawSys = input.rawSystemPrompt?.trim() || "";
    const ctx: PromptPipelineContext = {
      rawSystemPrompt: rawSys,
      structuredOutputPrompt: structRule,
      toolBridgePrompt,
      sanitizeMode: input.sanitizeMode,
      hasActiveClientTools: input.hasActiveClientTools,
      isRephraseRetry: Boolean(input.isRephraseRetry),
      forceStripSystemPrompt: Boolean(input.forceStripSystemPrompt),
      slotId: input.slotId,
      sysText: rawSys,
      appliedStages: [],
    };

    if (ctx.sysText) {
      for (const stage of this.stages) {
        if (input.disabledStages?.has(stage.name)) continue;
        if (!stage.enabled(ctx)) continue;
        const before = ctx.sysText;
        stage.apply(ctx);
        if (ctx.sysText !== before) {
          ctx.appliedStages.push(stage.name);
        }
      }
    }

    const parts: string[] = [];
    let effectiveSystemPromptChars = 0;
    if (ctx.sysText) {
      effectiveSystemPromptChars += ctx.sysText.length;
      parts.push(ctx.sysText);
    }
    if (structRule) {
      effectiveSystemPromptChars += structRule.length;
      parts.push(structRule);
    }
    if (toolBridgePrompt) parts.push(toolBridgePrompt);

    return {
      customPrompt: parts.length > 0 ? parts.join("\n\n") : null,
      effectiveSystemPromptChars,
      appliedStages: ctx.appliedStages,
      ...(ctx.compactionEvent ? { compactionEvent: ctx.compactionEvent } : {}),
    };
  }
}

export function createDefaultPromptPipeline(): PromptPipeline {
  const pipeline = new PromptPipeline();

  pipeline
    .registerStage({
      name: "strip_billing_headers",
      phase: "pre_sanitize",
      enabled: (ctx) => Boolean(ctx.sysText),
      apply: (ctx) => {
        ctx.sysText = stripHighRiskClientHeaders(ctx.sysText);
      },
    })
    .registerStage({
      name: "neutralize_plain_chat_reminders",
      phase: "sanitize",
      enabled: (ctx) =>
        Boolean(ctx.sysText) &&
        !ctx.hasActiveClientTools &&
        !ctx.toolBridgePrompt &&
        ctx.sanitizeMode !== "true" &&
        !ctx.isRephraseRetry,
      apply: (ctx) => {
        ctx.sysText = normalizeSystemReminderTagsForUpstream(ctx.sysText);
      },
    })
    .registerStage({
      name: "deep_sanitize_or_soften_identity",
      phase: "sanitize",
      enabled: (ctx) =>
        Boolean(ctx.sysText) &&
        (ctx.sanitizeMode === "true" ||
          ctx.isRephraseRetry ||
          ctx.hasActiveClientTools ||
          Boolean(ctx.toolBridgePrompt)),
      apply: (ctx) => {
        if (ctx.sanitizeMode === "true" || ctx.isRephraseRetry) {
          ctx.sysText = deepSanitizeClientSystemPrompt(ctx.sysText);
        } else {
          ctx.sysText = sanitizeClientSystemPromptForQuick(ctx.sysText, true);
        }
      },
    })
    .registerStage({
      name: "fingerprint_trim_ide_boilerplate",
      phase: "budget",
      enabled: (ctx) =>
        Boolean(ctx.sysText) &&
        (ctx.hasActiveClientTools || Boolean(ctx.toolBridgePrompt)) &&
        ctx.sysText.length >= 6_000,
      apply: (ctx) => {
        const beforeBytes = jsonStringUtf8Bytes(ctx.sysText);
        const trimmed = trimRedundantIdeBoilerplateWhenToolsActive(ctx.sysText);
        if (trimmed.length < ctx.sysText.length) {
          ctx.sysText = trimmed;
          ctx.compactionEvent = {
            reason: "ide_boilerplate_trimmed",
            beforeBytes,
            afterBytes: jsonStringUtf8Bytes(trimmed),
          };
        }
      },
    })
    .registerStage({
      name: "single_frame_budget_compact",
      phase: "budget",
      enabled: (ctx) => {
        if (!ctx.sysText) return false;
        const total = jsonStringUtf8Bytes(
          [ctx.sysText, ctx.structuredOutputPrompt, ctx.toolBridgePrompt].filter(Boolean).join("\n\n"),
        );
        return total > MAX_INLINE_CUSTOM_PROMPT_BYTES;
      },
      apply: (ctx) => {
        const beforeBytes = jsonStringUtf8Bytes(ctx.sysText);
        const reservedNonSysBytes =
          jsonStringUtf8Bytes([ctx.structuredOutputPrompt, ctx.toolBridgePrompt].filter(Boolean).join("\n\n")) + 128;
        const maxSysBytes = Math.max(2_048, MAX_INLINE_CUSTOM_PROMPT_BYTES - reservedNonSysBytes);
        const compacted = compactOverflowingSystemPromptForCustomSlot(ctx.sysText, maxSysBytes);
        ctx.sysText = compacted;
        ctx.compactionEvent = {
          reason: "single_frame_budget",
          beforeBytes,
          afterBytes: jsonStringUtf8Bytes(compacted),
          maxSysBytes,
        };
      },
    });

  return pipeline;
}

export const defaultPromptPipeline = createDefaultPromptPipeline();

const TRANSIENT_RETRY_HINT_RE =
  /\n{0,2}\[(?:Client tool formatting note|Workspace tool formatting note):[\s\S]*?\]\s*$/;

/**
 * Strip any previously appended transient retry hint so retry notes NEVER stack across attempts
 * or leak across account/slot failovers.
 */
export function stripTransientRetryHint(prompt: string): string {
  if (!prompt) return prompt;
  return prompt.replace(TRANSIENT_RETRY_HINT_RE, "");
}

/**
 * Zero-mutation Attempt-1 policy (empirically proven in PK-3: 16/16 = 100%, 99.68/100):
 * - On normal Attempt 1 (`isHijackRetry === false`), returns `basePrompt` 100% verbatim.
 * - ONLY when Layer 2 actually intercepted a real `cloud_tool_hijack` (`isHijackRetry === true`),
 *   slices back to baseline via `stripTransientRetryHint` and attaches one pure-positive formatting note.
 */
export function applyTransientFastRetryHint(
  basePrompt: string,
  tools: readonly NormalizedTool[],
  opts: { agentMode: string; hasActiveClientTools: boolean; isInternalHelperCall: boolean; isHijackRetry: boolean },
): string {
  if (!basePrompt || !opts.isHijackRetry) return basePrompt;
  if (opts.agentMode !== "fast" || !opts.hasActiveClientTools || opts.isInternalHelperCall) {
    return basePrompt;
  }
  const cleanBase = stripTransientRetryHint(basePrompt);
  const note = buildFastClientToolPromptReminder(tools, true);
  return note ? `${cleanBase}\n\n${note}` : cleanBase;
}
