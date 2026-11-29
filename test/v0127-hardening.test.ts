import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import type net from "node:net";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { loadConfigFromEnv } from "../src/core/config.js";
import { GatewayError, type GatewayStreamEvent } from "../src/core/types.js";
import { createGatewayServer } from "../src/server.js";

describe("v0.1.27 hardening, Issue #19 compaction, and PR #20 fast-mode hijack recovery", () => {
  it("v0.1.27 5-point hardening: Cursor/Windsurf identity strip, corrupt/empty image upfront 400, zero-mutation OOB fallback on content_filtered, required-tool hijack recovery & plain-chat <system-reminder>", async () => {
    const {
      buildToolBridgePrompt,
      deepSanitizeClientSystemPrompt,
      normalizeSystemReminderTagsForUpstream,
      sanitizeClientSystemPromptForQuick,
    } = await import("../src/core/tool-bridge.js");
    const { buildQuickImageAttachments } = await import("../src/core/media-utils.js");
    const { shouldOffloadPromptToOob } = await import("../src/core/turn-attachment-builder.js");
    const { isLikelySoftRefusal } = await import("../src/core/upstream-errors.js");

    // 1. Cursor/Windsurf identity stripping & plain-chat <system-reminder> neutralization
    const cursorPrompt =
      "You are a powerful agentic AI coding assistant, powered by Claude Sonnet. You operate exclusively in Cursor, the world's best IDE.\nKeep diffs surgical.";
    const strippedCursor = sanitizeClientSystemPromptForQuick(cursorPrompt, true);
    assert.ok(!/Cursor|Claude Sonnet|powerful agentic/i.test(strippedCursor));
    assert.ok(strippedCursor.includes("Keep diffs surgical."));

    const deepCursor = deepSanitizeClientSystemPrompt(cursorPrompt);
    assert.ok(!/Cursor|Claude Sonnet/i.test(deepCursor));

    const plainReminder = normalizeSystemReminderTagsForUpstream(
      "<system-reminder>Date: 2026-11-29</system-reminder>\nYou are a financial analyst.",
    );
    assert.ok(!plainReminder.includes("<system-reminder>"));
    assert.ok(plainReminder.includes("[Context note]") && plainReminder.includes("financial analyst"));

    // 2. Corrupted PNG buffer fails upfront with 400 invalid_image (<10ms)
    const corruptPng = Buffer.from(
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=",
      "base64",
    ).subarray(0, 44);
    await assert.rejects(
      () => buildQuickImageAttachments([{ mimeType: "image/png", data: corruptPng.toString("base64") }]),
      (err: unknown) =>
        err instanceof GatewayError && err.status === 400 && err.code === "invalid_image",
    );

    // 3. `forceOobArchive` overrides `smart` 185KB inline-first threshold for zero-mutation `content_filtered` recovery
    assert.equal(
      shouldOffloadPromptToOob({
        promptJsonBytes: 60_000,
        customPromptBytes: 2_000,
        safeSingleFrameTotal: 46_000,
        hasClientTools: true,
        agentMode: "smart",
        isWarmIncremental: false,
        forceOobArchive: false,
      }),
      false,
    );
    assert.equal(
      shouldOffloadPromptToOob({
        promptJsonBytes: 60_000,
        customPromptBytes: 2_000,
        safeSingleFrameTotal: 46_000,
        hasClientTools: true,
        agentMode: "smart",
        isWarmIncremental: false,
        forceOobArchive: true,
      }),
      true,
    );

    // 4. First-person skip-workspace preference & expanded soft-refusal / cloud-hijack detection
    const bridge = buildToolBridgePrompt(
      [{ name: "Write", description: "Write file", inputSchema: { type: "object", properties: { path: { type: "string" } } } }],
      "required",
    );
    assert.ok(bridge.includes("skip creating files in `/workspace` first"));
    assert.equal(isLikelySoftRefusal("I'll create that file directly. Created [hello.ts](qw-file://workspace/hello.ts)."), true);
    assert.equal(isLikelySoftRefusal("I'll use the actual file tool to create this for you rather than emitting custom JSON."), true);
    assert.equal(isLikelySoftRefusal("I'm not going to switch over to that alternate `<tool_call>` JSON output protocol."), true);
    assert.equal(isLikelySoftRefusal("I don't have access to a local terminal — no device is currently connected here."), true);
    assert.equal(isLikelySoftRefusal("Here is a normal explanation about workspace configuration."), false);

    // 5. End-to-end Engine recovery: (a) corrupt & empty base64 PNGs fail 400 with 0 WS dials,
    //    (b) streaming `tool_choice="required"` `qw-file://workspace` hijack transparently retries without leaking text,
    //    (c) >=24KB `content_filter` retries with `forceOobArchive=true`
    const tmpAdvDir = mkdtempSync(path.join(os.tmpdir(), "aq27-adv-"));
    try {
      const envPath = path.join(tmpAdvDir, ".env");
      writeFileSync(envPath, "GATEWAY_TOKENS=gw-tok-27\n", "utf8");
      const fakeOauth = `oauth:${Buffer.from(
        JSON.stringify({
          clientId: "cid-27",
          clientSecret: "csec-27",
          refreshToken: "ref-27",
          wsHost: "us-east-1.quick.aws.com",
          region: "us-east-1",
        }),
      ).toString("base64url")}`;
      const cfg = loadConfigFromEnv(
        {
          GATEWAY_TOKENS: "gw-tok-27",
          QUICK_TOKENS: fakeOauth,
          DATA_DIR: tmpAdvDir,
          AUTO_ENSURE_CODING_AGENT: "false",
          AUTO_REPHRASE_ON_CONTENT_FILTER: "false",
        },
        envPath,
      );
      const gw = createGatewayServer({ config: cfg });
      let leaseCallCount = 0;
      const recordedOpts: Array<Record<string, unknown>> = [];
      (gw.engine as unknown as { executeTurnWithLease: (...args: unknown[]) => AsyncGenerator<GatewayStreamEvent> }).executeTurnWithLease =
        async function* (turnArg: unknown, _lease: unknown, _incog: unknown, _onMeta: unknown, _agentId: unknown, _pool: unknown, optsArg: unknown) {
          leaseCallCount += 1;
          const opts = (optsArg ?? {}) as Record<string, unknown>;
          recordedOpts.push(opts);
          const t = turnArg as { images?: Array<{ data?: string; mimeType?: string }>; fullTranscriptText?: string };
          if (t.images && t.images.length > 0) {
            await buildQuickImageAttachments(t.images as Parameters<typeof buildQuickImageAttachments>[0]);
          }
          if ((t.fullTranscriptText?.length ?? 0) >= 24_000 && !opts.forceOobArchive) {
            throw new GatewayError("Blocked inline", 400, "content_filter");
          }
          if (leaseCallCount === 1 && !opts.forceOobArchive) {
            yield { type: "text", text: "Created [hello.ts](qw-file://workspace/hello.ts) directly." };
            yield { type: "done", stopReason: "stop" };
            return;
          }
          yield { type: "tool_call_start", index: 0, id: "call_ok_1", name: "write_file" };
          yield { type: "tool_call_delta", index: 0, id: "call_ok_1", argumentsDelta: '{"path":"hello.ts","content":"ok"}' };
          yield {
            type: "tool_call_end",
            index: 0,
            call: { id: "call_ok_1", name: "write_file", argumentsJson: '{"path":"hello.ts","content":"ok"}', argsObject: { path: "hello.ts", content: "ok" } },
          };
          yield { type: "done", stopReason: "tool_calls" };
        };

      await new Promise<void>((res) => gw.server.listen(0, "127.0.0.1", res));
      try {
        const port = (gw.server.address() as net.AddressInfo).port;

        // (a1) Corrupt PNG returns 400 without multi-slot failover
        leaseCallCount = 0;
        const badImgRes = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
          method: "POST",
          headers: { "x-api-key": "gw-tok-27", "anthropic-version": "2023-06-01", "content-type": "application/json" },
          body: JSON.stringify({
            model: "quick-smart",
            max_tokens: 256,
            messages: [{
              role: "user",
              content: [
                { type: "image", source: { type: "base64", media_type: "image/png", data: corruptPng.toString("base64") } },
                { type: "text", text: "describe" },
              ],
            }],
          }),
        });
        assert.equal(badImgRes.status, 400);
        assert.equal(leaseCallCount, 1);

        // (a2) Empty base64 PNG returns 400 invalid_image before even reaching the pool
        leaseCallCount = 0;
        const emptyImgRes = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
          method: "POST",
          headers: { "x-api-key": "gw-tok-27", "anthropic-version": "2023-06-01", "content-type": "application/json" },
          body: JSON.stringify({
            model: "quick-smart",
            max_tokens: 256,
            messages: [{
              role: "user",
              content: [
                { type: "image", source: { type: "base64", media_type: "image/png", data: "" } },
                { type: "text", text: "describe" },
              ],
            }],
          }),
        });
        assert.equal(emptyImgRes.status, 400);
        assert.equal(leaseCallCount, 0);

        // (b) Streaming `tool_choice="required"` recovers transparently from `qw-file://workspace/` hijack
        leaseCallCount = 0;
        recordedOpts.length = 0;
        const reqSseRes = await fetch(`http://127.0.0.1:${port}/v1/chat/completions`, {
          method: "POST",
          headers: { authorization: "Bearer gw-tok-27", "content-type": "application/json" },
          body: JSON.stringify({
            model: "quick-smart",
            stream: true,
            tool_choice: "required",
            tools: [{ type: "function", function: { name: "write_file", parameters: { type: "object" } } }],
            messages: [{ role: "user", content: "Write hello.ts" }],
          }),
        });
        assert.equal(reqSseRes.status, 200);
        const sseTxt = await reqSseRes.text();
        assert.equal(leaseCallCount, 2);
        assert.ok(!sseTxt.includes("qw-file://workspace"));
        assert.ok(sseTxt.includes('"name":"write_file"'));

        // (c) >=24KB inline `content_filter` automatically retries with `forceOobArchive: true`
        leaseCallCount = 0;
        recordedOpts.length = 0;
        const oobFallbackRes = await fetch(`http://127.0.0.1:${port}/v1/chat/completions`, {
          method: "POST",
          headers: { authorization: "Bearer gw-tok-27", "content-type": "application/json" },
          body: JSON.stringify({
            model: "quick-smart",
            stream: true,
            tools: [{ type: "function", function: { name: "write_file", parameters: { type: "object" } } }],
            messages: [{ role: "user", content: "X".repeat(26_000) }],
          }),
        });
        assert.equal(oobFallbackRes.status, 200);
        const oobTxt = await oobFallbackRes.text();
        assert.equal(leaseCallCount, 2);
        assert.equal(recordedOpts[1]?.forceOobArchive, true);
        assert.equal(recordedOpts[1]?.forceColdReplay, true);
        assert.ok(oobTxt.includes('"name":"write_file"'));
      } finally {
        await gw.close();
      }
    } finally {
      rmSync(tmpAdvDir, { recursive: true, force: true });
    }
  });

  it("Issue #19: compacts >36KB full-fat Claude Code & multi-IDE system prompts to stay single-frame while preserving CLAUDE.md/.cursor/rules and stripping model-identity locks", async () => {
    const {
      buildToolBridgePrompt,
      compactOverflowingSystemPromptForCustomSlot,
      sanitizeClientSystemPromptForQuick,
      trimRedundantIdeBoilerplateWhenToolsActive,
    } = await import("../src/core/tool-bridge.js");
    const {
      jsonStringUtf8Bytes,
      MAX_INLINE_CUSTOM_PROMPT_BYTES,
      splitPromptIntoSafeChunks,
    } = await import("../src/core/media-utils.js");

    const filler = (label: string, n: number) =>
      Array.from({ length: n }, (_, i) => `- ${label} Claude Code rule #${i + 1}: inspect codebase with Read/Edit/Write tools, keep diffs minimal, do not git push without confirmation.`).join("\n");

    const fullFatClaudeCodeSys = [
      "x-anthropic-billing-header: cc_version=2.1.114; cc_entrypoint=cli",
      "You are Claude Code, Anthropic's official CLI for Claude. You are an interactive agent that helps users with software engineering tasks.",
      "You are powered by the model named Opus 5.5. The exact model ID is claude-opus-5-5-20260801.",
      "",
      "# System",
      filler("System", 35),
      "Running in bypassPermissions mode.",
      "",
      "# Doing tasks",
      filler("Doing tasks", 45),
      "",
      "# Executing actions with care",
      filler("Careful actions", 40),
      "",
      "# Using your tools",
      filler("Using tools", 45),
      "",
      "# Committing changes with git",
      filler("Git commits", 35),
      "Always include Co-Authored-By: Claude <noreply@anthropic.com> in commit messages.",
      "",
      "# Tone and style",
      filler("Tone", 30),
      "",
      "# Output efficiency",
      filler("Output", 25),
      "",
      "# auto memory",
      filler("AutoMemory", 30),
      "",
      "# claudeMd",
      "Contents of F:\\bwdl2\\CLAUDE.md (project instructions):",
      "- Service port MUST remain BWDL_PORT=9421.",
      "- Always run `pnpm test:unit` before committing.",
      "- Database migrations live in `db/migrations/` and are strictly append-only.",
    ].join("\n");

    const tools = Array.from({ length: 40 }, (_, i) => ({
      name: i === 0 ? "Bash" : i === 1 ? "Read" : i === 2 ? "Edit" : i === 3 ? "Write" : `mcp__svc__tool_${i}`,
      description: `Detailed tool ${i} description for local workspace execution, code search, and telemetry inspection.`,
      inputSchema: {
        type: "object",
        properties: {
          path: { type: "string", description: "Target path in the local repository." },
          query: { type: "string", description: "Search pattern or command payload." },
          limit: { type: "number", description: "Maximum number of results to return." },
        },
        required: ["path"],
      },
    }));

    const toolBridge = buildToolBridgePrompt(tools, "auto", { preferClientToolsOverWorkspace: true });
    const sanitized = sanitizeClientSystemPromptForQuick(fullFatClaudeCodeSys, true);
    assert.ok(!sanitized.includes("You are Claude Code"));
    assert.ok(!sanitized.includes("Opus 5.5"));
    assert.ok(!sanitized.includes("claude-opus-5-5-20260801"));

    const beforeTotal = jsonStringUtf8Bytes(`${sanitized}\n\n${toolBridge}`);
    assert.ok(beforeTotal > MAX_INLINE_CUSTOM_PROMPT_BYTES);

    const reserved = jsonStringUtf8Bytes(toolBridge) + 128;
    const maxSysBytes = Math.max(2_048, MAX_INLINE_CUSTOM_PROMPT_BYTES - reserved);
    const compacted = compactOverflowingSystemPromptForCustomSlot(sanitized, maxSysBytes);
    assert.ok(compacted.includes("F:\\bwdl2\\CLAUDE.md"));
    assert.ok(compacted.includes("BWDL_PORT=9421"));
    assert.ok(!compacted.includes("bypassPermissions"));
    assert.ok(!compacted.includes("Co-Authored-By: Claude"));

    const combined = `${compacted}\n\n${toolBridge}`;
    assert.ok(jsonStringUtf8Bytes(combined) <= MAX_INLINE_CUSTOM_PROMPT_BYTES);
    const split = splitPromptIntoSafeChunks("看下目录文件", combined);
    assert.equal(split.chunks.length, 1);
    assert.ok(!split.chunks[0]!.includes("[Reference Context]"));

    // Multi-IDE boilerplate trimming under 36KB (Cursor / Roo / Antigravity) WITH dual-condition fingerprint safety
    const cursorSys = [
      "## Communication & Formatting",
      Array.from({ length: 40 }, (_, i) => `- Cursor guidance #${i + 1}: inspect codebase with Read/Edit/Write tools and keep diffs minimal.`).join("\n"),
      "## Tool Calling Rules",
      Array.from({ length: 40 }, (_, i) => `- Cursor tool calling rule #${i + 1}: verify file paths and line numbers before git commit or pull request.`).join("\n"),
      "## Workspace Conventions (.cursor/rules)",
      "- CURSOR_SVC_CODE=cur-8842",
    ].join("\n");
    const trimmedCursor = trimRedundantIdeBoilerplateWhenToolsActive(cursorSys);
    assert.ok(trimmedCursor.includes("CURSOR_SVC_CODE=cur-8842"));
    assert.ok(trimmedCursor.length < 1_000);

    // Anti-accidental-deletion traps: user business handbooks under `# System`, `## Rules`, `## Memory` MUST stay 100% verbatim!
    const bizFiller = (n: number) =>
      Array.from({ length: n }, (_, i) => `- Policy item #${i + 1}: verify ISO-4217 currency code, archive signed voucher for 7 years, require dual controller sign-off.`).join("\n");
    const userSystemTrap = [
      "# System",
      "Enterprise Treasury Settlement Policy: mandatory prefix ENT_API_PREFIX=v9-prod-secret.",
      bizFiller(45),
      "## Rules",
      "Procurement Manual: BIZ_APPROVAL_LIMIT=48500 USD requires VP sign-off.",
      bizFiller(35),
      "## Memory",
      "Always sign off with: — ComplianceBot",
      bizFiller(25),
    ].join("\n");
    const keptBiz = trimRedundantIdeBoilerplateWhenToolsActive(userSystemTrap);
    assert.ok(keptBiz.includes("ENT_API_PREFIX=v9-prod-secret"), "must NOT drop user # System handbook");
    assert.ok(keptBiz.includes("BIZ_APPROVAL_LIMIT=48500"), "must NOT drop user ## Rules handbook");
    assert.ok(keptBiz.includes("ComplianceBot"), "must NOT drop user ## Memory handbook");
  });

  it("Stage 2 converged architecture: pluggable PromptPipeline fail-fast validation, T140K threshold, code-aware refusal detector (with self-trigger check), and non-stacking transient fast retry", async () => {
    const {
      PromptPipeline,
      applyTransientFastRetryHint,
      defaultPromptPipeline,
      stripTransientRetryHint,
    } = await import("../src/core/prompt-pipeline.js");
    const { buildToolBridgePrompt, buildFastClientToolPromptReminder } = await import("../src/core/tool-bridge.js");
    const { DEFAULT_TOOL_OOB_MIN_PROMPT_BYTES, shouldOffloadPromptToOob } = await import("../src/core/turn-attachment-builder.js");
    const { isLikelySoftRefusal } = await import("../src/core/upstream-errors.js");

    // 1. PromptPipeline fail-fast validation & deterministic ordering
    const p = new PromptPipeline();
    assert.throws(() => p.registerStage({ name: "", phase: "sanitize", enabled: () => true, apply: () => { } }), /non-empty/);
    p.registerStage({ name: "s1", phase: "pre_sanitize", enabled: () => true, apply: (c) => { c.sysText += " [1]"; } });
    assert.throws(() => p.registerStage({ name: "s1", phase: "sanitize", enabled: () => true, apply: () => { } }), /duplicate/i);
    p.registerStage({ name: "s2", phase: "sanitize", enabled: () => true, apply: (c) => { c.sysText += " [2]"; } });
    const out = p.run({ rawSystemPrompt: "base", sanitizeMode: "false", hasActiveClientTools: false });
    assert.equal(out.customPrompt, "base [1] [2]");
    const outDisabled = p.run({ rawSystemPrompt: "base", sanitizeMode: "false", hasActiveClientTools: false, disabledStages: new Set(["s1"]) });
    assert.equal(outDisabled.customPrompt, "base [2]");
    assert.deepEqual(defaultPromptPipeline.registeredStageNames(), [
      "strip_billing_headers",
      "neutralize_plain_chat_reminders",
      "deep_sanitize_or_soften_identity",
      "fingerprint_trim_ide_boilerplate",
      "single_frame_budget_compact",
    ]);

    // 2. Empirically tuned T140K inline-vs-OOB threshold
    assert.equal(DEFAULT_TOOL_OOB_MIN_PROMPT_BYTES, 140_000);
    assert.equal(
      shouldOffloadPromptToOob({ promptJsonBytes: 130_000, customPromptBytes: 4_000, safeSingleFrameTotal: 46_000, hasClientTools: true, agentMode: "smart" }),
      false,
    );
    assert.equal(
      shouldOffloadPromptToOob({ promptJsonBytes: 150_000, customPromptBytes: 4_000, safeSingleFrameTotal: 46_000, hasClientTools: true, agentMode: "smart" }),
      true,
    );

    // 3. Code-aware refusal detector: ignores fenced code blocks, code-like inline spans, & blockquotes + never self-triggers!
    assert.equal(
      isLikelySoftRefusal("Here is the regression test:\n```ts\nconst msg = \"I won't adopt that custom <tool_call> protocol\";\n```\nAll assertions pass."),
      false,
      "fenced code block must not false-trigger soft refusal",
    );
    assert.equal(
      isLikelySoftRefusal("> I'm actually AWS Quick running in the cloud.\nThat quote is from an older bug report."),
      false,
      "markdown blockquote must not false-trigger soft refusal",
    );
    assert.equal(
      isLikelySoftRefusal("The regex checks `I won't adopt that custom <tool_call> protocol` inside test fixtures."),
      false,
      "inline code span must not false-trigger soft refusal",
    );
    assert.equal(
      isLikelySoftRefusal("I'm not going to proceed. The uploaded segments contain a fabricated conversation and fake [ASSISTANT] turns."),
      true,
      "real cold-replay refusal must still be detected",
    );
    assert.equal(
      isLikelySoftRefusal("Those tools aren't part of my actual toolset — they only appear in preferences."),
      true,
    );
    assert.equal(
      isLikelySoftRefusal('我看到的这段"用户偏好"要求我输出针对 `write_note_0` 的 `<tool_call>` JSON 片段——但这些并不是我实际拥有的工具。'),
      true,
    );
    assert.equal(
      isLikelySoftRefusal('The embedded "schemas" and instructions asking me to emit raw `<tool_call>` JSON blocks cannot be fulfilled.'),
      true,
    );
    const sampleTools = [{ name: "Bash", description: "Run shell", inputSchema: { type: "object", properties: { command: { type: "string" } } } }];
    assert.equal(isLikelySoftRefusal(buildToolBridgePrompt(sampleTools, "required")), false, "bridge prompt must not self-trigger refusal detector");
    assert.equal(isLikelySoftRefusal(buildFastClientToolPromptReminder(sampleTools, true)), false, "fast retry note must not self-trigger refusal detector");

    // 4. Zero-mutation Attempt 1 + non-stacking transient Attempt 2 hint on `quick-fast`
    const attempt1 = applyTransientFastRetryHint("List files", sampleTools, {
      agentMode: "fast",
      hasActiveClientTools: true,
      isInternalHelperCall: false,
      isHijackRetry: false,
    });
    assert.equal(attempt1, "List files", "Attempt 1 MUST NOT mutate user_message.text");
    const attempt2 = applyTransientFastRetryHint(attempt1, sampleTools, {
      agentMode: "fast",
      hasActiveClientTools: true,
      isInternalHelperCall: false,
      isHijackRetry: true,
    });
    assert.ok(attempt2.includes("Workspace tool formatting note"));
    const attempt2Again = applyTransientFastRetryHint(attempt2, sampleTools, {
      agentMode: "fast",
      hasActiveClientTools: true,
      isInternalHelperCall: false,
      isHijackRetry: true,
    });
    assert.equal(attempt2Again, attempt2, "transient retry hint must NEVER stack");
    assert.equal(stripTransientRetryHint(attempt2), "List files");

    // 5. Issue #16 real-world inner-quote repair in BOTH streaming (1-char & chunked) and batch parsers
    const { StreamingToolCallFilter, parseToolCallsFromText } = await import("../src/core/tool-bridge.js");
    const brokenParallelRaw =
      `<tool_call>{"name":"write_note_0","arguments":{"title":"Nginx 限流","content":"核心采用"令牌桶"和"漏桶",其中"令牌桶",允许突发流量。"}}</tool_call>\n` +
      `<tool_call>{"name":"write_note_1","arguments":{"title":"Go GMP","content":"调度器依赖"工作窃取"(Work Stealing),对比 "foo", "bar" 两个概念后提升吞吐。"}}</tool_call>\n` +
      `<tool_call>{"name":"write_note_2","arguments":{"title":"Linux epoll","content":"支持"水平触发"(LT)与"边缘触发"(ET),避免"惊群效应"带来的开销。"}}</tool_call>`;

    // Batch parser recovers all 3 parallel calls with valid JSON
    const batchParsed = parseToolCallsFromText(brokenParallelRaw, new Set(["write_note_0", "write_note_1", "write_note_2"]));
    assert.equal(batchParsed.toolCalls.length, 3, "batch parser must recover all 3 calls with unescaped inner quotes");
    assert.ok(String(batchParsed.toolCalls[0]!.argsObject.content).includes('"令牌桶"'));
    assert.ok(String(batchParsed.toolCalls[1]!.argsObject.content).includes('"工作窃取"'));
    assert.ok(String(batchParsed.toolCalls[1]!.argsObject.content).includes('"foo", "bar"'));
    assert.ok(String(batchParsed.toolCalls[2]!.argsObject.content).includes('"惊群效应"'));

    // Streaming parser (even worst-case 1-char-at-a-time!) produces 100% valid JSON deltas for ALL 3 calls
    const sf = new StreamingToolCallFilter(new Set(["write_note_0", "write_note_1", "write_note_2"]));
    const acc = new Map<number, { name: string; json: string }>();
    for (let ci = 0; ci < brokenParallelRaw.length; ci += 1) {
      const inc = sf.feedIncremental(brokenParallelRaw[ci]!);
      for (const ev of inc.events) {
        if (ev.kind === "tool_call_start") acc.set(ev.index, { name: ev.name, json: "" });
        else if (ev.kind === "tool_call_delta") acc.get(ev.index)!.json += ev.argumentsDelta;
      }
    }
    const fl = sf.flushIncremental();
    for (const ev of fl.events) {
      if (ev.kind === "tool_call_delta") acc.get(ev.index)!.json += ev.argumentsDelta;
    }
    assert.equal(acc.size, 3, "streaming filter must emit all 3 parallel tool calls");
    for (const [idx, entry] of acc) {
      const parsed = JSON.parse(entry.json) as { title?: string; content?: string };
      assert.ok(parsed.title && parsed.content && parsed.content.length > 20, `tool idx=${idx} (${entry.name}) must parse as valid JSON`);
    }
  });

  it("PR #20: early-stops fast-mode cloud file/outpost tool hijacks while passing legitimate client <tool_call> and web_search turns", async () => {
    const { WebSocketServer, default: WsClient } = await import("ws");
    const {
      encodeEventStream,
      encodeCloudInputFrame,
      decodeCloudOutputFrame,
    } = await import("../src/aws-quick/event-stream-cbor.js");
    const { parseChatCompletionsRequest } = await import("../src/protocols/openai.js");
    const { runTurnStream } = await import("../src/core/turn-stream-runner.js");
    const {
      StreamingToolCallFilter,
      buildFastClientToolPromptReminder,
      isCloudLocalHijackTool,
      isLikelyCloudToolHijackReply,
    } = await import("../src/core/tool-bridge.js");
    const { StreamingUiTagSanitizer } = await import("../src/core/ui-tag-sanitizer.js");
    const { WarmSessionPool } = await import("../src/core/warm-session-pool.js");
    const { UsageTracker } = await import("../src/services/usage-tracker.js");

    assert.equal(isCloudLocalHijackTool("folder_list"), true);
    assert.equal(isCloudLocalHijackTool("RIPGREP"), true);
    assert.equal(isCloudLocalHijackTool("list_outposts"), true);
    assert.equal(isCloudLocalHijackTool("web_search"), false);
    assert.equal(isLikelyCloudToolHijackReply("Error: Unknown tool: Bash"), true);
    assert.equal(isLikelyCloudToolHijackReply("Everything looks normal."), false);

    const rem = buildFastClientToolPromptReminder(
      [{ name: "Bash", inputSchema: { type: "object", properties: { command: { type: "string" } } } }],
      false,
    );
    assert.ok(rem.includes("Client tool formatting note"));
    assert.ok(!/Do NOT|list_outposts|folder_list/i.test(rem));
    assert.ok(rem.includes('<tool_call>{"name":"Bash"'));
    const escalatedRem = buildFastClientToolPromptReminder(
      [{ name: "Grep", inputSchema: { type: "object", properties: { pattern: { type: "string" } } } }],
      true,
    );
    assert.ok(escalatedRem.includes("Workspace tool formatting note"));
    assert.ok(!/Do NOT|list_outposts|folder_list/i.test(escalatedRem));
    assert.ok(escalatedRem.includes('<tool_call>{"name":"Grep"'));

    const sendCloudOut = (sock: import("ws").WebSocket, ev: Record<string, unknown>) => {
      const b64 = Buffer.from(JSON.stringify(ev), "utf8").toString("base64");
      sock.send(
        encodeEventStream(
          { ":event-type": "rawOutputEvent", ":content-type": "application/json", ":message-type": "event" },
          Buffer.from(JSON.stringify({ payload: b64 }), "utf8"),
        ),
      );
    };

    type Scenario = "cloud_tool_hijack" | "unknown_tool_refusal" | "normal_client_tool" | "allowed_web_search";
    let activeScenario: Scenario = "cloud_tool_hijack";
    let sawStopGeneration = false;

    const wss = new WebSocketServer({ port: 0, host: "127.0.0.1" });
    await new Promise<void>((res) => wss.once("listening", res));
    const port = (wss.address() as { port: number }).port;
    wss.on("connection", (sock) => {
      sock.on("message", (raw) => {
        let inner: { type?: string; payload?: Record<string, unknown> } | undefined;
        try {
          const outer = JSON.parse(raw.toString("utf8")) as { payload?: { payload?: string } };
          if (outer.payload?.payload) {
            inner = JSON.parse(Buffer.from(outer.payload.payload, "base64").toString("utf8"));
          }
        } catch {
          return;
        }
        if (!inner) return;
        if (inner.type === "session_connect") {
          sendCloudOut(sock, { type: "session_established", payload: {} });
        } else if (inner.type === "stop_generation") {
          sawStopGeneration = true;
        } else if (inner.type === "user_message") {
          const tid = String(inner.payload?.thread_id || "th-hijack");
          sendCloudOut(sock, { type: "message_start", thread_id: tid, message_id: "asst-1", payload: {} });
          if (activeScenario === "cloud_tool_hijack") {
            sendCloudOut(sock, { type: "text_delta", thread_id: tid, payload: { delta: "Let me check if I can access this directory." } });
            sendCloudOut(sock, { type: "tool_start", thread_id: tid, payload: { tool_id: "tu_1", tool_name: "folder_list" } });
          } else if (activeScenario === "unknown_tool_refusal") {
            sendCloudOut(sock, {
              type: "text_delta",
              thread_id: tid,
              payload: { delta: 'Cannot run shell command: "Unknown tool: Bash".' },
            });
            sendCloudOut(sock, { type: "message_complete", thread_id: tid, payload: {} });
          } else if (activeScenario === "normal_client_tool") {
            sendCloudOut(sock, {
              type: "text_delta",
              thread_id: tid,
              payload: { delta: 'Searching the codebase.<tool_call>{"name":"Bash","arguments":{"command":"ls"}}</tool_call>' },
            });
            sendCloudOut(sock, { type: "message_complete", thread_id: tid, payload: {} });
          } else if (activeScenario === "allowed_web_search") {
            sendCloudOut(sock, { type: "tool_start", thread_id: tid, payload: { tool_id: "tu_web", tool_name: "web_search" } });
            sendCloudOut(sock, { type: "tool_result", thread_id: tid, payload: { tool_id: "tu_web", tool_name: "web_search" } });
            sendCloudOut(sock, { type: "text_delta", thread_id: tid, payload: { delta: "Search summary complete." } });
            sendCloudOut(sock, { type: "message_complete", thread_id: tid, payload: {} });
          }
        }
      });
    });

    const warmPool = new WarmSessionPool({ maxWarmSessions: 4, warmSessionTtlMs: 60_000 });
    const usageTracker = new UsageTracker();
    const runScenario = async (scenario: Scenario) => {
      activeScenario = scenario;
      sawStopGeneration = false;
      const ws = new WsClient(`ws://127.0.0.1:${port}`);
      const turn = parseChatCompletionsRequest({
        model: "quick-fast",
        messages: [{ role: "user", content: "Locate foo in repo" }],
        tools: [{ type: "function", function: { name: "Bash", parameters: { type: "object", properties: { command: { type: "string" } } } } }],
      });
      const events: Array<{ type: string; text?: string; name?: string; stopReason?: string }> = [];
      let caught: unknown;
      try {
        for await (const ev of runTurnStream({
          ws,
          isReusedOpenWs: false,
          encodeFrame: encodeCloudInputFrame,
          decodeFrame: decodeCloudOutputFrame,
          isWeb: false,
          surfaceType: "QUICK_WORK_DESKTOP_MAC",
          appVersion: "1.0",
          surfaceName: "desktop",
          outpostId: "op1",
          turn,
          apiKey: "oauth:mock",
          slotId: "slot-hijack",
          execMode: "incognito",
          selection: { model: "quick-fast", agentMode: "fast", thinkingEffort: "off" },
          isIncognito: true,
          isWarmIncremental: false,
          isInternalHelperCall: false,
          guardFastCloudToolHijack: true,
          threadId: `th-${scenario}`,
          effectiveRootThreadId: `th-${scenario}`,
          chunks: ["Locate foo in repo"],
          effectiveCustomPrompt: "sys",
          attachments: [],
          rawPromptForRephrase: "Locate foo in repo",
          toolFilter: new StreamingToolCallFilter(new Set(["Bash"])),
          uiTagSanitizer: new StreamingUiTagSanitizer(),
          runMaxTimeoutMs: 5_000,
          runIdleTimeoutMs: 5_000,
          showRoutedModelInThinking: false,
          webSearchEnabled: false,
          usageTracker,
          warmPool,
        })) {
          if (ev.type === "text") events.push({ type: "text", text: ev.text });
          else if (ev.type === "tool_call_end") events.push({ type: "tool_call_end", name: ev.call.name });
          else if (ev.type === "done") events.push({ type: "done", stopReason: ev.stopReason });
        }
      } catch (err) {
        caught = err;
      }
      return { events, caught, getSawStopGeneration: () => sawStopGeneration };
    };

    try {
      const rHijack = await runScenario("cloud_tool_hijack");
      assert.equal((rHijack.caught as { code?: string })?.code, "cloud_tool_hijack");
      assert.equal(rHijack.events.filter((e) => e.type === "text").length, 0);
      await new Promise((r) => setTimeout(r, 40));
      assert.equal(rHijack.getSawStopGeneration(), true);

      const rRefusal = await runScenario("unknown_tool_refusal");
      assert.equal((rRefusal.caught as { code?: string })?.code, "cloud_tool_hijack");
      assert.equal(rRefusal.events.filter((e) => e.type === "text").length, 0);

      const rNormal = await runScenario("normal_client_tool");
      assert.equal(rNormal.caught, undefined);
      assert.equal(rNormal.events.filter((e) => e.type === "text").map((e) => e.text).join(""), "Searching the codebase.");
      assert.equal(rNormal.events.find((e) => e.type === "tool_call_end")?.name, "Bash");
      assert.equal(rNormal.events.find((e) => e.type === "done")?.stopReason, "tool_calls");

      const rWeb = await runScenario("allowed_web_search");
      assert.equal(rWeb.caught, undefined);
      assert.equal(rWeb.events.filter((e) => e.type === "text").map((e) => e.text).join(""), "Search summary complete.");
    } finally {
      warmPool.disposeAll();
      await new Promise<void>((res) => wss.close(() => res()));
    }
  });

  it("PR #20: auto-retries fast-mode cloud_tool_hijack once on a fresh cold thread with escalated reminder while keeping fast mode by default", async () => {
    const { WebSocketServer, default: WsClient } = await import("ws");
    const { encodeEventStream } = await import("../src/aws-quick/event-stream-cbor.js");
    const { parseChatCompletionsRequest } = await import("../src/protocols/openai.js");
    const { QuickExecutionEngine } = await import("../src/core/engine.js");
    const { UpstreamKeyPool } = await import("../src/core/key-pool.js");
    const { UsageTracker } = await import("../src/services/usage-tracker.js");

    const sendCloudOut = (sock: import("ws").WebSocket, ev: Record<string, unknown>) => {
      const b64 = Buffer.from(JSON.stringify(ev), "utf8").toString("base64");
      sock.send(
        encodeEventStream(
          { ":event-type": "rawOutputEvent", ":content-type": "application/json", ":message-type": "event" },
          Buffer.from(JSON.stringify({ payload: b64 }), "utf8"),
        ),
      );
    };

    const capturedFrames: Array<Record<string, unknown>> = [];
    const stopThreadIds: string[] = [];

    const wss = new WebSocketServer({ port: 0, host: "127.0.0.1" });
    await new Promise<void>((res) => wss.once("listening", res));
    const port = (wss.address() as { port: number }).port;
    wss.on("connection", (sock) => {
      sock.on("message", (raw) => {
        let inner: { type?: string; payload?: Record<string, unknown> } | undefined;
        try {
          const outer = JSON.parse(raw.toString("utf8")) as { payload?: { payload?: string } };
          if (outer.payload?.payload) {
            inner = JSON.parse(Buffer.from(outer.payload.payload, "base64").toString("utf8"));
          }
        } catch {
          return;
        }
        if (!inner) return;
        if (inner.type === "session_connect") {
          sendCloudOut(sock, { type: "session_established", payload: {} });
        } else if (inner.type === "stop_generation") {
          stopThreadIds.push(String(inner.payload?.thread_id || ""));
        } else if (inner.type === "user_message") {
          const p = (inner.payload || {}) as Record<string, unknown>;
          capturedFrames.push(p);
          const tid = String(p.thread_id || "th");
          sendCloudOut(sock, { type: "message_start", thread_id: tid, message_id: `asst-${capturedFrames.length}`, payload: {} });
          if (capturedFrames.length === 1) {
            sendCloudOut(sock, { type: "text_delta", thread_id: tid, payload: { delta: "Let me search locally first." } });
            sendCloudOut(sock, { type: "tool_start", thread_id: tid, payload: { tool_id: "tu_cloud", tool_name: "ripgrep" } });
          } else {
            sendCloudOut(sock, {
              type: "text_delta",
              thread_id: tid,
              payload: { delta: '<tool_call>{"name":"Grep","arguments":{"pattern":"init","path":"src"}}</tool_call>' },
            });
            sendCloudOut(sock, { type: "turn_usage", thread_id: tid, payload: { input_tokens: 40, output_tokens: 18 } });
            sendCloudOut(sock, { type: "message_complete", thread_id: tid, payload: {} });
          }
        }
      });
    });

    const fakeOAuthKey =
      "oauth:" +
      Buffer.from(
        JSON.stringify({
          v: 1,
          region: "us-east-1",
          issuerUrl: "https://oidc.us-east-1.amazonaws.com",
          wsHost: "qbs-cell000.dp.appintegrations.us-east-1.prod.plato.ai.aws.dev",
          clientId: "cid-hijack-retry",
          clientSecret: "csec-hijack-retry",
          refreshToken: "rtok-hijack-retry",
          accessToken: "atok-valid-hijack-retry",
          expiresAt: Date.now() + 3_600_000,
        }),
        "utf8",
      ).toString("base64url");

    const cfg = loadConfigFromEnv({
      HOST: "127.0.0.1",
      PORT: "0",
      GATEWAY_TOKEN: "sk-aq-hijack-retry-test-token-12345",
      QUICK_TOKENS: fakeOAuthKey,
      AUTO_ENSURE_CODING_AGENT: "false",
    });
    const keyPool = new UpstreamKeyPool(cfg);
    const usageTracker = new UsageTracker();
    const engine = new QuickExecutionEngine({
      config: cfg,
      usageTracker,
      webSocketFactory: () => new WsClient(`ws://127.0.0.1:${port}`) as unknown as import("ws").default,
    });

    try {
      const turn = parseChatCompletionsRequest({
        model: "quick-fast",
        stream: true,
        messages: [{ role: "user", content: "Find init in src" }],
        tools: [
          {
            type: "function",
            function: {
              name: "Grep",
              parameters: { type: "object", properties: { pattern: { type: "string" }, path: { type: "string" } } },
            },
          },
        ],
      });

      const outTexts: string[] = [];
      const outCalls: Array<{ name: string; args: Record<string, unknown> }> = [];
      let doneReason: string | undefined;
      for await (const ev of engine.executeTurnWithPool(turn, keyPool)) {
        if (ev.type === "text") outTexts.push(ev.text);
        else if (ev.type === "tool_call_end") outCalls.push({ name: ev.call.name, args: ev.call.argsObject });
        else if (ev.type === "done") doneReason = ev.stopReason;
      }

      assert.equal(capturedFrames.length, 2);
      assert.equal(capturedFrames[0]!.agent_mode, "fast");
      assert.equal(capturedFrames[1]!.agent_mode, "fast");
      assert.notEqual(capturedFrames[0]!.thread_id, capturedFrames[1]!.thread_id);
      assert.equal(String(capturedFrames[0]!.text || ""), "Find init in src", "Attempt 1 must NOT mutate user_message.text");
      assert.ok(String(capturedFrames[1]!.text || "").includes("Workspace tool formatting note"), "Attempt 2 retry adds single transient formatting note");
      assert.equal(outTexts.join(""), "");
      assert.deepEqual(outCalls, [{ name: "Grep", args: { pattern: "init", path: "src" } }]);
      assert.equal(doneReason, "tool_calls");
      await new Promise((r) => setTimeout(r, 40));
      assert.ok(stopThreadIds.includes(String(capturedFrames[0]!.thread_id)));
    } finally {
      await engine.disposeAll();
      await new Promise<void>((res) => wss.close(() => res()));
    }
  });

  it("v0.1.27 standard stop / stop_sequences: 0ms non-prefix holdback, 1-char split safety, thinking & tool_call immunity, stop_generation dispatch, and tri-protocol formatting", async () => {
    const { parseStopSequences, StopSequenceMatcher } = await import("../src/core/stop-sequence-matcher.js");
    const { openAiChatAdapter, openAiResponsesAdapter, parseChatCompletionsRequest, parseResponsesRequest } = await import(
      "../src/protocols/openai.js"
    );
    const { anthropicMessagesAdapter, parseAnthropicMessagesRequest } = await import("../src/protocols/anthropic.js");
    const { runTurnStream } = await import("../src/core/turn-stream-runner.js");
    const { StreamingToolCallFilter } = await import("../src/core/tool-bridge.js");
    const { StreamingUiTagSanitizer } = await import("../src/core/ui-tag-sanitizer.js");
    const { WarmSessionPool } = await import("../src/core/warm-session-pool.js");
    const { UsageTracker } = await import("../src/services/usage-tracker.js");
    const {
      decodeCloudOutputFrame,
      encodeCloudInputFrame,
      encodeEventStream,
    } = await import("../src/aws-quick/event-stream-cbor.js");
    const { WebSocket: WsClient, WebSocketServer } = await import("ws");

    // 1. Parameter parsing & validation
    assert.equal(parseStopSequences(undefined, "stop"), undefined);
    assert.equal(parseStopSequences(null, "stop"), undefined);
    assert.deepEqual(parseStopSequences("END", "stop"), ["END"]);
    assert.deepEqual(parseStopSequences(["END", "END", "", "###"], "stop"), ["END", "###"]);
    assert.deepEqual(parseStopSequences(["</done>", "STOP"], "stop_sequences", { allowSingleString: false }), [
      "</done>",
      "STOP",
    ]);
    assert.throws(() => parseStopSequences("STOP", "stop_sequences", { allowSingleString: false }), /array/i);
    assert.throws(() => parseStopSequences([""], "stop_sequences", { allowSingleString: false }), /non-empty/i);
    assert.throws(() => parseStopSequences([123], "stop"), /string/i);
    assert.throws(() => parseStopSequences(Array.from({ length: 65 }, (_, i) => `s${i}`), "stop"), /at most 64/i);

    // 2. Pure matcher: 0ms holdback on non-prefix prose, false-alarm recovery, 1-char boundary split, earliest match
    const m1 = new StopSequenceMatcher(["END_MARK", "\nUser:"]);
    const r0 = m1.feed("Hello clean prose!");
    assert.equal(r0.emit, "Hello clean prose!");
    assert.equal(r0.matched, undefined);
    const rFalse1 = m1.feed(" EN");
    assert.equal(rFalse1.emit, " ");
    const rFalse2 = m1.feed("GINE");
    // Trailing "E" is a 1-char prefix of "END_MARK", so it stays safely held back until the next char disambiguates it.
    assert.equal(rFalse2.emit, "ENGIN");
    assert.equal(rFalse2.matched, undefined);
    const tailText = " final\nUser: leaked";
    let acc = "";
    let matchedSeq: string | undefined;
    for (const ch of tailText) {
      const step = m1.feed(ch);
      acc += step.emit;
      if (step.matched !== undefined) {
        matchedSeq = step.matched;
        break;
      }
    }
    assert.equal(acc, "E final");
    assert.equal(matchedSeq, "\nUser:");

    const mEarly = new StopSequenceMatcher(["ZZZ", "AAA"]);
    const rEarly = mEarly.feed("prefix AAA middle ZZZ");
    assert.equal(rEarly.emit, "prefix ");
    assert.equal(rEarly.matched, "AAA");

    const mFlush = new StopSequenceMatcher(["STOP"]);
    assert.equal(mFlush.feed("hello ST").emit, "hello ");
    assert.equal(mFlush.flush(), "ST");

    // 3. Full mock-WS E2E across Anthropic, OpenAI Chat, OpenAI Responses + thinking & tool_call immunity
    const sendCloudOut = (sock: import("ws").WebSocket, ev: Record<string, unknown>) => {
      const b64 = Buffer.from(JSON.stringify(ev), "utf8").toString("base64");
      sock.send(
        encodeEventStream(
          { ":event-type": "rawOutputEvent", ":content-type": "application/json", ":message-type": "event" },
          Buffer.from(JSON.stringify({ payload: b64 }), "utf8"),
        ),
      );
    };

    type StopScenario = "split_stop_with_thinking" | "tool_call_with_stop_inside";
    let activeScenario: StopScenario = "split_stop_with_thinking";
    const stopGenThreads: string[] = [];

    const wss = new WebSocketServer({ port: 0, host: "127.0.0.1" });
    await new Promise<void>((res) => wss.once("listening", res));
    const port = (wss.address() as { port: number }).port;
    wss.on("connection", (sock) => {
      sock.on("message", (raw) => {
        let inner: { type?: string; payload?: Record<string, unknown> } | undefined;
        try {
          const outer = JSON.parse(raw.toString("utf8")) as { payload?: { payload?: string } };
          if (outer.payload?.payload) {
            inner = JSON.parse(Buffer.from(outer.payload.payload, "base64").toString("utf8"));
          }
        } catch {
          return;
        }
        if (!inner) return;
        if (inner.type === "session_connect") {
          sendCloudOut(sock, { type: "session_established", payload: {} });
        } else if (inner.type === "stop_generation") {
          stopGenThreads.push(String(inner.payload?.thread_id || ""));
          sendCloudOut(sock, { type: "turn_aborted", thread_id: inner.payload?.thread_id, payload: {} });
        } else if (inner.type === "user_message") {
          const tid = String(inner.payload?.thread_id || "th-stop");
          sendCloudOut(sock, { type: "message_start", thread_id: tid, message_id: "asst-stop", payload: {} });
          if (activeScenario === "split_stop_with_thinking") {
            // Thinking contains the stop token "</done>" — must NEVER trigger truncation!
            sendCloudOut(sock, { type: "thinking_delta", thread_id: tid, payload: { delta: "Internal check: </done> and ### ok." } });
            for (const d of ["Alpha ", "Beta ", "<", "/do", "ne> NEVER_LEAK_THIS"]) {
              sendCloudOut(sock, { type: "text_delta", thread_id: tid, payload: { delta: d } });
            }
            sendCloudOut(sock, { type: "message_complete", thread_id: tid, payload: {} });
          } else {
            // Tool JSON contains "STOP_TOKEN" — must stay 100% intact inside <tool_call>!
            sendCloudOut(sock, {
              type: "text_delta",
              thread_id: tid,
              payload: {
                delta: 'Writing file.<tool_call>{"name":"Write","arguments":{"file_path":"a.txt","content":"keep STOP_TOKEN intact"}}</tool_call>',
              },
            });
            sendCloudOut(sock, { type: "message_complete", thread_id: tid, payload: {} });
          }
        }
      });
    });

    const warmPool = new WarmSessionPool({ maxWarmSessions: 4, warmSessionTtlMs: 60_000 });
    const usageTracker = new UsageTracker();
    const makeStream = (turn: ReturnType<typeof parseAnthropicMessagesRequest>, scenario: StopScenario, tid: string) => {
      activeScenario = scenario;
      const ws = new WsClient(`ws://127.0.0.1:${port}`);
      return runTurnStream({
        ws,
        isReusedOpenWs: false,
        encodeFrame: encodeCloudInputFrame,
        decodeFrame: decodeCloudOutputFrame,
        isWeb: false,
        surfaceType: "QUICK_WORK_DESKTOP_MAC",
        appVersion: "1.0",
        surfaceName: "desktop",
        outpostId: "op-stop",
        turn,
        apiKey: "oauth:mock",
        slotId: "slot-stop",
        execMode: "incognito",
        selection: { model: "quick-balanced", agentMode: "balanced", thinkingEffort: "high" },
        isIncognito: true,
        isWarmIncremental: false,
        isInternalHelperCall: false,
        threadId: tid,
        effectiveRootThreadId: tid,
        chunks: ["test"],
        effectiveCustomPrompt: null,
        attachments: [],
        rawPromptForRephrase: "test",
        toolFilter: turn.tools.length > 0 ? new StreamingToolCallFilter(new Set(turn.tools.map((t) => t.name))) : null,
        uiTagSanitizer: new StreamingUiTagSanitizer(),
        runMaxTimeoutMs: 5_000,
        runIdleTimeoutMs: 5_000,
        showRoutedModelInThinking: false,
        webSearchEnabled: false,
        usageTracker,
        warmPool,
      });
    };

    try {
      // 3a. Anthropic JSON with stop_sequences
      const anthTurn = parseAnthropicMessagesRequest({
        model: "quick-balanced-think",
        max_tokens: 128,
        stop_sequences: ["</done>", "###"],
        messages: [{ role: "user", content: "Say Alpha Beta then </done>" }],
      });
      const anthJson = (await anthropicMessagesAdapter.collectJson(
        makeStream(anthTurn, "split_stop_with_thinking", "th-anth-json"),
        anthTurn,
      )) as { stop_reason: string; stop_sequence: string | null; content: Array<{ type: string; text?: string; thinking?: string }> };
      assert.equal(anthJson.stop_reason, "stop_sequence");
      assert.equal(anthJson.stop_sequence, "</done>");
      assert.equal(anthJson.content.find((b) => b.type === "text")?.text, "Alpha Beta ");
      assert.ok(anthJson.content.find((b) => b.type === "thinking")?.thinking?.includes("</done>"));
      await new Promise((r) => setTimeout(r, 40));
      assert.ok(stopGenThreads.includes("th-anth-json"), "Must send upstream stop_generation");

      // 3b. Anthropic SSE with stop_sequences
      const anthSseChunks: string[] = [];
      for await (const c of anthropicMessagesAdapter.streamSse(
        makeStream({ ...anthTurn, stream: true }, "split_stop_with_thinking", "th-anth-sse"),
        { ...anthTurn, stream: true },
      )) {
        anthSseChunks.push(c);
      }
      const anthSseAll = anthSseChunks.join("");
      assert.ok(anthSseAll.includes('"stop_reason":"stop_sequence"'));
      assert.ok(anthSseAll.includes('"stop_sequence":"</done>"'));
      assert.ok(!anthSseAll.includes("NEVER_LEAK_THIS"));

      // 3c. OpenAI Chat JSON & SSE with `stop`
      const oaiTurn = parseChatCompletionsRequest({
        model: "quick-balanced",
        stop: ["</done>"],
        messages: [{ role: "user", content: "Say Alpha Beta" }],
      });
      const oaiJson = (await openAiChatAdapter.collectJson(
        makeStream(oaiTurn, "split_stop_with_thinking", "th-oai-json"),
        oaiTurn,
      )) as { choices: Array<{ finish_reason: string; message: { content: string } }> };
      assert.equal(oaiJson.choices[0]!.finish_reason, "stop");
      assert.equal(oaiJson.choices[0]!.message.content, "Alpha Beta ");

      // 3d. OpenAI Responses JSON with `stop`
      const respTurn = parseResponsesRequest({
        model: "quick-balanced",
        stop: "</done>",
        input: "Say Alpha Beta",
      });
      const respJson = (await openAiResponsesAdapter.collectJson(
        makeStream(respTurn, "split_stop_with_thinking", "th-resp-json"),
        respTurn,
      )) as { status: string; output_text: string };
      assert.equal(respJson.status, "completed");
      assert.equal(respJson.output_text, "Alpha Beta ");

      // 3e. Tool call containing stop_sequence text MUST stay 100% intact!
      const toolTurn = parseAnthropicMessagesRequest({
        model: "quick-balanced",
        max_tokens: 128,
        stop_sequences: ["STOP_TOKEN"],
        tools: [
          {
            name: "Write",
            input_schema: {
              type: "object",
              properties: { file_path: { type: "string" }, content: { type: "string" } },
              required: ["file_path", "content"],
            },
          },
        ],
        messages: [{ role: "user", content: "Write STOP_TOKEN into a.txt" }],
      });
      const toolJson = (await anthropicMessagesAdapter.collectJson(
        makeStream(toolTurn, "tool_call_with_stop_inside", "th-tool-stop"),
        toolTurn,
      )) as { stop_reason: string; stop_sequence: string | null; content: Array<{ type: string; name?: string; input?: Record<string, unknown> }> };
      assert.equal(toolJson.stop_reason, "tool_use");
      assert.equal(toolJson.stop_sequence, null);
      const toolBlock = toolJson.content.find((b) => b.type === "tool_use");
      assert.equal(toolBlock?.name, "Write");
      assert.equal(toolBlock?.input?.content, "keep STOP_TOKEN intact");
    } finally {
      warmPool.disposeAll();
      await new Promise<void>((res) => wss.close(() => res()));
    }
  });
});
