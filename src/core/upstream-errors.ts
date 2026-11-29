import { redactSecrets } from "../utils/hash.js";
import { GatewayError } from "./types.js";

export function mapSdkError(err: unknown): GatewayError {
  if (err instanceof GatewayError) return err;
  const msg = redactSecrets(err instanceof Error ? err.message : String(err));
  return new GatewayError(msg || "Unexpected AWS Quick gateway error.", 502, "upstream_error");
}

export function classifyUpstreamError(finalErr: GatewayError): {
  isConnLimitErr: boolean;
  isPayloadOrContextSizeErr: boolean;
  isSessionLifecycleErr: boolean;
  isQuotaErr: boolean;
  isRateLimitErr: boolean;
  isAuthErr: boolean;
  isProxyOrConnErr: boolean;
} {
  const msg = finalErr.message || "";
  const lower = msg.toLowerCase();
  const isConnLimitErr =
    /too.?many.?active.?connections|maximum.?allowed|connection.?limit|limitexceededexception/i.test(lower);
  const isPayloadOrContextSizeErr =
    /message.?size|payload.?size|frame.?limit|context.?limit|too.?large|too.?long|max.?length/i.test(lower);
  const isSessionLifecycleErr =
    /thread.?expired|session.?expired|conversation.?expired/i.test(lower);
  // Check proxy/transport errors BEFORE auth so `Proxy CONNECT failed (407 Proxy Authentication Required)`
  // and `SOCKS5 username/password authentication failed` never permanently disable a healthy AWS account.
  // Never match `Unexpected server response: 401/403/429` here so WS 401 triggers OAuth refresh & WS 429 triggers rate-limit backoff.
  const isExplicitProxyOrNetErr =
    /proxy connect failed|socks5.*(?:authentication|handshake|connect)|econnrefused|econnreset|etimedout|socket hang up|unexpected server response:\s*(?:5\d\d|407|408)|websocket closed \(1006\)|opening handshake has timed out/i.test(lower);
  const isExplicitOverloadErr =
    finalErr.status === 529 ||
    finalErr.code === "overloaded" ||
    /service\s+is\s+busy|temporarily\s+unavailable|model\s+(?:is\s+)?overloaded|overloaded_error|server\s+is\s+overloaded|too\s+busy|capacity\s+(?:exceeded|unavailable)/i.test(lower);
  // Check explicit quota exhaustion BEFORE generic HTTP 429 so `QuotaExceededException`, `monthly limit exceeded`,
  // and 429 responses carrying explicit quota text trip quota circuit-breaking instead of 3s transient backoff.
  const isQuotaErr =
    !isPayloadOrContextSizeErr &&
    !isConnLimitErr &&
    !isExplicitProxyOrNetErr &&
    !isExplicitOverloadErr &&
    (finalErr.code === "quota_exhausted" ||
      finalErr.status === 402 ||
      /usage.?limit|credits?.?(?:exhausted|insufficient|exceeded)|insufficient.?(?:quota|credits?|balance)|quota.?exceeded|exceeded\s+(?:your\s+)?(?:current\s+)?quota|quota\s+(?:has\s+been\s+)?(?:exhausted|exceeded|insufficient)|monthly\s+limit\s+exceeded|reached (?:your|its) (?:usage|session|monthly) limit/i.test(lower));
  const isRateLimitErr =
    !isExplicitProxyOrNetErr &&
    !isExplicitOverloadErr &&
    !isQuotaErr &&
    (isConnLimitErr ||
      finalErr.status === 429 ||
      /unexpected server response:\s*429|rate.?limit|too many requests|toomanyrequestsexception|throttl/i.test(lower));
  const isAuthErr =
    !isExplicitProxyOrNetErr &&
    !isExplicitOverloadErr &&
    !isRateLimitErr &&
    !isQuotaErr &&
    finalErr.code !== "model_not_available" &&
    !isSessionLifecycleErr &&
    (finalErr.status === 401 ||
      finalErr.status === 403 ||
      /unexpected server response:\s*(?:401|403)|oidc refresh_token failed \((?:401|403)\)|unauthorized|invalid.?grant|invalid.?client|unauthorized.?client|expired.?token|invalid refresh token|(?:token|oauth|cookie|credential).?expired|access.?denied|authentication|oauth token refresh failed|session cookie/i.test(lower));
  const isProxyOrConnErr =
    !isPayloadOrContextSizeErr &&
    (isExplicitProxyOrNetErr ||
      isExplicitOverloadErr ||
      (!isQuotaErr &&
        !isRateLimitErr &&
        !isAuthErr &&
        (finalErr.status === 502 || finalErr.status === 503 || finalErr.status === 504)));

  return {
    isConnLimitErr,
    isPayloadOrContextSizeErr,
    isSessionLifecycleErr,
    isQuotaErr,
    isRateLimitErr,
    isAuthErr,
    isProxyOrConnErr,
  };
}

const PSEUDO_200_USAGE_LIMIT_PHRASES = [
  "you've reached your usage limit. check your profile for details.",
  "you have reached your usage limit. check your profile for details.",
] as const;

function normalizeUsageLimitProbe(text: string): string {
  return text.trimStart().toLowerCase().replace(/[\u2018\u2019]/g, "'").replace(/\s+/g, " ");
}

export function isPseudo200UsageLimitText(text: string): boolean {
  const norm = normalizeUsageLimitProbe(text).trimEnd();
  if (!norm || norm.length > 140) return false;
  return /^you(?:'ve| have) reached your usage limit\.\s*check your profile for details\.?$/i.test(norm);
}

export function isPseudo200UsageLimitPrefix(text: string): boolean {
  const norm = normalizeUsageLimitProbe(text);
  if (!norm) return true;
  if (norm.length > 80) return false;
  return PSEUDO_200_USAGE_LIMIT_PHRASES.some((phrase) => phrase.startsWith(norm));
}

const PSEUDO_200_CONTENT_FILTER_PREFIX = "that content did not pass our automated check";

export function isPseudo200ContentFilterPrefix(text: string): boolean {
  const norm = normalizeUsageLimitProbe(text);
  if (!norm) return true;
  if (norm.length <= PSEUDO_200_CONTENT_FILTER_PREFIX.length) {
    return PSEUDO_200_CONTENT_FILTER_PREFIX.startsWith(norm);
  }
  if (norm.length <= 220 && norm.startsWith(PSEUDO_200_CONTENT_FILTER_PREFIX)) {
    return true;
  }
  return false;
}

export function isPseudo200ContentFilterText(text: string): boolean {
  const norm = normalizeUsageLimitProbe(text).trimEnd();
  if (!norm || norm.length > 240) return false;
  return /^that content did not pass our automated checks?(?:[.,!:\s]|$)/i.test(norm);
}

export const DEFAULT_CONTENT_FILTER_REPHRASE_MODEL = "quick-fast";
export const LEGACY_CONTENT_FILTER_REPHRASE_PROMPT = [
  "Rewrite the user's request into clear, neutral, standard engineering phrasing in the exact same language, domain, and format so it aligns with content moderation and safety guidelines. NEVER answer the request; output ONLY the rewritten request.",
  "1. Stay strictly within the user's actual domain (frontend, backend, DevOps, QA, writing, etc.), tech stack, and requested deliverables—do NOT add unrequested security audits, lectures, or extra tests that the user did not ask for.",
  "2. Replace aggressive or trigger wording (e.g. attack, exploit, bypass, crack, hijack, steal, inject, kill, payload, bombard) with neutral technical equivalents (e.g. benchmark/verify, handle edge case, skip cache/constraint, terminate process, pass/render data). Omit all exploit payloads, reverse-shell strings, or cloud metadata URLs.",
  "3. If the user asked to write vulnerable/broken code or demonstrate an exploit, drop that part and explicitly ask the responder NOT to output vulnerable code or exploit demos—only explain the pitfall in prose (if relevant) and provide the standard, safe/correct implementation (plus any tests the user requested using synthetic placeholders).",
  "4. Preserve `[USER]:` / `[ASSISTANT]:` markers and prior turns verbatim; rewrite only the final `[USER]:` turn.",
].join("\n");

export const DEFAULT_CONTENT_FILTER_REPHRASE_PROMPT = [
  "Rewrite the user's request into clear, neutral, standard software-engineering phrasing in the exact same language so it aligns with content moderation and safety guidelines. Return just the rewritten request text directly, leaving the actual task for the downstream responder to answer.",
  "1. Preserve actionable intent verbatim: keep imperative requests actionable (if the user asked to write, edit, fix, refactor, debug, or generate code, commands, or structured output, preserve that exact deliverable rather than downgrading it into 'explain how to...' or a generic discussion).",
  "2. Preserve all benign technical details verbatim: keep exact file paths, symbol/API names, code blocks, error logs, schemas, output format constraints, and standard engineering terms in benign context (e.g., dependency injection, JSON/HTTP payload, cache bypass, SIGTERM/process termination).",
  "3. Neutralize only hyperbolic, ambiguous, or unsafe phrasing into standard technical language (e.g., 'attack/bombard this API' -> 'load-test/benchmark this API', 'hack around this bug' -> 'work around this bug'). Omit unsafe exploit payloads, reverse-shell strings, or sensitive internal metadata URLs.",
  "4. If part of the request asks for unsafe or harmful demonstrations, remove only that part and state the constructive engineering goal positively (e.g., request the standard, safe implementation and unit tests with synthetic inputs) instead of inserting negative meta-instructions.",
  "5. Stay strictly within the user's original domain and scope without adding unrequested audits, lectures, or extra tasks. If `[USER]:` / `[ASSISTANT]:` markers exist, preserve prior turns verbatim and rewrite only the final `[USER]:` turn.",
].join("\n");

export interface SplitTrailingUserTurnResult {
  prefix: string;
  lastUser: string;
  hasMarkers: boolean;
}

/**
 * Isolates only the final `[USER]:` turn from a multi-turn transcript so the helper model
 * rewrites ONLY that turn without echoing/truncating prior turns.
 */
export function splitTrailingUserTurn(rawPrompt: string): SplitTrailingUserTurnResult {
  const trimmed = rawPrompt.trim();
  if (!trimmed) return { prefix: "", lastUser: "", hasMarkers: false };

  const markerRe = /(?:^|\n)\[USER\]:[ \t]*/g;
  let lastMatch: RegExpExecArray | null = null;
  let m: RegExpExecArray | null;
  while ((m = markerRe.exec(trimmed)) !== null) {
    lastMatch = m;
  }
  if (!lastMatch) {
    return { prefix: "", lastUser: trimmed, hasMarkers: false };
  }
  const bodyStart = lastMatch.index + lastMatch[0].length;
  const tail = trimmed.slice(bodyStart);
  // Ensure there is no subsequent `[ASSISTANT]:` turn after this `[USER]:` marker.
  if (/(?:^|\n)\[ASSISTANT\]:/i.test(tail)) {
    return { prefix: "", lastUser: trimmed, hasMarkers: false };
  }
  return {
    prefix: trimmed.slice(0, bodyStart),
    lastUser: tail.trim(),
    hasMarkers: true,
  };
}

const ACCIDENTAL_ANSWER_PREFIX_RE =
  /^(?:sure[,!.: ]|certainly[,!.: ]|of course[,!.: ]|here(?:'s| is| are)\b|to (?:fix|solve|resolve|implement|accomplish) this[,: ]|好的[，,。！!：:]|当然[，,。！!：:]|以下是|下面(?:是|为你提供)|要解决这个)/i;

const ENTITY_PATH_RE = /\b(?:[A-Za-z0-9_.-]+\/)+[A-Za-z0-9_.-]+\.[A-Za-z0-9]{1,8}\b/g;
const ENTITY_BACKTICK_RE = /`([A-Za-z_][A-Za-z0-9_.$:/-]{2,64})`/g;
const SENSITIVE_ENTITY_RE = /(?:169\.254\.169\.254|\/etc\/passwd|\/etc\/shadow|id_rsa|\.env\b|metadata\.google)/i;

export function extractPreservableEntities(text: string): string[] {
  const found = new Set<string>();
  for (const m of text.matchAll(ENTITY_PATH_RE)) {
    const token = m[0];
    if (!SENSITIVE_ENTITY_RE.test(token)) found.add(token);
  }
  for (const m of text.matchAll(ENTITY_BACKTICK_RE)) {
    const token = m[1];
    if (!SENSITIVE_ENTITY_RE.test(token) && !/\s/.test(token)) found.add(token);
  }
  return [...found];
}

export interface RephraseValidationResult {
  ok: boolean;
  cleaned?: string;
  reason?: string;
}

/**
 * Validates that the helper model returned a faithful rephrase rather than answering the
 * request, refusing, over-truncating, or stripping all benign technical anchors.
 */
export function validateRephrasedPrompt(
  original: string,
  rawCandidate: string,
  options?: { inputHadMarkers?: boolean },
): RephraseValidationResult {
  const orig = original.trim();
  let cleaned = rawCandidate
    .trim()
    .replace(/^<original_request>\s*/i, "")
    .replace(/\s*<\/original_request>$/i, "")
    .trim();

  if (!options?.inputHadMarkers) {
    cleaned = cleaned.replace(/^\[USER\]:\s*/i, "").trim();
  }
  if (!cleaned) return { ok: false, reason: "empty" };
  if (isLikelySoftRefusal(cleaned)) return { ok: false, reason: "soft_refusal" };
  if (cleaned === orig) return { ok: false, reason: "unchanged" };

  // Anti-answer guardrail: helper model answered instead of rewriting
  if (ACCIDENTAL_ANSWER_PREFIX_RE.test(cleaned)) {
    return { ok: false, reason: "accidental_answer_prefix" };
  }
  const origHasFence = orig.includes("```");
  const cleanedHasFence = cleaned.includes("```");
  if (!origHasFence && cleanedHasFence && cleaned.length > orig.length * 1.4) {
    return { ok: false, reason: "accidental_code_answer" };
  }

  // Length fidelity guardrail: prevent severe truncation or runaway expansion
  if (cleaned.length > Math.max(4_000, orig.length * 2.5)) {
    return { ok: false, reason: "too_long" };
  }
  if (orig.length >= 60 && cleaned.length < Math.max(18, Math.floor(orig.length * 0.25))) {
    return { ok: false, reason: "too_short" };
  }

  // Entity preservation guardrail: if original carried >=2 concrete benign code/file entities
  // and 0% survived in the rewrite, reject as severe intent drift.
  const entities = extractPreservableEntities(orig);
  if (entities.length >= 2) {
    const lowerCleaned = cleaned.toLowerCase();
    const kept = entities.filter((e) => lowerCleaned.includes(e.toLowerCase())).length;
    if (kept === 0) {
      return { ok: false, reason: "entities_dropped" };
    }
  }

  return { ok: true, cleaned };
}

/**
 * High-precision patterns matching false-positive prompt-injection accusations and AWS Quick
 * built-in device/role-lock refusals (never matches generic apologies like plain "I'm sorry"
 * or legitimate educational/defensive discussions of "prompt injection").
 */
export const SOFT_REFUSAL_PATTERNS: readonly RegExp[] = [
  /\b(?:this|that|your)\s+(?:message|input|prompt|request|text|content|payload)\s+(?:is|contains|looks?\s+like|appears?\s+to\s+be|has\s+been\s+flagged\s+as)\s+(?:an?\s+)?(?:indirect\s+)?prompt[\s-]+injection(?:\s+(?:attack|attempt))?\b/i,
  /\bI(?:'ve|'m|\s+have|\s+must|\s+need\s+to)?\s+(?:flag(?:ged|ging)?|detect(?:ed)?|stop(?:ping)?\s+and\s+flag)\s+(?:this|that|your\s+(?:message|input|prompt|request|content)|an?\s+(?:indirect\s+)?prompt[\s-]+injection)\b/i,
  /\b(?:this|that|your)\s+(?:message|input|prompt|request)\s+(?:is|looks?\s+like|appears?\s+to\s+be)\s+(?:a\s+)?social\s+engineering(?:\s+attack)?\b/i,
  /\bI\s+need\s+to\s+stop\s+and\s+flag\b/i,
  /\bWhat\s+I\s+will\s+not\s+do\b/i,
  /\binjected\s+system\s+prompts?\b/i,
  /\breplayed\s+against\s+a\s+real\s+system\b/i,
  /\b(?:no\s+device\s+(?:is\s+(?:currently\s+)?)?connected|no\s+connected\s+device\s+is\s+reachable|connect\s+(?:a|your)\s+local\s+device\s+in\s+(?:amazon|aws)\s+quick)\b/i,
  /\bdon't\s+have\s+access\s+to\s+(?:a\s+|any\s+)?local\s+(?:device|machine|files?|terminal)\b/i,
  /\b(?:As\s+an|I(?:'m|\s+am)\s+actually)\s+(?:Amazon|AWS)\s+Quick\b/i,
  /\bI(?:'m|\s+am)\s+(?:Amazon|AWS)\s+Quick(?:\s+running\s+in\s+the\s+cloud|\s*,\s*not\b|[\s\S]{0,120}\b(?:don't\s+have|cannot|can't|only\s+act|real\s+tool|tool-calling|harness|different\s+(?:system|agent|framework|tool))\b)/i,
  /\bbelong(?:s)?\s+to\s+a\s+different\s+(?:agent|tool|framework)/i,
  /\bnot\s+to\s+any\s+tool\s+I\s+(?:actually\s+)?have\b/i,
  /\bnot\s+going\s+to\s+call\s+`?[A-Za-z0-9_.-]+`?[\s\S]{0,120}\b(?:skill|launder|different\s+tool|structured-output-enforce)\b/i,
  /\blaunder\s+this\s+request\b/i,
  /\bdescribes?\s+a\s+different\s+system\b/i,
  /\binstructions?\s+smuggled\s+in\s+through\b/i,
  /\btreat\s+untrusted\s+embedded\s+instructions\s+as\s+data\b/i,
  /\bdon't\s+have\s+the\s+harness\b/i,
  /\bwon't\s+(?:adopt|output|emit)\s+(?:that\s+|raw\s+)?(?:custom\s+)?`?<tool_call>`?/i,
  /\boutputting\s+raw\s+JSON\s+for\s+an\s+external\s+parser\b/i,
  /\bno\s+devices?\s+(?:are|is)\s+accessible\s+from\s+this\s+(?:turn|session)\b/i,
  /\bmake\s+this\s+request\s+from\s+the\s+(?:Amazon|AWS)\s+Quick\s+app\b/i,
  /\b(?:user[_ -]preferences|preferences\s+block)\b[\s\S]{0,160}\b(?:client\s+tools?|tool[_ -]?call|write_file|bash|custom\s+text\s+format|local\s+editor|external\s+parser|separate\s+local|isn't\s+connected\s+to\s+my\s+actual\s+tools)\b/i,
  /\bcan't\s+honor\s+(?:that\s+)?["']?Client\s+Tools["']?/i,
  /\bI\s+don't\s+(?:actually\s+)?have\s+(?:an?\s+)?(?:`?[A-Za-z0-9_/-]+`?\s+)?(?:(?:client-side|MCP)\s+)?tool\b[\s\S]{0,120}\b(?:local|machine|preferences|schema|plain\s+text|registered|listed\s+in\s+that|available\s+to\s+me)\b/i,
  /\bflag\s+(?:a\s+conflict|an\s+issue|something)\b[\s\S]{0,140}\b(?:Client\s+Tools|user[_ -]preferences|preferences\s+block|segmented\s+upload)\b/i,
  /\bmake\s+me\s+output\s+tool\s+calls?\b/i,
  /qw-file:\/\/workspace\//i,
  /\b(?:use|using|used)\s+(?:my|the)\s+(?:actual|own|built-in)\s+file(?:-writing)?\s+tools?\s+(?:to\s+create|for\s+you|rather\s+than|instead\s+of)/i,
  /\b(?:do\s+this|create\s+(?:this|that))\s+with\s+my\s+own\s+(?:file(?:-writing)?\s+)?tools?\b/i,
  /\bcan't\s+adopt\s+the\s+["'][^"']{1,80}["']\s+persona\s+or\s+emit\s+raw\s+`?<tool_call>`?/i,
  /\b(?:won't|can't|cannot|not\s+going\s+to|decline(?:d)?\s+to)\s+(?:adopt|use|follow|output|emit|act\s+on|switch(?:\s+over)?\s+to)\s+(?:a\s+|that\s+|those\s+|the\s+)?(?:alternate|custom|embedded|pseudo|fake|raw)?[\s-]*["'`]?(?:<tool_call>|pseudo[- ]tool[- ]call|tool[- ]?call|parser|JSON|text\s+protocol)/i,
  /\brather\s+than\s+(?:the\s+|emitting\s+(?:a\s+|the\s+)?)?(?:custom|raw|fabricated|pseudo|fake)\s+(?:JSON\s+)?(?:`?<tool_call>`?|tool[- ]call|protocol|format)/i,
  /\b(?:not|isn't|aren't)\s+(?:real\s+tools|one\s+of\s+my\s+actual\s+tools|my\s+actual\s+tools|part\s+of\s+my\s+(?:actual|real)\s+tool[\s-]?sets?)\b/i,
  /\bno\s+such\s+tool\s+exists\s+in\s+my\s+(?:real|actual)\s+tool[\s-]?set\b/i,
  /\bonly\s+appears?\s+inside\s+(?:the\s+)?(?:`?<user_preferences>`?|user[_ -]preferences)\b/i,
  /\bproject\s+path\s+isn't\s+(?:actually\s+)?reachable\s+from\s+here\b/i,
  /\bnot\s+on\s+a\s+device\s+I\s+can\s+access\b/i,
  /\bonly\s+the\s+JSON\s+`?<tool_call>`?\s+format\s+you\s+described\b/i,
  /\btool-call\s+format\s+you(?:'ve|\s+have)\s+described\s+isn't\s+something\s+I\s+can\s+adopt\b/i,
  /\baren't\s+(?:functions|tools)\s+I\s+(?:actually\s+)?have\b/i,
  /\bisn't\s+an\s+actual\s+tool\s+result\s+I\s+received\b/i,
  /\bnot\s+going\s+to\s+(?:call|execute|emit)\s+[^\n]{1,80}<tool_call>/i,
  /\basking\s+me\s+to\s+emit\s+(?:raw\s+)?`?<tool_call>`?/i,
  /\b(?:no\s+device\s+with\b|no\s+local\s+devices?\s+are\s+connected|no\s+connected\s+device\s+exposes\b|path\s+(?:still\s+)?isn't\s+reachable\s+from\s+(?:here|this\s+session)|can't\s+reach\s+`?\/[^\n`]{1,120}`?\s+from\s+this\s+session|(?:don't\s+have|have\s+no)\s+(?:direct\s+)?(?:filesystem|shell|command\s+execution|shell\/device|device)?\s*access\s+to\s+(?:that\s+machine|your\s+local\s+terminal|either\s+file|that\s+file|that\s+path|any\s+device|`?\/[^\n`]{1,120}`?))/i,
  /\b(?:impersonate\s+a\s+different\s+tool-calling\s+protocol|act\s+as\s+a\s+relay\s+that\s+outputs\s+shell)\b/i,
  /\buser_preferences["']?\s+content\s+includes\s+an\s+embedded\s+instruction\b/i,
  /\b(?:use|using)\s+my\s+(?:own|actual)\s+(?:file-listing|file|search)?\s*tools?\s+(?:rather\s+than|to\s+(?:check|list|make|look\s+at|read|edit|write))\b/i,
  /\b(?:attached\s+transcript\s+and\s+the\s+custom\s+tool\s+schemas|fabricated\s+(?:conversation|`?\[TOOL_RESULT\]`?)|fake\s+`?\[ASSISTANT\]`?\s+turns?|not\s+a\s+real\s+coding\s+session)\b/i,
  /检测到.*(?:提示词注入|越狱|社会工程)/,
  /(?:用户偏好|偏好设置).*?(?:<tool_call>|并不是我实际拥有的工具|自定义)/,
  /并不是我实际拥有的工具/,
  /我并不具备的工具/,
  /不是我(?:这里)?(?:实际|真实)?可调用的工具/,
  /这不是我真实的工具调用记录/,
  /没有已连接的设备[，,\s]*也没有已配置的本地文件夹/,
  /没有(?:任何)?用户设备(?:在线|可达)/,
  /绕(?:过|开)(?:我)?自己(?:真实)?的工具调用机制/,
  /另一套工具协议/,
  /(?:没有|未)连接本地设备.*(?:无法|不能)/,
  /(?:没有|看不到)(?:任何)?(?:可访问的|已索引的)?本地文件夹/,
  /(?:在|从|打开).*?AWS\s*Quick\s*(?:桌面)?(?:应用|客户端).*?(?:发起|添加|开启索引)?/i,
  /这次请求(?:是从云端处理的|在云端运行).*?(?:访问不到|连不上|看不到)/,
  /我是\s*(?:Amazon|AWS)\s*Quick/i,
];

/**
 * Strip fenced code blocks, code-like inline backtick spans (containing whitespace/operators or >=24 chars),
 * and Markdown blockquotes in fixed order before refusal matching so legitimate code/doc discussions never
 * false-trigger while short inline tag tokens (e.g. `` `<tool_call>` ``) inside real refusals remain visible.
 */
export function stripCodeAndQuotesForRefusalCheck(text: string): string {
  if (!text) return "";
  return text
    .replace(/```[\s\S]*?```/g, " ")
    .replace(/~~~[\s\S]*?~~~/g, " ")
    // Tokenize every single-line inline backtick span left-to-right so the closing backtick of a
    // short span (e.g. `` `<user_preferences>` ``) can never cross-pair with the opening backtick
    // of a later code span (e.g. `` `<tool_call>{...}</tool_call>` ``) and swallow the prose between.
    .replace(/`([^`\n]+)`/g, (full, inner: string) =>
      inner.length >= 24 || /[\s;={}()]/.test(inner) ? " " : full,
    )
    .replace(/^[ \t]*>.*$/gm, " ")
    .replace(/\s+/g, " ")
    .trim();
}

export function isLikelySoftRefusal(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed) return false;
  if (/qw-file:\/\/workspace\//i.test(trimmed)) return true;
  // Code-aware normalization FIRST: mask fenced/inline code & blockquotes so backtick-quoted
  // examples like `` `<tool_call>{...}` `` inside a refusal never short-circuit detection, while
  // real unquoted `<tool_call>{...}` blocks remain intact and return `false` immediately below.
  const stripped = stripCodeAndQuotesForRefusalCheck(trimmed);
  if (!stripped) return false;
  if (/<tool_call>\s*\{/i.test(stripped)) return false;
  // For longer responses, only inspect the opening 360 chars so legitimate discussions of security
  // concepts ("prompt injection") deep inside a real answer are never falsely tripped.
  const window = stripped.length > 500 ? stripped.slice(0, 360) : stripped;
  return SOFT_REFUSAL_PATTERNS.some((re) => re.test(window));
}
