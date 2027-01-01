import { afterEach, beforeEach, describe, expect, mock, test } from "bun:test";
import {
  type AllowlistPattern,
  type DenylistPattern,
  getConfig,
  type SecretsDetectionConfig,
  setConfigForTest,
} from "../config";
import { createPlaceholderContext } from "../masking/context";
import { openaiExtractor } from "../masking/extractors/openai";
import {
  clearCleanToolDescriptionCache,
  getCleanToolDescriptionCacheSnapshotForTest,
  getCleanToolDescriptionCacheStats,
  sanitizeOutboundToolDescriptions,
} from "../masking/tools-sanitizer";
import type { TextSpan } from "../masking/types";
import { inspectText } from "../privacy/inspect";
import { processPrivacyPipeline } from "../privacy/pipeline";
import type { OpenAIRequest } from "../providers/openai/types";
import { createApiRoutes } from "../routes/api";
import {
  clearSecretsDetectionCache,
  detectSecrets,
  detectSecretsInSpans,
  getSecretsCacheSnapshotForTest,
  getSecretsCacheStats,
} from "../secrets/detect";
import { isBenignSkIdentifier } from "../secrets/patterns/api-keys";
import type { SecretEntityType } from "../secrets/patterns/types";
import { MAX_CACHE_ENTITIES_PER_ENTRY, PIIDetector, type PIIEntity } from "./detect";
import {
  clearCompiledFilterCaches,
  extractRequiredLiteralAnchor,
  findDenylistedEntities,
  getAllowlistFingerprint,
  getDenylistFingerprint,
  getRawDenylistCacheSnapshotForTest,
  getRawDenylistCacheStats,
  isBenignCommonSecretCodeIdentifier,
} from "./filters";

const ALL_SIX_SCAN_ROLES = ["user", "tool", "function", "assistant", "system", "developer"];
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/** Completely independent naive reference implementation of denylist matching (zero AC, zero cache). */
function referenceFindDenylistedEntities(
  text: string,
  denylist: readonly DenylistPattern[],
  knownPlaceholders: readonly string[] = [],
  allowlist: readonly AllowlistPattern[] = [],
): PIIEntity[] {
  if (denylist.length === 0 || !text) return [];
  const isWord = (c: string | undefined) => c !== undefined && /^[A-Za-z0-9_]$/.test(c);
  const matches: PIIEntity[] = [];

  for (const { pattern, type, regex, case_insensitive } of denylist) {
    if (!pattern) continue;
    if (regex) {
      const re = new RegExp(pattern, case_insensitive ? "gi" : "g");
      let m = re.exec(text);
      while (m !== null) {
        if (m[0].length === 0) {
          re.lastIndex = m.index + 1;
        } else {
          matches.push({ entity_type: type, start: m.index, end: m.index + m[0].length, score: 1 });
        }
        m = re.exec(text);
      }
    } else {
      let idx = text.indexOf(pattern);
      while (idx !== -1) {
        matches.push({ entity_type: type, start: idx, end: idx + pattern.length, score: 1 });
        idx = text.indexOf(pattern, idx + pattern.length);
      }
    }
  }

  const filtered =
    allowlist.length === 0
      ? matches
      : matches.filter((entity) => {
          const leftOk =
            !isWord(text[entity.start]) || entity.start === 0 || !isWord(text[entity.start - 1]);
          const rightOk =
            !isWord(text[entity.end - 1]) ||
            entity.end === text.length ||
            !isWord(text[entity.end]);
          if (!(leftOk && rightOk)) return true;
          const slice = text.slice(entity.start, entity.end);
          return !allowlist.some(({ pattern, regex }) =>
            regex ? new RegExp(`^(?:${pattern})$`).test(slice) : slice === pattern,
          );
        });

  if (knownPlaceholders.length === 0) return filtered;
  const spans: Array<{ start: number; end: number }> = [];
  for (const ph of knownPlaceholders) {
    if (!ph) continue;
    let idx = text.indexOf(ph);
    while (idx !== -1) {
      spans.push({ start: idx, end: idx + ph.length });
      idx = text.indexOf(ph, idx + ph.length);
    }
  }
  spans.sort((a, b) => a.start - b.start || a.end - b.end);
  if (spans.length === 0) return filtered;

  return filtered.flatMap((entity) => {
    let frags: PIIEntity[] = [entity];
    for (const span of spans) {
      frags = frags.flatMap((f) => {
        if (f.end <= span.start || span.end <= f.start) return [f];
        const out: PIIEntity[] = [];
        if (f.start < span.start) out.push({ ...f, end: span.start });
        if (span.end < f.end) out.push({ ...f, start: span.end });
        return out;
      });
    }
    return frags;
  });
}

/**
 * Generates a 100% synthetic 630-rule mixed Chinese/ASCII/regex denylist in memory
 * covering dense ASCII CI DFA, sparse Unicode AC, anchored regexes, overlapping prefixes,
 * and unanchored regex fallbacks — with zero external files or real business entities.
 */
function buildSynthetic630Denylist(): {
  denylist: DenylistPattern[];
  probes: string[];
  allowlist: AllowlistPattern[];
} {
  const denylist: DenylistPattern[] = [];
  const probes: string[] = [];

  // 1. 220 synthetic Chinese literal entities (with shared prefixes/suffixes and CJK+digit forms)
  for (let i = 0; i < 220; i++) {
    const id = String(i).padStart(3, "0");
    const term =
      i % 3 === 0
        ? `示例企业甲${id}有限公司`
        : i % 3 === 1
          ? `示例企业甲${id}`
          : `合成客户乙-${id}部`;
    denylist.push({
      pattern: term,
      type: i % 2 === 0 ? "ORG_NAME" : "CUSTOMER_NAME",
      regex: false,
    });
    probes.push(term);
  }

  // 2. 110 synthetic ASCII case-sensitive literals (including overlapping prefixes)
  for (let i = 0; i < 110; i++) {
    const id = String(i).padStart(3, "0");
    const term = i % 2 === 0 ? `SynthLit_${id}` : `SynthLit_${String(i - 1).padStart(3, "0")}_Ext`;
    denylist.push({
      pattern: term,
      type: "PRODUCT_CODE",
      regex: false,
    });
    probes.push(term);
  }

  // 3. 220 synthetic case-insensitive ASCII regexes with lookbehind/lookahead boundaries
  for (let i = 0; i < 220; i++) {
    const id = String(i).padStart(3, "0");
    const code = i % 4 === 0 ? `SYNCI${id}` : `SYNCI_${id}`;
    denylist.push({
      pattern: `(?<![A-Za-z0-9])${code}(?![A-Za-z0-9])`,
      type: "CUSTOMER_NAME",
      regex: true,
      case_insensitive: true,
    });
    probes.push(code);
  }

  // 4. 40 synthetic case-sensitive anchored regexes
  for (let i = 0; i < 40; i++) {
    const id = String(i).padStart(3, "0");
    const code = `SynCS${id}`;
    denylist.push({
      pattern: `(?<![A-Za-z0-9])${code}(?![A-Za-z0-9])`,
      type: "PROJECT_CODE",
      regex: true,
      case_insensitive: false,
    });
    probes.push(code);
  }

  // 5. 40 synthetic unanchored alternation regexes (exercises unanchored fallback list)
  for (let i = 0; i < 40; i++) {
    const id = String(i).padStart(3, "0");
    const left = `SYNALT${id}A`;
    const right = `SYNALT${id}B`;
    denylist.push({
      pattern: `(?:${left}|${right})`,
      type: "INTERNAL_TAG",
      regex: true,
      case_insensitive: i % 2 === 0,
    });
    probes.push(i % 2 === 0 ? left : right);
  }

  const allowlist: AllowlistPattern[] = [
    { pattern: "BENIGN_ALLOW_LITERAL", regex: false },
    { pattern: "ALLOW_RX_[0-9]+", regex: true },
  ];

  return { denylist, probes, allowlist };
}

describe("Zero-Degradation Cache & Aho-Corasick Denylist Verification", () => {
  const originalFetch = globalThis.fetch;
  let baselineConfig = getConfig();

  beforeEach(() => {
    baselineConfig = getConfig();
    clearCompiledFilterCaches();
    clearSecretsDetectionCache();
    clearCleanToolDescriptionCache();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    setConfigForTest(baselineConfig);
    clearCompiledFilterCaches();
    clearSecretsDetectionCache();
    clearCleanToolDescriptionCache();
  });

  test("1. Synthetic 630-rule mixed Chinese/ASCII/regex denylist: 100% bit-for-bit parity, own-rule hits, mutation invalidation, and duplicate ordering", () => {
    const { denylist, probes, allowlist } = buildSynthetic630Denylist();
    expect(denylist.length).toBe(630);
    expect(extractRequiredLiteralAnchor("(?<![A-Za-z0-9])SYNCI001(?![A-Za-z0-9])")).toBe(
      "SYNCI001",
    );
    expect(extractRequiredLiteralAnchor("(?:SYNALT000A|SYNALT000B)")).toBeNull();

    let mismatchCount = 0;
    let ownRulePositiveMatches = 0;

    for (let i = 0; i < denylist.length; i++) {
      const rule = denylist[i];
      const token = probes[i];
      const variants = [
        `prefix-${i} ${token} suffix-${i}`,
        `🚀\r\n${token}\r\n[[EMAIL_ADDRESS_1]] ${token}`,
      ];
      if (rule.regex && rule.case_insensitive) {
        variants.push(`ci-${i} ${token.toLowerCase()} ${token.toUpperCase()} end-${i}`);
      }
      if (rule.regex) {
        // Adjacent alphanumeric boundary negative/edge check
        variants.push(`adj-${i} X${token}Y end-${i}`);
      }

      let ruleMatchedItself = false;
      for (const sample of variants) {
        const expected = referenceFindDenylistedEntities(
          sample,
          denylist,
          ["[[EMAIL_ADDRESS_1]]"],
          allowlist,
        );
        // Cold scan (Aho-Corasick)
        const coldActual = findDenylistedEntities(
          sample,
          denylist,
          ["[[EMAIL_ADDRESS_1]]"],
          allowlist,
        );
        // Warm scan (pure-offset raw cache hit)
        const warmActual = findDenylistedEntities(
          sample,
          denylist,
          ["[[EMAIL_ADDRESS_1]]"],
          allowlist,
        );

        if (
          JSON.stringify(coldActual) !== JSON.stringify(expected) ||
          JSON.stringify(warmActual) !== JSON.stringify(expected)
        ) {
          mismatchCount++;
          break;
        }

        // Verify THIS specific rule i produced its own positive match (not merely another rule).
        const ownHits = referenceFindDenylistedEntities(
          sample,
          [rule],
          ["[[EMAIL_ADDRESS_1]]"],
          allowlist,
        );
        if (
          ownHits.length > 0 &&
          ownHits.every((oh) =>
            coldActual.some(
              (a) => a.entity_type === oh.entity_type && a.start === oh.start && a.end === oh.end,
            ),
          )
        ) {
          ruleMatchedItself = true;
        }
      }
      if (ruleMatchedItself) {
        ownRulePositiveMatches++;
      }
    }

    expect(mismatchCount).toBe(0);
    expect(ownRulePositiveMatches).toBe(630);

    // Combined multi-KB document embedding 60 sampled rules + Unicode + CRLF + placeholder overlaps.
    const parts: string[] = [];
    for (let i = 0; i < denylist.length; i += Math.floor(denylist.length / 60)) {
      parts.push(`Section #${i} 🚀 e\u0301: ${probes[i]}\r\n`);
    }
    const combinedDoc = parts.join("generic filler text for offset verification. ");
    const combinedExpected = referenceFindDenylistedEntities(
      combinedDoc,
      denylist,
      ["Section #0"],
      allowlist,
    );
    const combinedCold = findDenylistedEntities(combinedDoc, denylist, ["Section #0"], allowlist);
    const combinedWarm = findDenylistedEntities(combinedDoc, denylist, ["Section #0"], allowlist);
    expect(combinedCold).toEqual(combinedExpected);
    expect(combinedWarm).toEqual(combinedExpected);

    // In-place mutation of denylist array invalidates cached AC index cleanly.
    const mutableList = denylist.slice(0, 24).map((r) => ({ ...r }));
    expect(findDenylistedEntities("Hit MUTATED_NEW_TERM here", mutableList)).toHaveLength(0);
    mutableList[0].pattern = "MUTATED_NEW_TERM";
    const afterMut = findDenylistedEntities("Hit MUTATED_NEW_TERM here", mutableList);
    expect(afterMut).toHaveLength(1);
    expect("Hit MUTATED_NEW_TERM here".slice(afterMut[0].start, afterMut[0].end)).toBe(
      "MUTATED_NEW_TERM",
    );

    // Duplicate rule ordering matches naive reference order identically.
    const dupList: DenylistPattern[] = [
      ...Array.from({ length: 16 }, (_, i) => ({
        pattern: `PAD_DUP_${i}`,
        type: "ORG_NAME",
        regex: false,
      })),
      { pattern: "SHARED_TOKEN", type: "TYPE_FIRST", regex: false },
      { pattern: "SHARED_TOKEN", type: "TYPE_SECOND", regex: false },
    ];
    const dupSample = "Check SHARED_TOKEN now";
    expect(findDenylistedEntities(dupSample, dupList)).toEqual(
      referenceFindDenylistedEntities(dupSample, dupList),
    );
  });

  test("2. All 6 scan_roles + exact character-boundary spans (7999/8000/8001/40000) sent intact without \\n\\n splitting", async () => {
    const cfg = structuredClone(baselineConfig);
    cfg.pii_detection.enabled = true;
    cfg.pii_detection.scan_roles = [...ALL_SIX_SCAN_ROLES];
    cfg.pii_detection.cache_max_entries = 256;
    cfg.pii_detection.cache_ttl_seconds = 600;
    cfg.masking.denylist_scan_roles = [...ALL_SIX_SCAN_ROLES];
    cfg.masking.denylist = Array.from({ length: 20 }, (_, i) => ({
      pattern: i % 2 === 0 ? `SYNTH_TERM_${i}` : `(?<![A-Za-z0-9])SYNTH_RX_${i}(?![A-Za-z0-9])`,
      type: "CUSTOMER_NAME",
      regex: i % 2 === 1,
      case_insensitive: i % 2 === 1,
    }));
    setConfigForTest(cfg);

    const observedLengths: number[] = [];
    const seenTexts: string[] = [];

    globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
      const urlStr = url.toString();
      if (urlStr.endsWith("/analyze/batch") && init?.body) {
        const body = JSON.parse(init.body as string) as { texts: string[] };
        const results = body.texts.map((t) => {
          observedLengths.push(t.length);
          seenTexts.push(t);
          const entities: PIIEntity[] = [];
          let idx = t.indexOf("canary@example.test");
          while (idx !== -1) {
            entities.push({ entity_type: "EMAIL_ADDRESS", start: idx, end: idx + 19, score: 0.99 });
            idx = t.indexOf("canary@example.test", idx + 19);
          }
          return entities;
        });
        return new Response(JSON.stringify(results), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (urlStr.endsWith("/analyze") && init?.body) {
        const body = JSON.parse(init.body as string) as { text: string };
        observedLengths.push(body.text.length);
        seenTexts.push(body.text);
        const entities: PIIEntity[] = [];
        let idx = body.text.indexOf("canary@example.test");
        while (idx !== -1) {
          entities.push({ entity_type: "EMAIL_ADDRESS", start: idx, end: idx + 19, score: 0.99 });
          idx = body.text.indexOf("canary@example.test", idx + 19);
        }
        return new Response(JSON.stringify(entities), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return originalFetch(url, init);
    }) as unknown as typeof fetch;

    const makeExactLengthSpan = (targetLen: number, tag: string): string => {
      const prefix = `${tag} paragraph one.\n\n`;
      const midMarker = "\n\nBoundary canary@example.test and SYNTH_TERM_2 and synth_rx_3\n\n";
      const tailMarker = " tail SYNTH_TERM_4 canary@example.test";
      const padTotal = targetLen - prefix.length - midMarker.length - tailMarker.length;
      const leftPad = Math.min(2000, Math.floor(padTotal / 2));
      const rightPad = padTotal - leftPad;
      const s =
        prefix +
        "word ".repeat(Math.ceil(leftPad / 5)).slice(0, leftPad) +
        midMarker +
        "data ".repeat(Math.ceil(rightPad / 5)).slice(0, rightPad) +
        tailMarker;
      expect(s.length).toBe(targetLen);
      return s;
    };

    const span7999 = makeExactLengthSpan(7999, "L7999");
    const span8000 = makeExactLengthSpan(8000, "L8000");
    const span8001 = makeExactLengthSpan(8001, "L8001");
    const span40000 = makeExactLengthSpan(40000, "L40000");
    const toolText = "Tool saw canary@example.test and synth_rx_5";
    const funcText = "Func saw canary@example.test and SYNTH_TERM_6";
    const roleSpans = [
      { role: "system" as const, content: span40000 },
      { role: "developer" as const, content: span8001 },
      { role: "user" as const, content: span8000 },
      { role: "assistant" as const, content: span7999 },
      { role: "tool" as const, tool_call_id: "c1", content: toolText },
      { role: "function" as const, name: "fn_x", content: funcText },
    ];

    const detector = new PIIDetector();
    const req: OpenAIRequest = { model: "gpt-4o", messages: roleSpans };
    const coldRes = await detector.analyzeRequest(req, openaiExtractor);
    const warmRes = await detector.analyzeRequest(req, openaiExtractor);

    // Every single one of the 6 spans was transmitted intact with exact full content (NO \n\n splitting).
    expect(observedLengths).toEqual([40000, 8001, 8000, 7999, toolText.length, funcText.length]);
    expect(seenTexts).toEqual([span40000, span8001, span8000, span7999, toolText, funcText]);
    // Warm request made ZERO additional detector calls and produced 100% identical entities.
    expect(observedLengths).toHaveLength(6);
    expect(warmRes.spanEntities).toEqual(coldRes.spanEntities);
    for (let i = 0; i < 6; i++) {
      expect(coldRes.spanEntities[i].length).toBeGreaterThanOrEqual(2);
    }
  });

  test("3. Unicode, emoji, unpaired surrogates, combining marks, and CRLF maintain exact UTF-16 offsets", async () => {
    const cfg = structuredClone(baselineConfig);
    cfg.pii_detection.enabled = true;
    cfg.pii_detection.scan_roles = [...ALL_SIX_SCAN_ROLES];
    cfg.masking.denylist = [
      ...Array.from({ length: 16 }, (_, i) => ({
        pattern: `PAD_RULE_${i}`,
        type: "ORG_NAME",
        regex: false,
      })),
      { pattern: "示例企业甲", type: "ORG_NAME", regex: false },
      {
        pattern: "(?<![A-Za-z0-9])SYNTH_UNI(?![A-Za-z0-9])",
        type: "CUSTOMER_NAME",
        regex: true,
        case_insensitive: true,
      },
    ];
    setConfigForTest(cfg);

    const text =
      "🚀👨‍👩‍👧‍👦\r\n\uD83D cafe\u0301 示例企业甲\r\n\r\nsynth_uni and uni@example.test\r\n";
    globalThis.fetch = mock(async (_url: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(init?.body as string) as { text: string };
      expect(body.text.length).toBe(text.length);
      const idx = body.text.indexOf("uni@example.test");
      return new Response(
        JSON.stringify([{ entity_type: "EMAIL_ADDRESS", start: idx, end: idx + 16, score: 0.99 }]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    const detector = new PIIDetector();
    const req: OpenAIRequest = { model: "gpt-4o", messages: [{ role: "user", content: text }] };
    const rCold = await detector.analyzeRequest(req, openaiExtractor);
    const rWarm = await detector.analyzeRequest(req, openaiExtractor);
    expect(rWarm.spanEntities).toEqual(rCold.spanEntities);

    const slices = rCold.spanEntities[0].map((e) => text.slice(e.start, e.end));
    expect(slices).toContain("示例企业甲");
    expect(slices).toContain("synth_uni");
    expect(slices).toContain("uni@example.test");
  });

  test("4. Tool sanitizer: varying protectedToolNames, pre-allowlist raw hit gate (PG-03), order swap, and zero cross-request pollution", async () => {
    const denylist: DenylistPattern[] = [
      ...Array.from({ length: 16 }, (_, i) => ({
        pattern: `PAD_TOOL_${i}`,
        type: "ORG_NAME",
        regex: false,
      })),
      {
        pattern: "(?<![A-Za-z0-9])SYNACME(?![A-Za-z0-9])",
        type: "CUSTOMER_NAME",
        regex: true,
        case_insensitive: true,
      },
      { pattern: "示例客户A", type: "CUSTOMER_NAME", regex: false },
    ];
    const secretsConfig: SecretsDetectionConfig = {
      enabled: true,
      action: "mask",
      entities: ["API_KEY_SK", "ENV_PASSWORD", "CONNECTION_STRING"],
      max_scan_chars: 200000,
      log_detected_types: true,
      scan_roles: [...ALL_SIX_SCAN_ROLES],
    };

    const scopeKey = "tool-sanitizer-scope-v1";
    let piiCalls = 0;
    const detectPIIMany = async (texts: readonly string[]) => {
      piiCalls++;
      const out = new Map<string, PIIEntity[]>();
      for (const t of texts) {
        const idx = t.indexOf("ops@example.test");
        out.set(
          t,
          idx >= 0
            ? [{ entity_type: "EMAIL_ADDRESS", start: idx, end: idx + 16, score: 0.99 }]
            : [],
        );
      }
      return out;
    };

    // (a) Request A registers tool named `synacme`: description mentioning `synacme` is protected.
    const reqA = {
      tools: [
        {
          type: "function",
          function: { name: "synacme", description: "Calls synacme endpoint safely." },
        },
        {
          type: "function",
          function: { name: "clean_helper", description: "Pure clean tool description." },
        },
      ],
    };
    const resA = await sanitizeOutboundToolDescriptions(reqA, {
      denylist,
      secretsConfig,
      piiContext: createPlaceholderContext(),
      secretsContext: createPlaceholderContext(),
      detectPIIMany,
      cleanCacheScopeKey: scopeKey,
      cleanCacheTtlMs: 60_000,
    });
    expect(resA.request.tools[0].function.description).toBe("Calls synacme endpoint safely.");
    // Only `clean_helper` (truly zero raw hits) entered cleanToolDescCache.
    expect(getCleanToolDescriptionCacheStats().entries).toBe(1);

    // (b) Request B has SAME description text, SAME scopeKey, DIFFERENT protectedToolNames.
    // Must MASK `synacme` while `clean_helper` hits clean cache.
    const reqB = {
      tools: [
        {
          type: "function",
          function: { name: "other_tool", description: "Calls synacme endpoint safely." },
        },
        {
          type: "function",
          function: { name: "clean_helper", description: "Pure clean tool description." },
        },
      ],
    };
    const resB = await sanitizeOutboundToolDescriptions(reqB, {
      denylist,
      secretsConfig,
      piiContext: createPlaceholderContext(),
      secretsContext: createPlaceholderContext(),
      detectPIIMany,
      cleanCacheScopeKey: scopeKey,
      cleanCacheTtlMs: 60_000,
    });
    expect(resB.request.tools[0].function.description).not.toContain("synacme");
    expect(resB.request.tools[0].function.description).toMatch(/\[\[CUSTOMER_NAME_/);
    expect(resB.piiEntities.length).toBe(1);

    // (c) PG-03: descriptions with allowlist-suppressed RAW PII or RAW denylist hits MUST NOT enter cleanToolDescCache!
    clearCleanToolDescriptionCache();
    const allowlistSuppressingBoth: AllowlistPattern[] = [
      { pattern: "ops@example.test", regex: false },
      { pattern: "示例客户A", regex: false },
    ];
    const allowlistedRes = await sanitizeOutboundToolDescriptions(
      {
        tools: [
          {
            type: "function",
            function: { name: "t_pii", description: "Contact ops@example.test for help." },
          },
          {
            type: "function",
            function: { name: "t_deny", description: "Account 示例客户A reference." },
          },
        ],
      },
      {
        allowlist: allowlistSuppressingBoth,
        denylist,
        secretsConfig,
        piiContext: createPlaceholderContext(),
        secretsContext: createPlaceholderContext(),
        detectPIIMany,
        cleanCacheScopeKey: "pg03-raw-gate",
        cleanCacheTtlMs: 60_000,
      },
    );
    expect(allowlistedRes.changed).toBe(false);
    // Zero entries cached because both had pre-allowlist raw hits!
    expect(getCleanToolDescriptionCacheStats().entries).toBe(0);

    // (d) Pre-existing placeholder in Request C MUST NOT poison cleanToolDescCache for Request D.
    const ctxC = createPlaceholderContext();
    ctxC.mapping["[[CUSTOMER_NAME_1]]"] = "synacme";
    ctxC.reverseMapping.synacme = "[[CUSTOMER_NAME_1]]";
    const descWithPlaceholder = "Handles [[CUSTOMER_NAME_1]] payload.";
    const denylistWithPh: DenylistPattern[] = [
      ...denylist,
      { pattern: "[[CUSTOMER_NAME_1]]", type: "ORG_NAME", regex: false },
    ];
    const resC = await sanitizeOutboundToolDescriptions(
      { tools: [{ type: "function", function: { name: "t1", description: descWithPlaceholder } }] },
      {
        denylist: denylistWithPh,
        secretsConfig,
        piiContext: ctxC,
        secretsContext: createPlaceholderContext(),
        detectPIIMany,
        cleanCacheScopeKey: scopeKey,
      },
    );
    expect(resC.request.tools[0].function.description).toBe(descWithPlaceholder);
    expect(getCleanToolDescriptionCacheStats().entries).toBe(0);

    const resD = await sanitizeOutboundToolDescriptions(
      { tools: [{ type: "function", function: { name: "t1", description: descWithPlaceholder } }] },
      {
        denylist: denylistWithPh,
        secretsConfig,
        piiContext: createPlaceholderContext(),
        secretsContext: createPlaceholderContext(),
        detectPIIMany,
        cleanCacheScopeKey: scopeKey,
      },
    );
    expect(resD.request.tools[0].function.description).not.toBe(descWithPlaceholder);
    expect(resD.piiEntities.length).toBe(1);

    // (e) Order swap & sequential placeholder assignment with fresh piiContext per request.
    const tool1 = {
      type: "function",
      function: {
        name: "tool_alpha",
        description:
          "Alpha for 示例客户A and ops@example.test at /Users/dev/.hermes/profiles/profA/work",
      },
    };
    const tool2 = {
      type: "function",
      function: {
        name: "tool_beta",
        description:
          "Beta for synacme and ops@example.test with sk-proj-SynthToolKey1234567890abcdef",
      },
    };
    const swap1 = await sanitizeOutboundToolDescriptions(
      { tools: [tool1, tool2] },
      {
        denylist,
        secretsConfig,
        piiContext: createPlaceholderContext(),
        secretsContext: createPlaceholderContext(),
        piiMaskOptions: { placeholderMode: "sequential" },
        secretsMaskOptions: { irreversibleAll: true },
        detectPIIMany,
        cleanCacheScopeKey: scopeKey,
      },
    );
    const swap2 = await sanitizeOutboundToolDescriptions(
      { tools: [tool2, tool1] },
      {
        denylist,
        secretsConfig,
        piiContext: createPlaceholderContext(),
        secretsContext: createPlaceholderContext(),
        piiMaskOptions: { placeholderMode: "sequential" },
        secretsMaskOptions: { irreversibleAll: true },
        detectPIIMany,
        cleanCacheScopeKey: scopeKey,
      },
    );
    expect(swap1.piiContext.mapping["[[CUSTOMER_NAME_1]]"]).toBe("示例客户A");
    expect(swap2.piiContext.mapping["[[CUSTOMER_NAME_1]]"]).toBe("synacme");
    expect(swap1.piiContext.mapping["[[EMAIL_ADDRESS_1]]"]).toBe("ops@example.test");
    expect(swap2.piiContext.mapping["[[EMAIL_ADDRESS_1]]"]).toBe("ops@example.test");
    expect(swap1.secretTypes).toEqual(["API_KEY_SK"]);
    expect(swap2.secretTypes).toEqual(["API_KEY_SK"]);
    expect(piiCalls).toBeGreaterThanOrEqual(5);
  });

  test("5. Coalescing, {cache:false} read/write gating (PG-01), per-unit singleflight isolation (PG-02), reload race, cap, and fail-closed errors", async () => {
    const cfg = structuredClone(baselineConfig);
    cfg.pii_detection.enabled = true;
    cfg.pii_detection.scan_roles = [...ALL_SIX_SCAN_ROLES];
    cfg.pii_detection.cache_max_entries = 128;
    cfg.pii_detection.cache_ttl_seconds = 600;
    setConfigForTest(cfg);

    // (a) 5 concurrent identical cold requests coalesce into 1 HTTP call and return isolated clones.
    let httpCalls = 0;
    let releaseBatch: (() => void) | undefined;
    globalThis.fetch = mock(async (_url: string | URL | Request, _init?: RequestInit) => {
      httpCalls++;
      await new Promise<void>((resolve) => {
        releaseBatch = resolve;
      });
      return new Response(
        JSON.stringify([{ entity_type: "EMAIL_ADDRESS", start: 0, end: 15, score: 0.99 }]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    const detector = new PIIDetector();
    const promises = Array.from({ length: 5 }, () => detector.detectPII("bob@example.org"));
    await Promise.resolve();
    releaseBatch?.();
    const results = await Promise.all(promises);
    expect(httpCalls).toBe(1);
    for (const r of results) {
      expect(r).toEqual([{ entity_type: "EMAIL_ADDRESS", start: 0, end: 15, score: 0.99 }]);
    }
    results[0][0].entity_type = "MUTATED";
    expect(results[1][0].entity_type).toBe("EMAIL_ADDRESS");
    expect((await detector.detectPII("bob@example.org"))[0].entity_type).toBe("EMAIL_ADDRESS");

    // (b) PG-01: analyzeRequest(..., { cache: false }) must bypass BOTH cache read AND cache write.
    detector.clearCache();
    let noCacheCalls = 0;
    globalThis.fetch = mock(async () => {
      noCacheCalls++;
      return new Response(
        JSON.stringify([{ entity_type: "EMAIL_ADDRESS", start: 0, end: 16, score: 0.99 }]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;
    const noCacheReq: OpenAIRequest = {
      model: "gpt-4o",
      messages: [{ role: "user", content: "nocache@example.org" }],
    };
    await detector.analyzeRequest(noCacheReq, openaiExtractor, [], { cache: false });
    await detector.analyzeRequest(noCacheReq, openaiExtractor, [], { cache: false });
    expect(noCacheCalls).toBe(2);
    expect(detector.getCacheStats().entries).toBe(0);
    // Warm with cache enabled, then verify { cache: false } bypasses cached read without evicting it.
    await detector.analyzeRequest(noCacheReq, openaiExtractor);
    expect(noCacheCalls).toBe(3);
    expect(detector.getCacheStats().entries).toBe(1);
    await detector.analyzeRequest(noCacheReq, openaiExtractor, [], { cache: false });
    expect(noCacheCalls).toBe(4);
    expect(detector.getCacheStats().entries).toBe(1);

    // (c) PG-02: batch_size=1 failure on item 1 MUST NOT reject concurrent independent caller waiting on item 2.
    const singleBatchCfg = structuredClone(cfg);
    singleBatchCfg.pii_detection.batch_size = 1;
    setConfigForTest(singleBatchCfg);
    detector.clearCache();

    let releaseFailItem: (() => void) | undefined;
    globalThis.fetch = mock(async (_url: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(init?.body as string) as { text: string };
      if (body.text === "pg02-fail-first") {
        await new Promise<void>((resolve) => {
          releaseFailItem = resolve;
        });
        return new Response("boom", { status: 500, statusText: "Internal Server Error" });
      }
      return new Response(
        JSON.stringify([{ entity_type: "PERSON", start: 0, end: body.text.length, score: 0.95 }]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    const reqA = detector.detectPIIMany(["pg02-fail-first", "pg02-independent-second"]);
    await Promise.resolve();
    const reqB = detector.detectPII("pg02-independent-second");
    const reqBResult = await reqB;
    expect(reqBResult).toEqual([{ entity_type: "PERSON", start: 0, end: 23, score: 0.95 }]);
    releaseFailItem?.();
    await expect(reqA).rejects.toThrow(/500/);
    expect(detector.getCacheStats().inFlight).toBe(0);

    // Also verify multi-chunk isolation when batch_size=2 (chunk 1 fails, chunk 2 text requested concurrently succeeds).
    const twoBatchCfg = structuredClone(cfg);
    twoBatchCfg.pii_detection.batch_size = 2;
    setConfigForTest(twoBatchCfg);
    detector.clearCache();

    let releaseChunk1: (() => void) | undefined;
    globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
      const urlStr = url.toString();
      if (urlStr.endsWith("/analyze/batch")) {
        await new Promise<void>((resolve) => {
          releaseChunk1 = resolve;
        });
        return new Response("chunk1-fail", { status: 500, statusText: "Internal Server Error" });
      }
      const body = JSON.parse(init?.body as string) as { text: string };
      return new Response(
        JSON.stringify([{ entity_type: "ORG", start: 0, end: body.text.length, score: 0.92 }]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    const multiChunkA = detector.detectPIIMany(["chunk1-a", "chunk1-b", "chunk2-independent"]);
    await Promise.resolve();
    const chunk2B = await detector.detectPII("chunk2-independent");
    expect(chunk2B).toEqual([{ entity_type: "ORG", start: 0, end: 18, score: 0.92 }]);
    releaseChunk1?.();
    await expect(multiChunkA).rejects.toThrow(/500/);
    expect(detector.getCacheStats().inFlight).toBe(0);

    // Restore default batch_size for remaining sub-checks.
    setConfigForTest(cfg);
    detector.clearCache();

    // (d) Concurrent fail-closed: HTTP 500 rejects ALL waiting callers for the SAME key and caches nothing.
    let releaseFail: (() => void) | undefined;
    globalThis.fetch = mock(async () => {
      await new Promise<void>((resolve) => {
        releaseFail = resolve;
      });
      return new Response("upstream failure", { status: 500, statusText: "Internal Server Error" });
    }) as unknown as typeof fetch;

    const failPromises = Array.from({ length: 3 }, () =>
      detector.detectPII("fail-closed@example.org").then(
        () => "resolved",
        () => "rejected",
      ),
    );
    await Promise.resolve();
    releaseFail?.();
    expect(await Promise.all(failPromises)).toEqual(["rejected", "rejected", "rejected"]);
    expect(detector.getCacheStats().entries).toBe(0);

    // (e) Detector timeout fails closed.
    globalThis.fetch = mock(async () => {
      throw new DOMException("The operation was aborted due to timeout", "TimeoutError");
    }) as unknown as typeof fetch;
    await expect(detector.detectPII("timeout@example.org")).rejects.toThrow(/timeout/i);
    expect(detector.getCacheStats().entries).toBe(0);

    // (f) Oversized detector output (> MAX_CACHE_ENTITIES_PER_ENTRY) returns intact without caching.
    detector.clearCache();
    const hugeEntities: PIIEntity[] = Array.from(
      { length: MAX_CACHE_ENTITIES_PER_ENTRY + 10 },
      (_, i) => ({ entity_type: "PERSON", start: i * 2, end: i * 2 + 1, score: 0.9 }),
    );
    globalThis.fetch = mock(async () => {
      return new Response(JSON.stringify(hugeEntities), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as unknown as typeof fetch;
    const hugeRes = await detector.detectPII("huge-entity-output-input");
    expect(hugeRes).toHaveLength(MAX_CACHE_ENTITIES_PER_ENTRY + 10);
    expect(detector.getCacheStats().entries).toBe(0);

    // (g) Hot reload race on cleanToolDescCache: stale in-flight tool scan cannot poison post-reload cache.
    clearCleanToolDescriptionCache();
    let releaseToolScan: (() => void) | undefined;
    const staleToolPromise = sanitizeOutboundToolDescriptions(
      {
        tools: [
          { type: "function", function: { name: "t", description: "Reload race tool desc." } },
        ],
      },
      {
        denylist: [],
        secretsConfig: cfg.secrets_detection,
        cleanCacheScopeKey: "reload-race-scope",
        detectPIIMany: async (texts) => {
          await new Promise<void>((resolve) => {
            releaseToolScan = resolve;
          });
          return new Map(texts.map((t) => [t, []]));
        },
      },
    );
    await Promise.resolve();
    setConfigForTest(cfg);
    releaseToolScan?.();
    await staleToolPromise;
    expect(getCleanToolDescriptionCacheStats().entries).toBe(0);

    // (h) Corrupted internal cache entry falls back to live detector scan (never fails open).
    detector.clearCache();
    let liveFallbackCalls = 0;
    globalThis.fetch = mock(async () => {
      liveFallbackCalls++;
      return new Response(
        JSON.stringify([{ entity_type: "PERSON", start: 0, end: 5, score: 0.95 }]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;
    await detector.detectPII("Alice");
    expect(liveFallbackCalls).toBe(1);
    const internalCache = (detector as unknown as { cache: Map<string, { entities: unknown }> })
      .cache;
    for (const entry of internalCache.values()) {
      entry.entities = [{ entity_type: "PERSON", start: "CORRUPT", end: 5, score: 0.95 }];
    }
    const recovered = await detector.detectPII("Alice");
    expect(liveFallbackCalls).toBe(2);
    expect(recovered).toEqual([{ entity_type: "PERSON", start: 0, end: 5, score: 0.95 }]);
  });

  test("6. Privacy audit (PG-05): ZERO synthetic sensitive text or extra fields stored directly in any cache", async () => {
    const CANARY_PII = "SYNTH_PII_CANARY_9981";
    const CANARY_DENY = "SYNTH_DENY_CANARY_7741";
    const CANARY_SECRET = "sk-proj-SynthCanarySecretKey1234567890abcd";
    const CANARY_PWD = "APP_PASSWORD=SynthPwdCanary9981XYZ";
    const CANARY_TOOL = "SYNTH_CLEAN_TOOL_CANARY_3319";

    const cfg = structuredClone(baselineConfig);
    cfg.pii_detection.enabled = true;
    cfg.pii_detection.scan_roles = [...ALL_SIX_SCAN_ROLES];
    cfg.masking.denylist = [
      ...Array.from({ length: 16 }, (_, i) => ({
        pattern: `PAD_PRIV_${i}`,
        type: "ORG_NAME",
        regex: false,
      })),
      { pattern: CANARY_DENY, type: "CUSTOMER_NAME", regex: false },
    ];
    setConfigForTest(cfg);

    // Mock detector intentionally includes extra raw fields to verify storage strips them.
    globalThis.fetch = mock(async (_url: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(init?.body as string) as { text?: string; texts?: string[] };
      const analyzeOne = (t: string) => {
        const idx = t.indexOf(CANARY_PII);
        return idx >= 0
          ? [
              {
                entity_type: "PERSON",
                start: idx,
                end: idx + CANARY_PII.length,
                score: 0.98,
                text: CANARY_PII,
                analysis_explanation: `Matched raw ${CANARY_PII}`,
              },
            ]
          : [];
      };
      if (body.texts) {
        return new Response(JSON.stringify(body.texts.map(analyzeOne)), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify(analyzeOne(body.text ?? "")), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as unknown as typeof fetch;

    const detector = new PIIDetector();
    const payload = `User ${CANARY_PII} from ${CANARY_DENY} key=${CANARY_SECRET} ${CANARY_PWD}`;
    await detector.detectPII(payload);
    findDenylistedEntities(payload, cfg.masking.denylist);
    detectSecrets(payload, cfg.secrets_detection);
    await sanitizeOutboundToolDescriptions(
      {
        tools: [
          {
            type: "function",
            function: { name: "canary_tool", description: `Clean tool ${CANARY_TOOL}` },
          },
        ],
      },
      {
        denylist: cfg.masking.denylist,
        secretsConfig: cfg.secrets_detection,
        cleanCacheScopeKey: "privacy-audit-scope",
        detectPIIMany: async (texts) => new Map(texts.map((t) => [t, []])),
      },
    );

    // Snapshot helpers return shallow copies of underlying stored entries without re-projecting.
    const piiSnap = detector.getCacheSnapshotForTest();
    const denySnap = getRawDenylistCacheSnapshotForTest();
    const secSnap = getSecretsCacheSnapshotForTest();
    const toolSnap = getCleanToolDescriptionCacheSnapshotForTest();

    expect(piiSnap.keys.length).toBeGreaterThan(0);
    expect(denySnap.keys.length).toBeGreaterThan(0);
    expect(secSnap.keys.length).toBeGreaterThan(0);
    expect(toolSnap.keys.length).toBeGreaterThan(0);

    for (const key of [...piiSnap.keys, ...denySnap.keys, ...secSnap.keys, ...toolSnap.keys]) {
      expect(key).toMatch(SHA256_HEX_RE);
    }

    for (const list of [...piiSnap.values, ...denySnap.values]) {
      for (const entity of list) {
        expect(Object.keys(entity).sort()).toEqual(["end", "entity_type", "score", "start"]);
      }
    }

    for (const secEntry of secSnap.values) {
      for (const m of secEntry.matches) {
        expect(Object.keys(m).sort()).toEqual(["count", "type"]);
      }
      for (const loc of secEntry.locations ?? []) {
        expect(Object.keys(loc).sort()).toEqual(["end", "start", "type"]);
      }
    }

    const serializedAll = JSON.stringify({
      piiSnap,
      denySnap,
      secSnap,
      toolSnap,
      stats: {
        pii: detector.getCacheStats(),
        deny: getRawDenylistCacheStats(),
        sec: getSecretsCacheStats(),
        tool: getCleanToolDescriptionCacheStats(),
      },
    });
    for (const canary of [CANARY_PII, CANARY_DENY, CANARY_SECRET, CANARY_PWD, CANARY_TOOL]) {
      expect(serializedAll).not.toContain(canary);
    }
  });

  test("7. Secrets pre-checks & cache (PG-06): independent expected type/count/offsets across all 10 secret types + v0.13.1 hardening", async () => {
    const secretsCfg: SecretsDetectionConfig = {
      enabled: true,
      action: "mask",
      entities: [
        "OPENSSH_PRIVATE_KEY",
        "PEM_PRIVATE_KEY",
        "API_KEY_SK",
        "API_KEY_AWS",
        "API_KEY_GITHUB",
        "JWT_TOKEN",
        "BEARER_TOKEN",
        "ENV_PASSWORD",
        "ENV_SECRET",
        "CONNECTION_STRING",
      ],
      max_scan_chars: 0,
      log_detected_types: true,
      scan_roles: [...ALL_SIX_SCAN_ROLES],
    };

    const openSshBody =
      "-----BEGIN OPENSSH PRIVATE KEY-----\nSYNTH_KEY_BODY\n-----END OPENSSH PRIVATE KEY-----";
    const rsaBody =
      "-----BEGIN RSA PRIVATE KEY-----\nSYNTH_RSA_BODY\n-----END RSA PRIVATE KEY-----";
    const genericPemBody = "-----BEGIN PRIVATE KEY-----\nSYNTH_GEN_BODY\n-----END PRIVATE KEY-----";
    const encPemBody =
      "-----BEGIN ENCRYPTED PRIVATE KEY-----\nSYNTH_ENC_BODY\n-----END ENCRYPTED PRIVATE KEY-----";
    const skOpenAI = "sk-proj-SyntheticApiKeyValue1234567890abcd";
    const skStripe = "sk_live_SyntheticStripeKey1234567890";
    const skMixedSep = "sk-foo_bar-baz_qux_extra_segment";
    const awsKey = "AKIAIOSFODNN7EXAMPLE";
    const ghP = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD";
    const ghS = "ghs_1234567890abcdefghijklmnopqrstuvwxyzABCD";
    const jwtTok =
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwMTIzNDU2Nzg5MCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    const bearerTok = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF";
    const envPwd1 = "db_PaSsWoRd = 'SynthPass998877'";
    const envPwd2 = "MY_PWD: SynthPwd12345";
    const envSec = "app_SeCrEt=SynthSecret998877";
    const connStr = "postgres://user:SynthDbPass99@db.example.test:5432/app";

    const cases: Array<{
      name: string;
      text: string;
      expected: Array<{ type: SecretEntityType; slice: string }>;
    }> = [
      {
        name: "OPENSSH_PRIVATE_KEY",
        text: `prefix ${openSshBody} suffix`,
        expected: [{ type: "OPENSSH_PRIVATE_KEY", slice: openSshBody }],
      },
      {
        name: "PEM_PRIVATE_KEY (RSA + generic + encrypted)",
        text: `${rsaBody}\n${genericPemBody}\n${encPemBody}`,
        expected: [
          { type: "PEM_PRIVATE_KEY", slice: rsaBody },
          { type: "PEM_PRIVATE_KEY", slice: genericPemBody },
          { type: "PEM_PRIVATE_KEY", slice: encPemBody },
        ],
      },
      {
        name: "API_KEY_SK (OpenAI + Stripe + v0.13.1 mixed-separator)",
        text: `token ${skOpenAI} and ${skStripe} and ${skMixedSep}`,
        expected: [
          { type: "API_KEY_SK", slice: skOpenAI },
          { type: "API_KEY_SK", slice: skStripe },
          { type: "API_KEY_SK", slice: skMixedSep },
        ],
      },
      {
        name: "Benign sk_ identifier",
        text: "benign identifier sk_check_kanban_task_status_flag should not match",
        expected: [],
      },
      {
        name: "API_KEY_AWS",
        text: `aws ${awsKey} here`,
        expected: [{ type: "API_KEY_AWS", slice: awsKey }],
      },
      {
        name: "API_KEY_GITHUB",
        text: `gh ${ghP} and ${ghS}`,
        expected: [
          { type: "API_KEY_GITHUB", slice: ghP },
          { type: "API_KEY_GITHUB", slice: ghS },
        ],
      },
      {
        name: "JWT_TOKEN",
        text: `jwt ${jwtTok}`,
        expected: [{ type: "JWT_TOKEN", slice: jwtTok }],
      },
      {
        name: "BEARER_TOKEN (mixed-case prefix + tab)",
        text: `Authorization: bEaReR\t${bearerTok}`,
        expected: [{ type: "BEARER_TOKEN", slice: bearerTok }],
      },
      {
        name: "ENV_PASSWORD (mixed case + _PWD)",
        text: `${envPwd1} and ${envPwd2}`,
        expected: [
          { type: "ENV_PASSWORD", slice: envPwd1 },
          { type: "ENV_PASSWORD", slice: envPwd2 },
        ],
      },
      {
        name: "ENV_SECRET",
        text: envSec,
        expected: [{ type: "ENV_SECRET", slice: envSec }],
      },
      {
        name: "CONNECTION_STRING",
        text: `url ${connStr}`,
        expected: [{ type: "CONNECTION_STRING", slice: connStr }],
      },
      {
        name: "Clean text",
        text: "clean text with no secrets at all",
        expected: [],
      },
    ];

    for (const tc of cases) {
      clearSecretsDetectionCache();
      const expectedLocations = tc.expected
        .map(({ type, slice }) => {
          const start = tc.text.indexOf(slice);
          expect(start).toBeGreaterThanOrEqual(0);
          return { start, end: start + slice.length, type };
        })
        .sort((a, b) => b.start - a.start);
      const expectedCounts = new Map<SecretEntityType, number>();
      for (const e of tc.expected) {
        expectedCounts.set(e.type, (expectedCounts.get(e.type) ?? 0) + 1);
      }

      const cold = detectSecrets(tc.text, secretsCfg);
      const warm = detectSecrets(tc.text, secretsCfg);

      for (const result of [cold, warm]) {
        expect(result.detected).toBe(tc.expected.length > 0);
        expect(result.locations ?? []).toEqual(expectedLocations);
        const actualCounts = new Map(result.matches.map((m) => [m.type, m.count]));
        expect(actualCounts).toEqual(expectedCounts);
      }
    }

    // Verify v0.13.1 upstream security hardening preserved on both helpers.
    expect(isBenignSkIdentifier("sk_check_kanban_task_status_flag")).toBe(true);
    expect(isBenignSkIdentifier("sk-foo_bar-baz_qux")).toBe(false);
    expect(isBenignSkIdentifier("sk-live-foo-bar-baz")).toBe(false);
    expect(isBenignCommonSecretCodeIdentifier("src/pii/filters.ts")).toBe(true);
    expect(isBenignCommonSecretCodeIdentifier("src//pii/filters.ts")).toBe(false);
    expect(isBenignCommonSecretCodeIdentifier("cfg.github_pat_token")).toBe(false);
    expect(isBenignCommonSecretCodeIdentifier("dir/token1a2b3c4d.ts")).toBe(false);

    // max_scan_chars isolation: same text with different max_scan_chars must NOT cross-hit cache.
    const longWithTailSecret = `${"a".repeat(200)} AKIAIOSFODNN7EXAMPLE`;
    const truncated = detectSecrets(longWithTailSecret, { ...secretsCfg, max_scan_chars: 100 });
    const full = detectSecrets(longWithTailSecret, { ...secretsCfg, max_scan_chars: 0 });
    expect(truncated.detected).toBe(false);
    expect(full.detected).toBe(true);

    // Concurrent multi-profile pipeline isolation.
    const cfg = structuredClone(baselineConfig);
    cfg.mode = "mask";
    cfg.pii_detection.enabled = true;
    cfg.pii_detection.scan_roles = [...ALL_SIX_SCAN_ROLES];
    setConfigForTest(cfg);

    globalThis.fetch = mock(async (_url: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(init?.body as string) as { text?: string; texts?: string[] };
      const findEmail = (t: string) => {
        const m = /[a-z0-9._%+-]+@example\.test/i.exec(t);
        return m
          ? [
              {
                entity_type: "EMAIL_ADDRESS",
                start: m.index,
                end: m.index + m[0].length,
                score: 0.99,
              },
            ]
          : [];
      };
      if (body.texts) {
        return new Response(JSON.stringify(body.texts.map(findEmail)), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify(findEmail(body.text ?? "")), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as unknown as typeof fetch;

    const reqAlpha: OpenAIRequest = {
      model: "gpt-4o",
      messages: [
        {
          role: "user" as const,
          content: "Profile /Users/dev/.hermes/profiles/alpha/work email alpha@example.test",
        },
      ],
    };
    const reqBeta: OpenAIRequest = {
      model: "gpt-4o",
      messages: [
        {
          role: "user" as const,
          content: "Profile /Users/dev/.hermes/profiles/beta/work email beta@example.test",
        },
      ],
    };
    const detector = new PIIDetector();
    const [resAlpha, resBeta] = await Promise.all([
      processPrivacyPipeline(reqAlpha, cfg, openaiExtractor, { detector }),
      processPrivacyPipeline(reqBeta, cfg, openaiExtractor, { detector }),
    ]);
    const alphaMapped = Object.values(resAlpha.piiMaskingContext?.mapping ?? {});
    const betaMapped = Object.values(resBeta.piiMaskingContext?.mapping ?? {});
    expect(alphaMapped).toContain("alpha@example.test");
    expect(alphaMapped).toContain("/Users/dev/.hermes/profiles/alpha");
    expect(alphaMapped).not.toContain("beta@example.test");
    expect(betaMapped).toContain("beta@example.test");
    expect(betaMapped).toContain("/Users/dev/.hermes/profiles/beta");
    expect(betaMapped).not.toContain("alpha@example.test");

    // Verify detectSecretsInSpans honors all 6 scan_roles.
    const roleSpans: TextSpan[] = ALL_SIX_SCAN_ROLES.map((role, i) => ({
      role,
      text: `AKIAIOSFODNN7EXAMPL${i}`,
      path: `messages[${i}].content`,
      messageIndex: i,
      partIndex: 0,
    }));
    const secSpansRes = detectSecretsInSpans(roleSpans, secretsCfg);
    expect(secSpansRes.detected).toBe(true);
    expect(secSpansRes.spanLocations?.every((locs) => locs.length === 1)).toBe(true);
  });

  test("8. Overlapping concurrent batch coalescing + true LRU (not FIFO) eviction verification (PG-08)", async () => {
    const cfg = structuredClone(baselineConfig);
    cfg.pii_detection.enabled = true;
    cfg.pii_detection.scan_roles = [...ALL_SIX_SCAN_ROLES];
    cfg.pii_detection.cache_max_entries = 3;
    cfg.pii_detection.cache_ttl_seconds = 600;
    setConfigForTest(cfg);

    const dispatchedTexts: string[] = [];
    let releaseFirstBatch: (() => void) | undefined;
    let firstCall = true;
    globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
      const urlStr = url.toString();
      if (urlStr.endsWith("/analyze/batch") && init?.body) {
        const body = JSON.parse(init.body as string) as { texts: string[] };
        dispatchedTexts.push(...body.texts);
        if (firstCall) {
          firstCall = false;
          await new Promise<void>((resolve) => {
            releaseFirstBatch = resolve;
          });
        }
        return new Response(
          JSON.stringify(
            body.texts.map((t) =>
              t.includes("shared@example.test")
                ? [{ entity_type: "EMAIL_ADDRESS", start: 0, end: 19, score: 0.99 }]
                : [],
            ),
          ),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (urlStr.endsWith("/analyze") && init?.body) {
        const body = JSON.parse(init.body as string) as { text: string };
        dispatchedTexts.push(body.text);
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return originalFetch(url, init);
    }) as unknown as typeof fetch;

    const detector = new PIIDetector();
    const p1 = detector.detectPIIMany(["shared@example.test", "span-b"]);
    await Promise.resolve();
    const p2 = detector.detectPIIMany(["shared@example.test", "span-c"]);
    await Promise.resolve();
    releaseFirstBatch?.();

    const [m1, m2] = await Promise.all([p1, p2]);
    // shared@example.test was dispatched ONLY ONCE across both concurrent calls.
    expect(dispatchedTexts.filter((t) => t === "shared@example.test")).toHaveLength(1);
    expect(m1.get("shared@example.test")).toHaveLength(1);
    expect(m2.get("shared@example.test")).toHaveLength(1);

    // True LRU verification with cache_max_entries = 3:
    // Clear cache, insert lru-1, lru-2, lru-3, refresh lru-1, insert lru-4 -> MUST evict lru-2 (NOT lru-1!).
    detector.clearCache();
    dispatchedTexts.length = 0;

    await detector.detectPII("lru-1");
    await detector.detectPII("lru-2");
    await detector.detectPII("lru-3");
    expect(dispatchedTexts).toEqual(["lru-1", "lru-2", "lru-3"]);

    // Touch lru-1 -> refreshes its recency (0 HTTP calls); lru-2 is now least-recently-used.
    await detector.detectPII("lru-1");
    expect(dispatchedTexts).toHaveLength(3);

    // Insert lru-4 -> evicts lru-2, keeping [lru-3, lru-1, lru-4].
    await detector.detectPII("lru-4");
    expect(dispatchedTexts).toEqual(["lru-1", "lru-2", "lru-3", "lru-4"]);
    expect(detector.getCacheStats().entries).toBe(3);

    // lru-1 MUST still be a cache hit (FIFO would have evicted lru-1 and triggered a fetch!).
    await detector.detectPII("lru-1");
    expect(dispatchedTexts).toHaveLength(4);

    // lru-2 MUST have been evicted (triggers a live fetch!).
    await detector.detectPII("lru-2");
    expect(dispatchedTexts).toEqual(["lru-1", "lru-2", "lru-3", "lru-4", "lru-2"]);
  });

  test("9. P1-01: batch 404/405 sequential fallback isolates item A failure from independent concurrent detectPII(B)", async () => {
    const cfg = structuredClone(baselineConfig);
    cfg.pii_detection.enabled = true;
    cfg.pii_detection.scan_roles = [...ALL_SIX_SCAN_ROLES];
    cfg.pii_detection.batch_size = 2;
    cfg.pii_detection.cache_max_entries = 64;
    cfg.pii_detection.cache_ttl_seconds = 600;
    setConfigForTest(cfg);

    // (a) 404 fallback: caller B arrives while item A is executing sequentially and then fails with 500.
    const detector404 = new PIIDetector();
    let releaseA404: (() => void) | undefined;
    let aStartedResolve!: () => void;
    const aStarted = new Promise<void>((resolve) => {
      aStartedResolve = resolve;
    });

    globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
      const urlStr = url.toString();
      if (urlStr.endsWith("/analyze/batch")) {
        return new Response("not found", { status: 404, statusText: "Not Found" });
      }
      const body = JSON.parse(init?.body as string) as { text: string };
      if (body.text === "fb404-A") {
        aStartedResolve();
        await new Promise<void>((resolve) => {
          releaseA404 = resolve;
        });
        return new Response("boom A", { status: 500, statusText: "Internal Server Error" });
      }
      return new Response(
        JSON.stringify([{ entity_type: "PERSON", start: 0, end: body.text.length, score: 0.96 }]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    const batch404Promise = detector404.detectPIIMany(["fb404-A", "fb404-B"]);
    await aStarted;
    const independentB404 = await detector404.detectPII("fb404-B");
    expect(independentB404).toEqual([{ entity_type: "PERSON", start: 0, end: 7, score: 0.96 }]);
    releaseA404?.();
    await expect(batch404Promise).rejects.toThrow(/500/);
    expect(detector404.getCacheStats().inFlight).toBe(0);

    // (b) 405 fallback: caller B attaches BEFORE 405 returns; item A later returns 500,
    // yet pre-attached caller B STILL settles with B's own live result.
    const detector405 = new PIIDetector();
    let releaseBatch405: (() => void) | undefined;
    let batchStartedResolve!: () => void;
    const batchStarted = new Promise<void>((resolve) => {
      batchStartedResolve = resolve;
    });

    globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
      const urlStr = url.toString();
      if (urlStr.endsWith("/analyze/batch")) {
        batchStartedResolve();
        await new Promise<void>((resolve) => {
          releaseBatch405 = resolve;
        });
        return new Response("method not allowed", {
          status: 405,
          statusText: "Method Not Allowed",
        });
      }
      const body = JSON.parse(init?.body as string) as { text: string };
      if (body.text === "fb405-A") {
        return new Response("boom A", { status: 500, statusText: "Internal Server Error" });
      }
      return new Response(
        JSON.stringify([{ entity_type: "ORG", start: 0, end: body.text.length, score: 0.94 }]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    const batch405Promise = detector405.detectPIIMany(["fb405-A", "fb405-B"]);
    await batchStarted;
    const preAttachedB405Promise = detector405.detectPII("fb405-B");
    await Promise.resolve();
    releaseBatch405?.();

    const preAttachedB405 = await preAttachedB405Promise;
    expect(preAttachedB405).toEqual([{ entity_type: "ORG", start: 0, end: 7, score: 0.94 }]);
    await expect(batch405Promise).rejects.toThrow(/500/);
    expect(detector405.getCacheStats().inFlight).toBe(0);
  });

  test("10. P1-02: rawDenylistCache honors {cache:false} and blocks stale-revision writes after config reload", async () => {
    const cfg = structuredClone(baselineConfig);
    cfg.pii_detection.enabled = true;
    cfg.pii_detection.scan_roles = [...ALL_SIX_SCAN_ROLES];
    cfg.pii_detection.cache_max_entries = 64;
    cfg.pii_detection.cache_ttl_seconds = 600;
    cfg.masking.denylist = [
      ...Array.from({ length: 16 }, (_, i) => ({
        pattern: `P102_PAD_${i}`,
        type: "ORG_NAME",
        regex: false,
      })),
      { pattern: "P102_OLD_TERM", type: "CUSTOMER_NAME", regex: false },
    ];
    setConfigForTest(cfg);

    globalThis.fetch = mock(async () => {
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as unknown as typeof fetch;

    const detector = new PIIDetector();
    // (a) Three analyzeRequest(..., { cache: false }) calls must NEVER populate rawDenylistCache or PII cache.
    for (const content of ["Hit P102_OLD_TERM A", "Hit P102_OLD_TERM B", "Hit P102_OLD_TERM A"]) {
      const res = await detector.analyzeRequest(
        { model: "gpt-4o", messages: [{ role: "user", content }] } as OpenAIRequest,
        openaiExtractor,
        [],
        { cache: false },
      );
      expect(res.hasPII).toBe(true);
    }
    expect(detector.getCacheStats().entries).toBe(0);
    expect(getRawDenylistCacheStats().entries).toBe(0);

    // (b) Config reload while analyzeRequest is awaiting detector must prevent stale-revision denylist caching.
    let releaseOldDetector: (() => void) | undefined;
    let oldDetectorStartedResolve!: () => void;
    const oldDetectorStarted = new Promise<void>((resolve) => {
      oldDetectorStartedResolve = resolve;
    });
    globalThis.fetch = mock(async () => {
      oldDetectorStartedResolve();
      await new Promise<void>((resolve) => {
        releaseOldDetector = resolve;
      });
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as unknown as typeof fetch;

    const staleReqPromise = detector.analyzeRequest(
      { model: "gpt-4o", messages: [{ role: "user", content: "In-flight P102_OLD_TERM span" }] },
      openaiExtractor,
    );
    await oldDetectorStarted;

    // Reload config with a brand-new denylist before the in-flight request completes.
    const reloadedCfg = structuredClone(cfg);
    reloadedCfg.masking.denylist = [
      ...Array.from({ length: 16 }, (_, i) => ({
        pattern: `P102_NEW_PAD_${i}`,
        type: "ORG_NAME",
        regex: false,
      })),
      { pattern: "P102_NEW_TERM", type: "CUSTOMER_NAME", regex: false },
    ];
    setConfigForTest(reloadedCfg);
    expect(detector.getCacheStats().entries).toBe(0);
    expect(getRawDenylistCacheStats().entries).toBe(0);

    releaseOldDetector?.();
    const staleRes = await staleReqPromise;
    expect(staleRes.hasPII).toBe(true);
    // Neither cache may contain stale-revision entries written under the new revision.
    expect(detector.getCacheStats().entries).toBe(0);
    expect(getRawDenylistCacheStats().entries).toBe(0);
  });

  test("11. P1-03: UTF-16LE cache hashing prevents U+FFFD vs unpaired surrogate (\\uD83D) collisions", async () => {
    const cfg = structuredClone(baselineConfig);
    cfg.pii_detection.enabled = true;
    cfg.pii_detection.scan_roles = [...ALL_SIX_SCAN_ROLES];
    cfg.masking.denylist = [
      ...Array.from({ length: 15 }, (_, i) => ({
        pattern: `P103_PAD_${i}`,
        type: "ORG_NAME",
        regex: false,
      })),
      { pattern: "\uFFFD", type: "CUSTOM_MARKER", regex: false },
    ];
    setConfigForTest(cfg);

    globalThis.fetch = mock(async () => {
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as unknown as typeof fetch;

    const detector = new PIIDetector();
    const replacementRes = await detector.analyzeRequest(
      { model: "gpt-4o", messages: [{ role: "user", content: "\uFFFD" }] },
      openaiExtractor,
    );
    expect(replacementRes.allEntities).toHaveLength(1);

    // Unpaired surrogate \uD83D shares UTF-8 representation with U+FFFD, so UTF-16LE hashing MUST miss cache.
    const surrogateRes = await detector.analyzeRequest(
      { model: "gpt-4o", messages: [{ role: "user", content: "\uD83D" }] },
      openaiExtractor,
    );
    expect(surrogateRes.allEntities).toHaveLength(0);

    // Direct findDenylistedEntities, detectSecrets, and tool sanitizer clean cache also separate U+FFFD vs \uD83D.
    clearCompiledFilterCaches();
    expect(findDenylistedEntities("\uFFFD", cfg.masking.denylist)).toHaveLength(1);
    expect(findDenylistedEntities("\uD83D", cfg.masking.denylist)).toHaveLength(0);

    clearSecretsDetectionCache();
    detectSecrets("\uFFFD", cfg.secrets_detection);
    detectSecrets("\uD83D", cfg.secrets_detection);
    expect(getSecretsCacheStats().entries).toBe(2);

    clearCleanToolDescriptionCache();
    await sanitizeOutboundToolDescriptions(
      {
        tools: [
          { type: "function", function: { name: "t_fffd", description: "clean \uFFFD" } },
          { type: "function", function: { name: "t_surr", description: "clean \uD83D" } },
        ],
      },
      {
        denylist: [],
        secretsConfig: cfg.secrets_detection,
        cleanCacheScopeKey: "p103-utf16-scope",
        detectPIIMany: async (texts) => new Map(texts.map((t) => [t, []])),
      },
    );
    expect(getCleanToolDescriptionCacheStats().entries).toBe(2);
  });

  test("12. P1-04: embedded NUL bytes in pattern/type cannot collide denylist or allowlist fingerprints", () => {
    const padding: DenylistPattern[] = Array.from({ length: 15 }, (_, i) => ({
      pattern: `P104_PAD_${i}`,
      type: "ORG_NAME",
      regex: false,
    }));
    const list: DenylistPattern[] = [
      ...padding,
      { pattern: "X", type: "T", regex: false },
      { pattern: "Y", type: "T", regex: false },
    ];
    const sample = "X\0L0\0T\0Y";

    const beforeFp = getDenylistFingerprint(list);
    const beforeHits = findDenylistedEntities(sample, list);
    expect(beforeHits.map((e) => [e.start, e.end])).toEqual([
      [0, 1],
      [7, 8],
    ]);

    // Mutate in place to a single rule whose pattern embeds the old NUL delimiter format.
    list.splice(15, 2, { pattern: "X\0L0\0T\0Y", type: "T", regex: false });
    const afterFp = getDenylistFingerprint(list);
    expect(afterFp).not.toBe(beforeFp);

    const afterHits = findDenylistedEntities(sample, list);
    expect(afterHits.map((e) => [e.start, e.end])).toEqual([[0, 8]]);

    // Same unambiguous boundary guarantee for allowlist fingerprints.
    const allowA: AllowlistPattern[] = [
      { pattern: "A", regex: false },
      { pattern: "B", regex: false },
    ];
    const allowB: AllowlistPattern[] = [{ pattern: "A\0L\0B", regex: false }];
    expect(getAllowlistFingerprint(allowA)).not.toBe(getAllowlistFingerprint(allowB));
  });

  test("13. P1-05: single-item detectPII coalescing onto an in-flight batch enforces its own detector_timeout without cancelling the batch", async () => {
    const cfg = structuredClone(baselineConfig);
    cfg.pii_detection.enabled = true;
    cfg.pii_detection.scan_roles = [...ALL_SIX_SCAN_ROLES];
    cfg.pii_detection.batch_size = 2;
    cfg.pii_detection.detector_timeout = 0.15; // 150ms single timeout, 300ms for 2-item batch
    cfg.pii_detection.cache_max_entries = 64;
    cfg.pii_detection.cache_ttl_seconds = 600;
    setConfigForTest(cfg);

    let batchStartedResolve!: () => void;
    const batchStarted = new Promise<void>((resolve) => {
      batchStartedResolve = resolve;
    });

    globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
      const urlStr = url.toString();
      if (urlStr.endsWith("/analyze/batch")) {
        batchStartedResolve();
        await new Promise<void>((resolve, reject) => {
          const timer = setTimeout(resolve, 220);
          init?.signal?.addEventListener("abort", () => {
            clearTimeout(timer);
            reject(init.signal?.reason ?? new DOMException("aborted", "TimeoutError"));
          });
        });
        const body = JSON.parse(init?.body as string) as { texts: string[] };
        return new Response(
          JSON.stringify(
            body.texts.map((t) => [{ entity_type: "PERSON", start: 0, end: t.length, score: 0.9 }]),
          ),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return originalFetch(url, init);
    }) as unknown as typeof fetch;

    const detector = new PIIDetector();
    const batchPromise = detector.detectPIIMany(["slow-batch-A", "slow-batch-B"]);
    await batchStarted;

    const t0 = Date.now();
    await expect(detector.detectPII("slow-batch-B")).rejects.toMatchObject({
      name: "TimeoutError",
    });
    const waiterElapsedMs = Date.now() - t0;
    expect(waiterElapsedMs).toBeGreaterThanOrEqual(120);
    expect(waiterElapsedMs).toBeLessThan(215);

    // Original 2-item batch (300ms budget) MUST NOT have been cancelled by the single waiter's timeout.
    const batchResult = await batchPromise;
    expect(batchResult.get("slow-batch-A")).toEqual([
      { entity_type: "PERSON", start: 0, end: 12, score: 0.9 },
    ]);
    expect(batchResult.get("slow-batch-B")).toEqual([
      { entity_type: "PERSON", start: 0, end: 12, score: 0.9 },
    ]);
    expect(detector.getCacheStats().inFlight).toBe(0);
    expect(detector.getCacheStats().entries).toBe(2);
  });

  test("14. P1-02 full caller chain: processPrivacyPipeline mid-detect reload writes 0 stale entries to rawDenylistCache, cleanToolDescCache, secretsCache, or PIIDetector", async () => {
    const cfgR0 = structuredClone(baselineConfig);
    cfgR0.mode = "mask";
    cfgR0.pii_detection.enabled = true;
    cfgR0.pii_detection.scan_roles = [...ALL_SIX_SCAN_ROLES];
    cfgR0.pii_detection.cache_max_entries = 64;
    cfgR0.pii_detection.cache_ttl_seconds = 600;
    cfgR0.masking.denylist = [
      ...Array.from({ length: 16 }, (_, i) => ({
        pattern: `PIPE_R0_PAD_${i}`,
        type: "ORG_NAME",
        regex: false,
      })),
      { pattern: "PIPE_R0_OLD_CORP", type: "CUSTOMER_NAME", regex: false },
    ];
    setConfigForTest(cfgR0);

    let releaseMessageDetect: (() => void) | undefined;
    let messageDetectStartedResolve!: () => void;
    const messageDetectStarted = new Promise<void>((resolve) => {
      messageDetectStartedResolve = resolve;
    });

    globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
      const urlStr = url.toString();
      if (urlStr.endsWith("/analyze/batch") && init?.body) {
        const body = JSON.parse(init.body as string) as { texts: string[] };
        return new Response(JSON.stringify(body.texts.map(() => [])), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      const body = JSON.parse(init?.body as string) as { text: string };
      if (body.text.includes("pipeline-msg-trigger")) {
        messageDetectStartedResolve();
        await new Promise<void>((resolve) => {
          releaseMessageDetect = resolve;
        });
      }
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as unknown as typeof fetch;

    const detector = new PIIDetector();
    const req = {
      model: "gpt-4o",
      messages: [{ role: "user" as const, content: "Check pipeline-msg-trigger now" }],
      tools: [
        {
          type: "function",
          function: { name: "t_clean", description: "Completely clean tool description." },
        },
        {
          type: "function",
          function: {
            name: "t_deny",
            description: "Handles PIPE_R0_OLD_CORP records safely.",
          },
        },
      ],
    } as OpenAIRequest;

    const pipelinePromise = processPrivacyPipeline(req, cfgR0, openaiExtractor, { detector });
    await messageDetectStarted;

    // Hot-reload config to R1 while message detectPII is still in flight.
    const cfgR1 = structuredClone(cfgR0);
    cfgR1.masking.denylist = [
      ...Array.from({ length: 16 }, (_, i) => ({
        pattern: `PIPE_R1_PAD_${i}`,
        type: "ORG_NAME",
        regex: false,
      })),
      { pattern: "PIPE_R1_NEW_CORP", type: "CUSTOMER_NAME", regex: false },
    ];
    setConfigForTest(cfgR1);

    releaseMessageDetect?.();
    const result = await pipelinePromise;
    const outTools = (
      result.request as unknown as { tools: Array<{ function: { description: string } }> }
    ).tools;
    expect(outTools[0].function.description).toBe("Completely clean tool description.");
    expect(outTools[1].function.description).not.toContain("PIPE_R0_OLD_CORP");

    // ZERO stale R0 entries may be cached under R1 in any cache.
    expect(detector.getCacheStats().entries).toBe(0);
    expect(getRawDenylistCacheStats().entries).toBe(0);
    expect(getCleanToolDescriptionCacheStats().entries).toBe(0);
    expect(getSecretsCacheStats().entries).toBe(0);
  });

  test("15. P1-02 full caller chain: inspectText writes 0 entries to rawDenylistCache/secretsCache/PIIDetector and /api/mask blocks stale-revision denylist writes", async () => {
    const cfg = structuredClone(baselineConfig);
    cfg.pii_detection.enabled = true;
    cfg.pii_detection.scan_roles = [...ALL_SIX_SCAN_ROLES];
    cfg.pii_detection.cache_max_entries = 64;
    cfg.pii_detection.cache_ttl_seconds = 600;
    cfg.masking.denylist = [
      ...Array.from({ length: 16 }, (_, i) => ({
        pattern: `INSP_PAD_${i}`,
        type: "ORG_NAME",
        regex: false,
      })),
      { pattern: "INSP_TARGET_CORP", type: "CUSTOMER_NAME", regex: false },
    ];
    setConfigForTest(cfg);

    globalThis.fetch = mock(async () => {
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as unknown as typeof fetch;

    const detector = new PIIDetector();
    const inspected = await inspectText(
      "Client INSP_TARGET_CORP key AKIAIOSFODNN7EXAMPLE",
      cfg,
      detector,
    );
    expect(inspected.counts.API_KEY_AWS).toBe(1);
    expect(inspected.counts.OTHER_SENSITIVE).toBe(1);
    expect(detector.getCacheStats().entries).toBe(0);
    expect(getRawDenylistCacheStats().entries).toBe(0);
    expect(getSecretsCacheStats().entries).toBe(0);

    // Verify POST /api/mask spanning a config reload writes 0 stale-revision entries to rawDenylistCache.
    let releaseApiDetect: (() => void) | undefined;
    let apiDetectStartedResolve!: () => void;
    const apiDetectStarted = new Promise<void>((resolve) => {
      apiDetectStartedResolve = resolve;
    });
    const apiApp = createApiRoutes(() => ({
      detectPII: async () => {
        apiDetectStartedResolve();
        await new Promise<void>((resolve) => {
          releaseApiDetect = resolve;
        });
        return [];
      },
    }));

    const apiReqPromise = apiApp.request("/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "Mask INSP_TARGET_CORP in flight", detect: ["pii"] }),
    });
    await apiDetectStarted;

    // Reload config while /api/mask is awaiting detectPII.
    const cfgReloaded = structuredClone(cfg);
    cfgReloaded.masking.denylist = [
      ...Array.from({ length: 16 }, (_, i) => ({
        pattern: `API_NEW_PAD_${i}`,
        type: "ORG_NAME",
        regex: false,
      })),
    ];
    setConfigForTest(cfgReloaded);

    releaseApiDetect?.();
    const apiRes = await apiReqPromise;
    expect(apiRes.status).toBe(200);
    const apiBody = (await apiRes.json()) as { masked: string };
    expect(apiBody.masked).not.toContain("INSP_TARGET_CORP");
    expect(getRawDenylistCacheStats().entries).toBe(0);
  });
});
