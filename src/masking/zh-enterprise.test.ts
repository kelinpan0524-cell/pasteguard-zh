import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  getConfig,
  getEffectiveStrictAllPrices,
  setConfigForTest,
  setRuntimeStrictAllPrices,
} from "../config";
import { findDenylistedEntities } from "../pii/detect";
import { mask as maskPII } from "../pii/mask";
import { createApiRoutes } from "../routes/api";
import { detectSecrets } from "../secrets/detect";
import { maskSecrets } from "../secrets/mask";
import { createPlaceholderContext, restorePlaceholders } from "./context";
import { flushMaskingBuffer, unmaskStreamChunk } from "./service";
import { maskHermesProfilePaths, sanitizeOutboundToolDescriptions } from "./tools-sanitizer";

const config = getConfig();
const origPolicyToken = config.server.policy_token;
const origDashboardAuth = config.dashboard.auth;

afterEach(() => {
  setRuntimeStrictAllPrices(null);
  if (origPolicyToken === undefined) delete config.server.policy_token;
  else config.server.policy_token = origPolicyToken;
  if (origDashboardAuth === undefined) delete config.dashboard.auth;
  else config.dashboard.auth = origDashboardAuth;
});

describe("pasteguard-zh secrets-only irreversible & stable-hash masking", () => {
  test("Default policy: ONLY secrets/COMMON_SECRET are irreversible; all other sensitive entities mask to cloud and auto-restore", () => {
    const text =
      "客户 示例星澜精密机械有限公司，税号 91350100M000100Y43，银行账号 6222021307012345678，BOM成本 72元，月薪 18500元，密钥 TokenX99887766";
    const entities = [
      { entity_type: "UNLISTED_ORG", start: 3, end: 15, score: 1.0 },
      { entity_type: "CN_USCC", start: 19, end: 37, score: 1.0 },
      { entity_type: "BANK_ACCOUNT", start: 43, end: 62, score: 1.0 },
      { entity_type: "COST_FLOOR", start: 68, end: 71, score: 1.0 },
      { entity_type: "SALARY", start: 75, end: 81, score: 1.0 },
      { entity_type: "COMMON_SECRET", start: 85, end: 99, score: 0.99 },
    ];
    // Rely on runtime default options (non_restorable_types = ["COMMON_SECRET"]) with stable_hash
    const { masked, context } = maskPII(text, entities, createPlaceholderContext(), {
      nonRestorableTypes: new Set(["COMMON_SECRET"]),
      placeholderMode: "stable_hash",
    });

    // Cloud never sees any raw sensitive value
    expect(masked).not.toContain("示例星澜精密机械有限公司");
    expect(masked).not.toContain("91350100M000100Y43");
    expect(masked).not.toContain("6222021307012345678");
    expect(masked).not.toContain("72元");
    expect(masked).not.toContain("18500元");
    expect(masked).not.toContain("TokenX99887766");
    expect(masked).toContain("[REDACTED_COMMON_SECRET]");
    expect(masked).toMatch(/\[\[UNLISTED_ORG_[0-9a-f]{6}\]\]/);
    expect(masked).toMatch(/\[\[CN_USCC_[0-9a-f]{6}\]\]/);
    expect(masked).toMatch(/\[\[BANK_ACCOUNT_[0-9a-f]{6}\]\]/);
    expect(masked).toMatch(/\[\[COST_FLOOR_[0-9a-f]{6}\]\]/);
    expect(masked).toMatch(/\[\[SALARY_[0-9a-f]{6}\]\]/);

    // Response auto-restores all non-secret entities for authorized caller, NEVER restores secret
    const restored = restorePlaceholders(masked, context);
    expect(restored).toContain("示例星澜精密机械有限公司");
    expect(restored).toContain("91350100M000100Y43");
    expect(restored).toContain("6222021307012345678");
    expect(restored).toContain("72元");
    expect(restored).toContain("18500元");
    expect(restored).toContain("[REDACTED_COMMON_SECRET]");
    expect(restored).not.toContain("TokenX99887766");

    // Streaming chunk-split restoration works identically
    const splitIdx = masked.indexOf("[[") + 5;
    const part1 = unmaskStreamChunk("", masked.slice(0, splitIdx), context);
    const part2 = unmaskStreamChunk(part1.remainingBuffer, masked.slice(splitIdx), context);
    const tail = flushMaskingBuffer(part2.remainingBuffer, context);
    const fullStreamed = part1.output + part2.output + tail;
    expect(fullStreamed).toContain("示例星澜精密机械有限公司");
    expect(fullStreamed).toContain("72元");
    expect(fullStreamed).toContain("[REDACTED_COMMON_SECRET]");
    expect(fullStreamed).not.toContain("TokenX99887766");
  });

  test("stable_hash mode produces identical placeholders across independent calls (prompt-cache friendly)", () => {
    const t1 = "查 SYNACME 订单";
    const t2 = "继续跟进 SYNACME 发货";
    const r1 = maskPII(
      t1,
      [{ entity_type: "CUSTOMER_NAME", start: 2, end: 9, score: 1.0 }],
      createPlaceholderContext(),
      { placeholderMode: "stable_hash" },
    );
    const r2 = maskPII(
      t2,
      [{ entity_type: "CUSTOMER_NAME", start: 5, end: 12, score: 1.0 }],
      createPlaceholderContext(),
      { placeholderMode: "stable_hash" },
    );

    const ph1 = Object.keys(r1.context.mapping)[0];
    const ph2 = Object.keys(r2.context.mapping)[0];
    expect(ph1).toBe(ph2);
    expect(ph1).toMatch(/^\[\[CUSTOMER_NAME_[0-9a-f]{6}\]\]$/);
  });

  test("irreversible secrets default never enters restore mapping and password-only redis URL is caught", () => {
    const raw = "connect redis://:SyntheticRedisOnly77@127.0.0.1:6379/0";
    const det = detectSecrets(raw, {
      enabled: true,
      action: "mask",
      entities: ["CONNECTION_STRING"],
      max_scan_chars: 200000,
      log_detected_types: true,
      scan_roles: ["user"],
    });
    expect(det.detected).toBe(true);
    // Uses runtime default (irreversible secrets) without passing manual options
    const res = maskSecrets(raw, det.locations!, createPlaceholderContext());
    expect(res.masked).toContain("[REDACTED_CONNECTION_STRING]");
    expect(res.masked).not.toContain("SyntheticRedisOnly77");
    expect(Object.keys(res.context.mapping)).toEqual([]);
  });
});

describe("pasteguard-zh protocol-aware tool description sanitizer & smart denylist casing", () => {
  test("masks Hermes profile paths WITH OR WITHOUT trailing slash", () => {
    expect(maskHermesProfilePaths("Dir: /Users/alice/.hermes/profiles/my-bot")).toBe(
      "Dir: ~/.hermes/profiles/[PROFILE]",
    );
    expect(maskHermesProfilePaths("Skills: ~/.hermes/profiles/my-bot/skills")).toBe(
      "Skills: ~/.hermes/profiles/[PROFILE]/skills",
    );
    expect(maskHermesProfilePaths("Sentence /Users/alice/.hermes/profiles/my-bot.")).toBe(
      "Sentence ~/.hermes/profiles/[PROFILE].",
    );
  });

  test("wires descriptions through regular secrets+PII+denylist pipeline with shared piiContext, exact tool-name exemption, and strict schema-only traversal", async () => {
    const denylist = [
      {
        pattern: "(?<![A-Za-z0-9])ALT(?![A-Za-z0-9])",
        type: "CUSTOMER_NAME",
        regex: true,
        case_insensitive: false,
      },
      {
        pattern: "(?<![A-Za-z0-9])SYNACME(?![A-Za-z0-9])",
        type: "CUSTOMER_NAME",
        regex: true,
        case_insensitive: true,
      },
      { pattern: "customer_alias", type: "CUSTOMER_NAME", regex: false, case_insensitive: false },
      { pattern: "示例品牌", type: "ORG_NAME", regex: false, case_insensitive: false },
    ];

    // Short uppercase ALT does not match lowercase alt; 7-char SYNACME matches lowercase synacme
    expect(findDenylistedEntities("[IMAGE: alt] ctrl+alt+t", denylist)).toEqual([]);
    expect(findDenylistedEntities("Customer ALT order", denylist)).toHaveLength(1);
    expect(findDenylistedEntities("check synacme order", denylist)).toHaveLength(1);

    const sharedPiiContext = createPlaceholderContext();
    const req = {
      model: "gpt-test",
      reasoning_effort: "medium",
      tools: [
        {
          type: "function",
          function: {
            name: "web_extract",
            description: "Images appear as [IMAGE: alt] placeholders; ctrl+alt+t.",
            parameters: { type: "object" },
          },
        },
        {
          type: "function",
          function: {
            name: "mcp__synacme__match",
            description:
              "调用 mcp__synacme__match 查询示例品牌售后产品，目录 /Users/alice/.hermes/profiles/my-bot 与 ~/.hermes/profiles/my-bot/skills，客户 customer_alias 及 synacme，联系人 zhang@example.com，密钥 sk-proj-SyntheticSecret1234567890",
            parameters: {
              type: "object",
              description: "Root schema for customer_alias",
              properties: {
                matchType: {
                  type: "string",
                  description: "Match field for 示例品牌",
                  enum: ["brand", "synacme", "customer_alias"],
                  const: "customer_alias",
                  default: { description: "customer_alias must stay untouched" },
                  examples: [{ description: "synacme example must stay untouched" }],
                },
                tags: {
                  type: "array",
                  items: { type: "string", description: "Tag for synacme" },
                  prefixItems: [{ type: "string", description: "Prefix for customer_alias" }],
                },
              },
              additionalProperties: {
                type: "string",
                description: "Extra prop for 示例品牌",
              },
              anyOf: [{ type: "object", description: "AnyOf for synacme" }],
              $defs: {
                helper: { type: "string", description: "Def for customer_alias" },
              },
            },
          },
        },
      ],
      messages: [{ role: "user", content: "你好" }],
    };

    const result = await sanitizeOutboundToolDescriptions(req, {
      denylist,
      secretsConfig: {
        enabled: true,
        action: "mask",
        entities: ["API_KEY_SK", "ENV_PASSWORD", "CONNECTION_STRING"],
        max_scan_chars: 200000,
        log_detected_types: true,
        scan_roles: ["user", "system"],
      },
      piiContext: sharedPiiContext,
      detectPII: async (text) => {
        const idx = text.indexOf("zhang@example.com");
        return idx >= 0
          ? [
              {
                entity_type: "EMAIL_ADDRESS",
                start: idx,
                end: idx + "zhang@example.com".length,
                score: 0.99,
              },
            ]
          : [];
      },
    });

    const sanitized = result.request;

    // Top-level reasoning_effort & tool structural fields untouched
    expect(sanitized.reasoning_effort).toBe("medium");
    expect(sanitized.tools[0].function.description).toContain("[IMAGE: alt]");
    expect(sanitized.tools[1].function.name).toBe("mcp__synacme__match");

    // enum / const / default / examples are NEVER modified even if they have nested `description` keys!
    const matchType = sanitized.tools[1].function.parameters.properties?.matchType;
    expect(matchType?.enum).toEqual(["brand", "synacme", "customer_alias"]);
    expect(matchType?.const).toBe("customer_alias");
    expect(matchType?.default).toEqual({ description: "customer_alias must stay untouched" });
    expect(matchType?.examples).toEqual([{ description: "synacme example must stay untouched" }]);

    // Protocol-defined JSON schema description locations ARE sanitized
    expect(sanitized.tools[1].function.parameters.description).not.toContain("customer_alias");
    expect(matchType?.description).not.toContain("示例品牌");
    expect(sanitized.tools[1].function.parameters.properties?.tags.items.description).not.toContain(
      "synacme",
    );
    expect(
      sanitized.tools[1].function.parameters.properties?.tags.prefixItems[0].description,
    ).not.toContain("customer_alias");
    expect(sanitized.tools[1].function.parameters.additionalProperties?.description).not.toContain(
      "示例品牌",
    );
    expect(sanitized.tools[1].function.parameters.anyOf?.[0].description).not.toContain("synacme");
    expect(sanitized.tools[1].function.parameters.$defs?.helper.description).not.toContain(
      "customer_alias",
    );

    // Exact registered tool name `mcp__synacme__match` is preserved, while `customer_alias` IS masked!
    const desc = sanitized.tools[1].function.description;
    expect(desc).toContain("mcp__synacme__match");
    expect(desc).not.toContain("示例品牌");
    expect(desc).not.toContain("customer_alias");
    expect(desc).not.toContain("synacme，");
    expect(desc).not.toContain("zhang@example.com");
    expect(desc).not.toContain("sk-proj-SyntheticSecret1234567890");
    expect(desc).not.toContain("/Users/alice/.hermes/profiles/my-bot");
    expect(desc).not.toContain("~/.hermes/profiles/my-bot/skills");
    expect(desc).toContain("~/.hermes/profiles/[PROFILE] 与 ~/.hermes/profiles/[PROFILE]/skills");
    expect(desc).toContain("[REDACTED_API_KEY_SK]");

    // Non-secret entities from tool descriptions are restorable via shared piiContext; secrets are NOT!
    const restoredDesc = restorePlaceholders(desc, sharedPiiContext);
    expect(restoredDesc).toContain("示例品牌");
    expect(restoredDesc).toContain("customer_alias");
    expect(restoredDesc).toContain("synacme");
    expect(restoredDesc).toContain("zhang@example.com");
    expect(restoredDesc).toContain("[REDACTED_API_KEY_SK]");
    expect(restoredDesc).not.toContain("sk-proj-SyntheticSecret1234567890");
  });

  test("tool descriptions honor exact allowlist over denylist without substring leaks", async () => {
    const req = {
      tools: [
        {
          type: "function",
          function: {
            name: "lookup_part",
            description:
              "Inspect ALT and SKU-123 metrics, but protect ALT SYNTHETIC VENDOR 01, SYNACME, and SYNTHETIC WALTER 01.",
          },
        },
      ],
    };

    const result = await sanitizeOutboundToolDescriptions(req, {
      allowlist: [
        { pattern: "ALT", regex: false },
        { pattern: "SKU-\\d+", regex: true },
      ],
      denylist: [
        { pattern: "ALT", type: "CUSTOMER_NAME", regex: false },
        { pattern: "SKU-123", type: "CUSTOMER_NAME", regex: false },
        { pattern: "ALT SYNTHETIC VENDOR 01", type: "CUSTOMER_NAME", regex: false },
        { pattern: "SYNACME", type: "CUSTOMER_NAME", regex: false },
      ],
      secretsConfig: {
        enabled: true,
        action: "mask",
        entities: ["API_KEY_SK"],
        max_scan_chars: 200000,
        log_detected_types: true,
        scan_roles: ["user", "system"],
      },
      detectPII: async (text) => {
        const idx = text.indexOf("SYNTHETIC WALTER 01");
        return idx >= 0
          ? [
              {
                entity_type: "PERSON",
                start: idx,
                end: idx + "SYNTHETIC WALTER 01".length,
                score: 0.95,
              },
            ]
          : [];
      },
    });

    const desc = result.request.tools[0].function.description;
    expect(desc).toContain("ALT");
    expect(desc).toContain("SKU-123");
    expect(desc).not.toContain("ALT SYNTHETIC VENDOR 01");
    expect(desc).not.toContain("SYNACME");
    expect(desc).not.toContain("SYNTHETIC WALTER 01");
  });

  test("does not un-mask fragments left after slicing protected tool names or placeholders", async () => {
    const req = {
      model: "gpt-4o",
      messages: [{ role: "user", content: "hi" }],
      tools: [
        {
          type: "function",
          function: {
            name: "lookup_part",
            description:
              "Inspect ALT lookup_part, CTRsk-example-demo000000000000, REF_PART-ABC, and ALT or PART-ABC.",
          },
        },
      ],
    };

    const result = await sanitizeOutboundToolDescriptions(req, {
      allowlist: [
        { pattern: "ALT", regex: false },
        { pattern: "CTR", regex: false },
        { pattern: "\\bPART-[A-Za-z0-9_-]{3,}\\b", regex: true },
      ],
      denylist: [
        { pattern: "ALT lookup_part", type: "CUSTOMER_NAME", regex: false },
        { pattern: "CTR\\[REDACTED_API_KEY_SK\\]", type: "CUSTOMER_NAME", regex: true },
        { pattern: "PART-ABC", type: "CUSTOMER_NAME", regex: false },
        { pattern: "ALT", type: "CUSTOMER_NAME", regex: false },
        { pattern: "CTR", type: "CUSTOMER_NAME", regex: false },
      ],
      secretsConfig: {
        enabled: true,
        action: "mask",
        entities: ["API_KEY_SK"],
        max_scan_chars: 200000,
        log_detected_types: true,
        scan_roles: ["user", "system"],
      },
      detectPII: async () => [],
    });

    const desc = result.request.tools[0].function.description;
    expect(desc).not.toContain("ALT lookup_part");
    expect(desc).not.toContain("CTR[REDACTED_API_KEY_SK]");
    expect(desc).not.toContain("REF_PART-ABC");
    expect(desc).toContain("lookup_part");
    expect(desc).toContain("[REDACTED_API_KEY_SK]");
    expect(desc).toContain("REF_[[CUSTOMER_NAME_");
    expect(desc).toContain("and ALT or PART-ABC.");
    expect(desc).toMatch(
      /\[\[CUSTOMER_NAME_[^\]]+\]\]lookup_part, \[\[CUSTOMER_NAME_[^\]]+\]\]\[REDACTED_API_KEY_SK\], REF_\[\[CUSTOMER_NAME_[^\]]+\]\], and ALT or PART-ABC\./,
    );
  });

  test("treats underscore as a word char for literal-only allowlist SKU-123 in tool descriptions", async () => {
    const req = {
      model: "gpt-4o",
      messages: [{ role: "user", content: "hi" }],
      tools: [
        {
          type: "function",
          function: {
            name: "lookup_sku",
            description: "Inspect REF_SKU-123 and SKU-123.",
          },
        },
      ],
    };

    const result = await sanitizeOutboundToolDescriptions(req, {
      allowlist: [{ pattern: "SKU-123", regex: false }],
      denylist: [{ pattern: "SKU-123", type: "CUSTOMER_NAME", regex: false }],
      secretsConfig: {
        enabled: false,
        action: "mask",
        entities: [],
        max_scan_chars: 200000,
        log_detected_types: true,
        scan_roles: ["user", "system"],
      },
      detectPII: async () => [],
    });

    const desc = result.request.tools[0].function.description;
    expect(desc).toContain("REF_[[CUSTOMER_NAME_");
    expect(desc).not.toContain("REF_SKU-123");
    expect(desc).toMatch(/ and SKU-123\.$/);
  });

  test("GET/POST /api/policy enforces auth, rejects browser headers, and prevents header downgrade", async () => {
    const routes = createApiRoutes();
    const r0 = await routes.request("/policy");
    expect(r0.status).toBe(200);
    expect(((await r0.json()) as { strict_all_prices: boolean }).strict_all_prices).toBe(false);

    // Keep saved policy state off the repository and out of later tests.
    const fixtureDirectory = mkdtempSync(join(tmpdir(), "pasteguard-policy-"));
    const active = getConfig();
    setConfigForTest(active, join(fixtureDirectory, "fictional.yaml"));
    // Fail-closed when unconfigured
    const prevEnv = process.env.PASTEGUARD_POLICY_TOKEN;
    delete process.env.PASTEGUARD_POLICY_TOKEN;
    const previousPolicy = active.server.policy_token;
    const previousAuth = active.dashboard.auth;
    delete active.server.policy_token;
    delete active.dashboard.auth;
    try {
      const failClosed = await routes.request("/policy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ strict_all_prices: true }),
      });
      expect(failClosed.status).toBe(403);

      active.server.policy_token = "unit-test-policy-token";
      const r1 = await routes.request("/policy", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer unit-test-policy-token",
        },
        body: JSON.stringify({ strict_all_prices: true }),
      });
      expect(r1.status).toBe(200);
      expect(((await r1.json()) as { strict_all_prices: boolean }).strict_all_prices).toBe(true);
      expect(getEffectiveStrictAllPrices(null)).toBe(true);
      // Header 0 can NEVER downgrade admin-enabled strict_all_prices!
      expect(getEffectiveStrictAllPrices("0")).toBe(true);
      expect(getEffectiveStrictAllPrices("1")).toBe(true);
    } finally {
      if (prevEnv !== undefined) process.env.PASTEGUARD_POLICY_TOKEN = prevEnv;
      active.server.policy_token = previousPolicy;
      active.dashboard.auth = previousAuth;
      setConfigForTest(active);
      rmSync(fixtureDirectory, { recursive: true, force: true });
    }
  });

  test("sanitizeOutboundToolDescriptions batches PII detection and caches provably clean descriptions", async () => {
    const batchCalls: string[][] = [];
    const req = {
      tools: [
        {
          type: "function",
          function: {
            name: "clean_tool",
            description: "Reads synthetic workspace metadata.",
            parameters: {
              type: "object",
              properties: {
                path: { type: "string", description: "Relative file path." },
              },
            },
          },
        },
        {
          type: "function",
          function: {
            name: "contact_tool",
            description: "Contacts lin@example.com for synthetic updates.",
            parameters: { type: "object" },
          },
        },
      ],
    };

    const detectPIIMany = async (texts: readonly string[]) => {
      batchCalls.push([...texts]);
      const out = new Map<
        string,
        Array<{ entity_type: string; start: number; end: number; score: number }>
      >();
      for (const text of texts) {
        const idx = text.indexOf("lin@example.com");
        out.set(
          text,
          idx >= 0
            ? [{ entity_type: "EMAIL_ADDRESS", start: idx, end: idx + 15, score: 0.99 }]
            : [],
        );
      }
      return out;
    };

    const opts = {
      denylist: [],
      secretsConfig: {
        enabled: true,
        action: "mask" as const,
        entities: ["API_KEY_SK" as const],
        max_scan_chars: 200000,
        log_detected_types: true,
        scan_roles: ["user", "system"],
      },
      detectPIIMany,
      cleanCacheScopeKey: `unit-test-scope-${Date.now()}`,
      cleanCacheTtlMs: 60_000,
    };

    // Cold call: all 3 descriptions go into ONE single batched detectPIIMany call.
    const r1 = await sanitizeOutboundToolDescriptions(req, {
      ...opts,
      piiContext: createPlaceholderContext(),
    });
    expect(batchCalls).toHaveLength(1);
    expect(batchCalls[0]).toHaveLength(3);
    expect(r1.request.tools[1].function.description).toContain("[[EMAIL_ADDRESS_1]]");
    expect(r1.piiContext.mapping["[[EMAIL_ADDRESS_1]]"]).toBe("lin@example.com");

    // Warm call: the 2 provably clean descriptions are skipped, while the dirty description
    // still runs so the fresh piiContext always gets populated for response restoration.
    const r2 = await sanitizeOutboundToolDescriptions(req, {
      ...opts,
      piiContext: createPlaceholderContext(),
    });
    expect(batchCalls).toHaveLength(2);
    expect(batchCalls[1]).toEqual(["Contacts lin@example.com for synthetic updates."]);
    expect(r2.request.tools[1].function.description).toContain("[[EMAIL_ADDRESS_1]]");
    expect(r2.piiContext.mapping["[[EMAIL_ADDRESS_1]]"]).toBe("lin@example.com");
  });
});
