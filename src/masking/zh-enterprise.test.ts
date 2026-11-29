import { afterEach, describe, expect, test } from "bun:test";
import { getEffectiveStrictAllPrices, setRuntimeStrictAllPrices } from "../config";
import { findDenylistedEntities } from "../pii/detect";
import { mask as maskPII } from "../pii/mask";
import { createApiRoutes } from "../routes/api";
import { detectSecrets } from "../secrets/detect";
import { maskSecrets } from "../secrets/mask";
import { createPlaceholderContext, restorePlaceholders } from "./context";
import { flushMaskingBuffer, unmaskStreamChunk } from "./service";
import { sanitizeOutboundToolDescriptions } from "./tools-sanitizer";

afterEach(() => {
  setRuntimeStrictAllPrices(null);
});

describe("pasteguard-zh three-tier irreversible & stable-hash masking", () => {
  test("Default policy: only secrets/COMMON_SECRET are irreversible; other sensitive entities mask to cloud and auto-restore", () => {
    const text = "客户 安徽新拓精密机械有限公司，BOM成本 72元，月薪 18500元，密钥 TokenX99887766";
    const entities = [
      { entity_type: "UNLISTED_ORG", start: 3, end: 15, score: 1.0 },
      { entity_type: "COST_FLOOR", start: 22, end: 25, score: 1.0 },
      { entity_type: "SALARY", start: 29, end: 35, score: 1.0 },
      { entity_type: "COMMON_SECRET", start: 39, end: 53, score: 0.99 },
    ];
    // Default recommended enterprise config: only COMMON_SECRET is non-restorable
    const { masked, context } = maskPII(text, entities, createPlaceholderContext(), {
      nonRestorableTypes: new Set(["COMMON_SECRET"]),
      placeholderMode: "stable_hash",
    });

    // Cloud never sees any raw sensitive value
    expect(masked).not.toContain("安徽新拓精密机械有限公司");
    expect(masked).not.toContain("72元");
    expect(masked).not.toContain("18500元");
    expect(masked).not.toContain("TokenX99887766");
    expect(masked).toContain("[REDACTED_COMMON_SECRET]");

    // Response auto-restores org/cost/salary for authorized caller, NEVER restores secret
    const restored = restorePlaceholders(masked, context);
    expect(restored).toContain("安徽新拓精密机械有限公司");
    expect(restored).toContain("72元");
    expect(restored).toContain("18500元");
    expect(restored).toContain("[REDACTED_COMMON_SECRET]");
    expect(restored).not.toContain("TokenX99887766");
  });

  test("Optional non_restorable_types can lock additional types (e.g. COST_FLOOR/SALARY) as irreversible", () => {
    const text = "客户 安徽新拓精密机械有限公司，BOM成本 72元，月薪 18500元";
    const entities = [
      { entity_type: "UNLISTED_ORG", start: 3, end: 15, score: 1.0 },
      { entity_type: "COST_FLOOR", start: 22, end: 25, score: 1.0 },
      { entity_type: "SALARY", start: 29, end: 35, score: 1.0 },
    ];
    const nonRestorable = new Set(["COST_FLOOR", "SALARY", "CN_USCC", "CN_RESIDENT_ID"]);

    const { masked, context } = maskPII(text, entities, createPlaceholderContext(), {
      nonRestorableTypes: nonRestorable,
      placeholderMode: "stable_hash",
    });

    expect(masked).toContain("[REDACTED_COST_FLOOR]");
    expect(masked).toContain("[REDACTED_SALARY]");
    expect(masked).not.toContain("72元");
    expect(masked).not.toContain("18500元");
    expect(masked).not.toContain("安徽新拓精密机械有限公司");
    expect(masked).toMatch(/\[\[UNLISTED_ORG_[0-9a-f]{6}\]\]/);

    // Only Tier-2 reversible org is in restore map
    const mapValues = Object.values(context.mapping);
    expect(mapValues).toEqual(["安徽新拓精密机械有限公司"]);

    // Restore on response restores org cleanly while Tier-1 stays permanently redacted
    const restored = restorePlaceholders(masked, context);
    expect(restored).toContain("安徽新拓精密机械有限公司");
    expect(restored).toContain("[REDACTED_COST_FLOOR]");
    expect(restored).toContain("[REDACTED_SALARY]");
    expect(restored).not.toContain("72元");
    expect(restored).not.toContain("18500元");

    // Streaming chunk-split restoration works identically
    const splitIdx = masked.indexOf("[[") + 5;
    const part1 = unmaskStreamChunk("", masked.slice(0, splitIdx), context);
    const part2 = unmaskStreamChunk(part1.remainingBuffer, masked.slice(splitIdx), context);
    const tail = flushMaskingBuffer(part2.remainingBuffer, context);
    const fullStreamed = part1.output + part2.output + tail;
    expect(fullStreamed).toContain("安徽新拓精密机械有限公司");
    expect(fullStreamed).toContain("[REDACTED_COST_FLOOR]");
    expect(fullStreamed).not.toContain("72元");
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

  test("irreversible secrets never enter restore mapping and password-only redis URL is caught", () => {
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
    const res = maskSecrets(raw, det.locations!, createPlaceholderContext(), {
      irreversibleAll: true,
    });
    expect(res.masked).toContain("[REDACTED_CONNECTION_STRING]");
    expect(res.masked).not.toContain("SyntheticRedisOnly77");
    expect(Object.keys(res.context.mapping)).toEqual([]);
  });
});

describe("pasteguard-zh Magpie-style tool description sanitizer & smart denylist casing", () => {
  test("masks only tool descriptions and local profile paths while keeping tool names, enums, and alt intact", () => {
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
      { pattern: "示例品牌", type: "ORG_NAME", regex: false, case_insensitive: false },
    ];

    // Short uppercase ALT does not match lowercase alt; 7-char SYNACME matches lowercase synacme
    expect(findDenylistedEntities("[IMAGE: alt] ctrl+alt+t", denylist)).toEqual([]);
    expect(findDenylistedEntities("Customer ALT order", denylist)).toHaveLength(1);
    expect(findDenylistedEntities("check synacme order", denylist)).toHaveLength(1);

    const req = {
      model: "deepseek-flash",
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
            name: "mcp__brand_products__match",
            description:
              "查询示例品牌售后产品，缓存位于 /Users/demo/.hermes/profiles/team/audio_cache/，不要联系 synacme，密钥 sk-proj-SyntheticSecret1234567890",
            parameters: {
              type: "object",
              properties: {
                matchType: { type: "string", enum: ["brand", "oe"] },
              },
            },
          },
        },
      ],
      messages: [{ role: "user", content: "你好" }],
    };

    const sanitized = sanitizeOutboundToolDescriptions(req, {
      denylist,
      secretsConfig: {
        enabled: true,
        action: "mask",
        entities: ["API_KEY_SK", "ENV_PASSWORD", "CONNECTION_STRING"],
        max_scan_chars: 200000,
        log_detected_types: true,
        scan_roles: ["user", "system"],
      },
    });

    // Top-level reasoning_effort & tool structural fields untouched
    expect(sanitized.reasoning_effort).toBe("medium");
    expect(sanitized.tools[0].function.description).toContain("[IMAGE: alt]");
    expect(sanitized.tools[1].function.name).toBe("mcp__brand_products__match");
    expect(sanitized.tools[1].function.parameters.properties?.matchType.enum).toEqual([
      "brand",
      "oe",
    ]);

    // Sensitive content inside descriptions masked cleanly without throwing 400
    const desc = sanitized.tools[1].function.description;
    expect(desc).not.toContain("示例品牌");
    expect(desc).not.toContain("/Users/demo/.hermes/profiles/team/");
    expect(desc).not.toContain("synacme");
    expect(desc).not.toContain("sk-proj-SyntheticSecret1234567890");
    expect(desc).toContain("~/.hermes/profiles/[PROFILE]/audio_cache/");
    expect(desc).toContain("[REDACTED_ORG_NAME]");
    expect(desc).toContain("[REDACTED_CUSTOMER_NAME]");
    expect(desc).toContain("[REDACTED_API_KEY_SK]");
  });

  test("GET/POST /api/policy hot-toggles strict_all_prices and header overrides cleanly", async () => {
    const routes = createApiRoutes();
    const r0 = await routes.request("/policy");
    expect(r0.status).toBe(200);
    expect(((await r0.json()) as { strict_all_prices: boolean }).strict_all_prices).toBe(false);

    const r1 = await routes.request("/policy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ strict_all_prices: true }),
    });
    expect(r1.status).toBe(200);
    expect(((await r1.json()) as { strict_all_prices: boolean }).strict_all_prices).toBe(true);
    expect(getEffectiveStrictAllPrices(null)).toBe(true);
    expect(getEffectiveStrictAllPrices("0")).toBe(false);
    expect(getEffectiveStrictAllPrices("1")).toBe(true);
  });
});
