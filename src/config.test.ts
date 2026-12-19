import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  getConfig,
  getEffectivePolicyToken,
  getEffectiveStrictAllPrices,
  loadConfig,
  MAX_BUN_IDLE_TIMEOUT_SECONDS,
  reloadConfig,
  resolveServerIdleTimeout,
  setConfigForTest,
  setRuntimeStrictAllPrices,
} from "./config";

const baselineConfig = getConfig();

afterEach(() => {
  setRuntimeStrictAllPrices(null);
  setConfigForTest(baselineConfig);
});

function writeConfig(contents: string): string {
  const dir = mkdtempSync(join(tmpdir(), "pasteguard-config-test-"));
  const path = join(dir, "config.yaml");
  writeFileSync(path, contents);
  return path;
}

function cleanupConfig(path: string): void {
  rmSync(path.replace(/\/config\.yaml$/, ""), { recursive: true, force: true });
}

describe("config", () => {
  test("applies nested defaults when configuration sections are omitted", () => {
    const path = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.server).toEqual({ port: 3000, host: "0.0.0.0", request_timeout: 600 });
      expect(config.providers).toEqual({
        openai: { base_url: "https://api.openai.com/v1" },
        anthropic: { base_url: "https://api.anthropic.com" },
        codex: { base_url: "https://chatgpt.com/backend-api/codex" },
      });
      expect(config.masking).toEqual({
        show_markers: false,
        marker_text: "[protected]",
        non_restorable_types: ["COMMON_SECRET"],
        secrets_irreversible: true,
        mask_tool_descriptions: true,
        allowlist: [
          { pattern: "You are Claude Code, Anthropic's official CLI for Claude.", regex: false },
        ],
        denylist: [],
      });
      expect(config.pii_detection.entities).toEqual([
        "PERSON",
        "LOCATION",
        "EMAIL_ADDRESS",
        "PHONE_NUMBER",
        "CREDIT_CARD",
        "IBAN_CODE",
        "IP_ADDRESS",
        "VAT_CODE",
        "CN_RESIDENT_ID",
        "CN_USCC",
        "BANK_ACCOUNT",
        "COST_FLOOR",
        "SALARY",
        "COMMON_SECRET",
        "UNLISTED_ORG",
        "STORE_NAME",
        "CN_LANDLINE",
        "CN_ADDRESS",
      ]);
      expect(config.logging).toEqual({
        driver: "sqlite",
        database: "./data/pasteguard.db",
        retention_days: 30,
        log_masked_content: true,
      });
      expect(config.dashboard).toEqual({ enabled: false });
      expect(config.secrets_detection).toMatchObject({
        enabled: true,
        action: "mask",
        max_scan_chars: 200000,
        log_detected_types: true,
        scan_roles: ["user", "tool", "function", "mcp"],
      });
    } finally {
      cleanupConfig(path);
    }
  });

  test.each([
    ["omitted dashboard", "", false],
    ["empty dashboard", "dashboard: {}", false],
    ["explicitly disabled dashboard", "dashboard:\n  enabled: false", false],
    ["explicitly enabled dashboard", "dashboard:\n  enabled: true", true],
  ])("loads %s", (_label, dashboard, enabled) => {
    const path = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
${dashboard}
`);

    try {
      expect(loadConfig(path).dashboard.enabled).toBe(enabled);
    } finally {
      cleanupConfig(path);
    }
  });

  test("ships with the dashboard disabled in the example configuration", () => {
    expect(loadConfig("config.example.yaml").dashboard.enabled).toBe(false);
  });

  test("accepts a valid detector HTTP URL", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: https://detector.example.com
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.detector_url).toBe("https://detector.example.com");
    } finally {
      cleanupConfig(path);
    }
  });

  test("requires a detector URL", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  enabled: true
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("substitutes DETECTOR_URL from the environment", () => {
    const previousDetectorUrl = process.env.DETECTOR_URL;
    process.env.DETECTOR_URL = "http://detector.internal:7000";
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: \${DETECTOR_URL:-http://localhost:5002}
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.detector_url).toBe("http://detector.internal:7000");
    } finally {
      if (previousDetectorUrl === undefined) {
        delete process.env.DETECTOR_URL;
      } else {
        process.env.DETECTOR_URL = previousDetectorUrl;
      }
      cleanupConfig(path);
    }
  });

  test("rejects an invalid detector URL", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: not-a-url
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("uses the default Codex provider base URL", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.providers.codex.base_url).toBe("https://chatgpt.com/backend-api/codex");
    } finally {
      cleanupConfig(path);
    }
  });

  test("accepts a custom Codex provider base URL", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
  codex:
    base_url: http://localhost:4000/codex
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.providers.codex.base_url).toBe("http://localhost:4000/codex");
    } finally {
      cleanupConfig(path);
    }
  });

  test("enables all supported secret entity types by default", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.secrets_detection.entities).toEqual([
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
      ]);
    } finally {
      cleanupConfig(path);
    }
  });

  test("defaults PII and secrets scan roles to input-controlled content", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.scan_roles).toEqual(["user", "tool", "function", "mcp"]);
      expect(config.secrets_detection.scan_roles).toEqual(["user", "tool", "function", "mcp"]);
    } finally {
      cleanupConfig(path);
    }
  });

  test("falls back to default scan roles when configured empty", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
  scan_roles: []
secrets_detection:
  scan_roles: []
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.scan_roles).toEqual(["user", "tool", "function", "mcp"]);
      expect(config.secrets_detection.scan_roles).toEqual(["user", "tool", "function", "mcp"]);
    } finally {
      cleanupConfig(path);
    }
  });

  test("rejects unknown scan roles", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
  scan_roles:
    - users
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("accepts masking allowlist and denylist patterns", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
masking:
  allowlist:
    - "Acme Corp"
    - pattern: 'TEST-\\d+'
      regex: true
  denylist:
    - pattern: "ProjectX"
      type: PROJECT_NAME
    - pattern: 'CUST-\\d{6}'
      type: CUSTOMER_ID
      regex: true
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.masking.allowlist).toEqual([
        { pattern: "You are Claude Code, Anthropic's official CLI for Claude.", regex: false },
        { pattern: "Acme Corp", regex: false },
        { pattern: "TEST-\\d+", regex: true },
      ]);
      expect(config.masking.denylist).toEqual([
        { pattern: "ProjectX", type: "PROJECT_NAME", regex: false },
        { pattern: "CUST-\\d{6}", type: "CUSTOMER_ID", regex: true },
      ]);
    } finally {
      cleanupConfig(path);
    }
  });

  test("accepts phone regions as comma-separated config", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
  phone_regions: us,gb,in
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.phone_regions).toEqual(["US", "GB", "IN"]);
    } finally {
      cleanupConfig(path);
    }
  });

  test("defaults to international-only phone detection", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.phone_regions).toEqual([]);
    } finally {
      cleanupConfig(path);
    }
  });

  test("defaults PII detector timeout to 30 seconds", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.detector_timeout).toBe(30);
    } finally {
      cleanupConfig(path);
    }
  });

  test("accepts PII detector timeout override", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
  detector_timeout: \${DETECTOR_TIMEOUT:-300}
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.detector_timeout).toBe(300);
    } finally {
      cleanupConfig(path);
    }
  });

  test("defaults request logging to SQLite", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.logging.driver).toBe("sqlite");
      expect(config.logging.database).toBe("./data/pasteguard.db");
      expect(config.logging.postgres_url).toBeUndefined();
    } finally {
      cleanupConfig(path);
    }
  });

  test("accepts Postgres request logging config", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
logging:
  driver: postgres
  postgres_url: \${POSTGRES_URL:-postgres://pasteguard:pasteguard@localhost:5432/pasteguard}
`);

    try {
      const config = loadConfig(path);

      expect(config.logging.driver).toBe("postgres");
      expect(config.logging.postgres_url).toBe(
        "postgres://pasteguard:pasteguard@localhost:5432/pasteguard",
      );
    } finally {
      cleanupConfig(path);
    }
  });

  test("requires postgres_url for Postgres request logging", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
logging:
  driver: postgres
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("rejects invalid phone region codes", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
  phone_regions:
    - USA
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("rejects invalid masking allowlist regex patterns", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
masking:
  allowlist:
    - pattern: "[Acme"
      regex: true
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("rejects invalid masking denylist regex patterns", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
masking:
  denylist:
    - pattern: "[ProjectX"
      type: PROJECT_NAME
      regex: true
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("rejects denylist regex patterns that match the empty string", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
masking:
  denylist:
    - pattern: 'x*'
      type: NUM
      regex: true
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("rejects non-secret entity types in masking.non_restorable_types", () => {
    for (const badType of ["COST_FLOOR", "SALARY", "PERSON", "CN_USCC", "BANK_ACCOUNT"]) {
      const path = writeConfig(`
mode: mask
providers: {}
masking:
  non_restorable_types:
    - COMMON_SECRET
    - ${badType}
pii_detection:
  detector_url: http://localhost:5002
`);
      try {
        expect(() => loadConfig(path)).toThrow("Invalid configuration");
      } finally {
        cleanupConfig(path);
      }
    }
  });

  test("accepts secret entity types in masking.non_restorable_types", () => {
    const path = writeConfig(`
mode: mask
providers: {}
masking:
  non_restorable_types:
    - COMMON_SECRET
    - API_KEY_SK
    - CONNECTION_STRING
pii_detection:
  detector_url: http://localhost:5002
`);
    try {
      const config = loadConfig(path);
      expect(config.masking.non_restorable_types).toEqual([
        "COMMON_SECRET",
        "API_KEY_SK",
        "CONNECTION_STRING",
      ]);
    } finally {
      cleanupConfig(path);
    }
  });

  test("loads both example configs with 18 entities and secrets-only irreversible defaults", () => {
    for (const exampleFile of ["config.example.yaml", "config.zh-enterprise.example.yaml"]) {
      const cfg = loadConfig(exampleFile);
      expect(cfg.masking.secrets_irreversible).toBe(true);
      expect(cfg.masking.non_restorable_types).toEqual(["COMMON_SECRET"]);
      expect(cfg.masking.mask_tool_descriptions).toBe(true);
      expect(cfg.pii_detection.entities).toHaveLength(18);
      expect(cfg.pii_detection.entities).toContain("CN_USCC");
      expect(cfg.pii_detection.entities).toContain("COMMON_SECRET");
      expect(cfg.pii_detection.entities).toContain("CN_ADDRESS");
    }
  });

  test("resolves policy token from server.policy_token or PASTEGUARD_POLICY_TOKEN", () => {
    const prevEnv = process.env.PASTEGUARD_POLICY_TOKEN;
    const path = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
`);
    const pathWithToken = writeConfig(`
mode: mask
server:
  policy_token: yaml-policy-secret
providers: {}
pii_detection:
  detector_url: http://localhost:5002
`);
    try {
      delete process.env.PASTEGUARD_POLICY_TOKEN;
      const cfg = loadConfig(path);
      expect(getEffectivePolicyToken(cfg)).toBeUndefined();

      process.env.PASTEGUARD_POLICY_TOKEN = "env-policy-secret";
      expect(getEffectivePolicyToken(cfg)).toBe("env-policy-secret");

      const cfgWithToken = loadConfig(pathWithToken);
      expect(getEffectivePolicyToken(cfgWithToken)).toBe("yaml-policy-secret");
    } finally {
      if (prevEnv === undefined) delete process.env.PASTEGUARD_POLICY_TOKEN;
      else process.env.PASTEGUARD_POLICY_TOKEN = prevEnv;
      cleanupConfig(path);
      cleanupConfig(pathWithToken);
    }
  });

  test("strict_all_prices header can only escalate false->true and never downgrade true->false", () => {
    const strictPath = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
  strict_all_prices: true
`);
    const balancedPath = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
  strict_all_prices: false
`);
    try {
      const strictCfg = loadConfig(strictPath);
      expect(getEffectiveStrictAllPrices(null, strictCfg)).toBe(true);
      expect(getEffectiveStrictAllPrices("0", strictCfg)).toBe(true);
      expect(getEffectiveStrictAllPrices("false", strictCfg)).toBe(true);
      expect(getEffectiveStrictAllPrices("off", strictCfg)).toBe(true);

      const balancedCfg = loadConfig(balancedPath);
      expect(getEffectiveStrictAllPrices(null, balancedCfg)).toBe(false);
      expect(getEffectiveStrictAllPrices("1", balancedCfg)).toBe(true);
      expect(getEffectiveStrictAllPrices("true", balancedCfg)).toBe(true);
      expect(getEffectiveStrictAllPrices("on", balancedCfg)).toBe(true);
      expect(getEffectiveStrictAllPrices("0", balancedCfg)).toBe(false);

      // Admin runtime toggle to true cannot be downgraded by per-request header
      setRuntimeStrictAllPrices(true);
      expect(getEffectiveStrictAllPrices("0", balancedCfg)).toBe(true);
      expect(getEffectiveStrictAllPrices("false", balancedCfg)).toBe(true);

      // Admin runtime toggle back to false re-allows balanced default with opt-in escalation
      setRuntimeStrictAllPrices(false);
      expect(getEffectiveStrictAllPrices(null, balancedCfg)).toBe(false);
      expect(getEffectiveStrictAllPrices("1", balancedCfg)).toBe(true);
    } finally {
      cleanupConfig(strictPath);
      cleanupConfig(balancedPath);
    }
  });

  test("reloadConfig reloads YAML, preserves runtimeStrictAllPrices, and keeps previous config on error", () => {
    const { writeFileSync } = require("node:fs") as typeof import("node:fs");
    const path = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
  strict_all_prices: false
masking:
  denylist:
    - pattern: "测试客户甲"
      type: CUSTOMER_NAME
      regex: false
`);
    try {
      const first = reloadConfig(path);
      expect(first.masking.denylist).toHaveLength(1);
      expect(getConfig().masking.denylist).toHaveLength(1);

      setRuntimeStrictAllPrices(true);
      writeFileSync(
        path,
        `
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
  strict_all_prices: false
masking:
  denylist:
    - pattern: "测试客户甲"
      type: CUSTOMER_NAME
      regex: false
    - pattern: "测试供应商乙"
      type: SUPPLIER_NAME
      regex: false
`,
      );

      const second = reloadConfig();
      expect(second.masking.denylist).toHaveLength(2);
      expect(getEffectiveStrictAllPrices(null, second)).toBe(true);

      // Invalid regex fails validation and preserves previous valid config
      writeFileSync(
        path,
        `
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
masking:
  denylist:
    - pattern: "[unclosed"
      type: SUPPLIER_NAME
      regex: true
`,
      );
      expect(() => reloadConfig()).toThrow("Invalid configuration");
      expect(getConfig().masking.denylist).toHaveLength(2);
    } finally {
      setConfigForTest(baselineConfig);
      cleanupConfig(path);
    }
  });

  test("defaults conversation_persistence to disabled with 24h TTL and 10000 cap", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
`);
    try {
      const config = loadConfig(path);
      expect(config.conversation_persistence).toEqual({
        enabled: false,
        ttl_hours: 24,
        max_conversations: 10000,
      });
    } finally {
      cleanupConfig(path);
    }
  });

  test("accepts custom conversation_persistence config and rejects non-positive limits", () => {
    const validPath = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
conversation_persistence:
  enabled: true
  ttl_hours: 12
  max_conversations: 500
`);
    const invalidPath = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
conversation_persistence:
  enabled: true
  ttl_hours: 0
`);
    try {
      const config = loadConfig(validPath);
      expect(config.conversation_persistence).toEqual({
        enabled: true,
        ttl_hours: 12,
        max_conversations: 500,
      });
      expect(() => loadConfig(invalidPath)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(validPath);
      cleanupConfig(invalidPath);
    }
  });

  test("resolveServerIdleTimeout caps Bun idleTimeout at 255s and disables on 0", () => {
    expect(resolveServerIdleTimeout(600)).toBe(MAX_BUN_IDLE_TIMEOUT_SECONDS);
    expect(resolveServerIdleTimeout(180)).toBe(180);
    expect(resolveServerIdleTimeout(0)).toBe(0);
    expect(resolveServerIdleTimeout(-10)).toBe(0);
  });

  test("parses placeholder_instruction and denylist_scan_roles and rejects unknown roles", () => {
    const validPath = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
masking:
  placeholder_instruction: true
  denylist_scan_roles:
    - user
    - system
pii_detection:
  detector_url: http://localhost:5002
`);
    const invalidPath = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
masking:
  denylist_scan_roles:
    - unknown_role
pii_detection:
  detector_url: http://localhost:5002
`);
    try {
      const config = loadConfig(validPath);
      expect(config.masking.placeholder_instruction).toBe(true);
      expect(config.masking.denylist_scan_roles).toEqual(["user", "system"]);
      expect(() => loadConfig(invalidPath)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(validPath);
      cleanupConfig(invalidPath);
    }
  });
});
