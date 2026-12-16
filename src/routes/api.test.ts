import { afterAll, afterEach, beforeAll, describe, expect, mock, test } from "bun:test";
import { Hono } from "hono";
import { getLogger, Logger, normalizeRequestSource } from "../logging/logger";
import { getConversationStore } from "../masking/conversation-store";
import type { PIIEntity } from "../pii/detect";

const mockDetectPII = mock<(text: string) => Promise<PIIEntity[]>>(() => Promise.resolve([]));

// Mock the logger to avoid database operations
mock.module("../logging/logger", () => ({
  getLogger,
  Logger,
  logRequest: mock(() => {}),
  normalizeRequestSource,
}));

// Enable every secret type so the ordering test doesn't depend on the ambient config.
const realConfig = await import("../config");
const origGetConfig = realConfig.getConfig;
const origSetPersistentPolicy = realConfig.setPersistentStrictAllPrices;
const baseConfig = origGetConfig();
const testConfig: import("../config").Config = {
  ...baseConfig,
  server: { ...baseConfig.server },
  dashboard: { ...baseConfig.dashboard },
  // Pin detection on so the detector mock is consumed regardless of config.yaml.
  pii_detection: { ...baseConfig.pii_detection, enabled: true, strict_all_prices: false },
  conversation_persistence: { ...baseConfig.conversation_persistence },
  masking: {
    ...baseConfig.masking,
    secrets_irreversible: true,
    non_restorable_types: ["COMMON_SECRET"],
    mask_tool_descriptions: true,
  },
  secrets_detection: {
    ...baseConfig.secrets_detection,
    enabled: true,
    entities: [...realConfig.SecretEntityTypes],
  },
};
let useTestConfig = true;
mock.module("../config", () => ({
  ...realConfig,
  getConfig: () => (useTestConfig ? testConfig : origGetConfig()),
  setPersistentStrictAllPrices: (value: boolean) =>
    useTestConfig ? realConfig.setRuntimeStrictAllPrices(value) : origSetPersistentPolicy(value),
}));

// Import after mocks are set up
const { createApiRoutes } = await import("./api");

const originalMasking = {
  ...testConfig.masking,
  allowlist: [...testConfig.masking.allowlist],
  denylist: [...testConfig.masking.denylist],
};

beforeAll(() => {
  useTestConfig = true;
});

afterAll(() => {
  useTestConfig = false;
  realConfig.setRuntimeStrictAllPrices(null);
});

afterEach(() => {
  realConfig.setRuntimeStrictAllPrices(null);
  delete testConfig.server.policy_token;
  delete testConfig.dashboard.auth;
  testConfig.pii_detection.strict_all_prices = false;
  testConfig.conversation_persistence = { ...baseConfig.conversation_persistence };
  getConversationStore().clear();
  testConfig.masking = {
    ...originalMasking,
    allowlist: [...originalMasking.allowlist],
    denylist: [...originalMasking.denylist],
  };
});

const app = new Hono();
app.route(
  "/api",
  createApiRoutes(() => ({ detectPII: mockDetectPII })),
);

describe("POST /api/mask", () => {
  test("reports field paths for invalid masking options", async () => {
    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: "Hello",
        startFrom: { PERSON: "invalid" },
        detect: ["invalid"],
      }),
    });

    expect(res.status).toBe(400);
    const body = (await res.json()) as {
      error: { type: string; details: { path: string; message: string }[] };
    };
    expect(body.error.type).toBe("validation_error");
    expect(body.error.details).toEqual([
      { path: "startFrom.PERSON", message: expect.any(String) },
      { path: "detect.0", message: expect.any(String) },
    ]);
  });

  test("returns 400 for missing text", async () => {
    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });

    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { type: string } };
    expect(body.error.type).toBe("validation_error");
  });

  test("returns 400 for empty text", async () => {
    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "" }),
    });

    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { type: string } };
    expect(body.error.type).toBe("validation_error");
  });

  test("returns 400 for whitespace-only text", async () => {
    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "   " }),
    });

    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { type: string } };
    expect(body.error.type).toBe("validation_error");
  });

  test("returns masked text with no PII detected", async () => {
    mockDetectPII.mockResolvedValueOnce([]);

    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "Hello world" }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      masked: string;
      context: Record<string, string>;
      entities: unknown[];
    };
    expect(body.masked).toBe("Hello world");
    expect(body.context).toEqual({});
    expect(body.entities).toEqual([]);
  });

  test("preserves leading and trailing whitespace in masked text", async () => {
    const text = "  John Smith lives in Berlin\n\n";
    mockDetectPII.mockResolvedValueOnce([{ entity_type: "PERSON", start: 2, end: 12, score: 0.9 }]);

    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
    });

    expect(res.status).toBe(200);
    expect(mockDetectPII).toHaveBeenLastCalledWith(text);
    const body = (await res.json()) as { masked: string; context: Record<string, string> };
    expect(body.masked).toBe("  [[PERSON_1]] lives in Berlin\n\n");
    expect(body.context["[[PERSON_1]]"]).toBe("John Smith");
  });

  test("masks PII entities", async () => {
    mockDetectPII.mockResolvedValueOnce([
      { entity_type: "EMAIL_ADDRESS", start: 6, end: 22, score: 0.9 },
    ]);

    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "Email john@example.com here" }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      masked: string;
      context: Record<string, string>;
      counters: Record<string, number>;
      entities: { type: string; placeholder: string }[];
    };
    expect(body.masked).toBe("Email [[EMAIL_ADDRESS_1]] here");
    expect(body.context["[[EMAIL_ADDRESS_1]]"]).toBe("john@example.com");
    expect(body.counters.EMAIL_ADDRESS).toBe(1);
    expect(body.entities).toHaveLength(1);
    expect(body.entities[0].type).toBe("EMAIL_ADDRESS");
  });

  test("masks configured denylist patterns", async () => {
    const previousDenylist = testConfig.masking.denylist;
    testConfig.masking.denylist = [
      { pattern: "ProjectX", type: "PROJECT_NAME", regex: false },
      { pattern: "CUST-\\d{6}", type: "CUSTOMER_ID", regex: true },
    ];
    mockDetectPII.mockResolvedValueOnce([]);

    try {
      const res = await app.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: "ProjectX customer CUST-123456" }),
      });

      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        masked: string;
        context: Record<string, string>;
        entities: { type: string; placeholder: string }[];
      };
      expect(body.masked).toBe("[[PROJECT_NAME_1]] customer [[CUSTOMER_ID_1]]");
      expect(body.context["[[PROJECT_NAME_1]]"]).toBe("ProjectX");
      expect(body.context["[[CUSTOMER_ID_1]]"]).toBe("CUST-123456");
      expect(body.entities).toEqual([
        { type: "PROJECT_NAME", placeholder: "[[PROJECT_NAME_1]]" },
        { type: "CUSTOMER_ID", placeholder: "[[CUSTOMER_ID_1]]" },
      ]);
    } finally {
      testConfig.masking.denylist = previousDenylist;
    }
  });

  test("denylist match inside a detected entity does not leak the rest of it", async () => {
    const previousDenylist = testConfig.masking.denylist;
    testConfig.masking.denylist = [{ pattern: "ProjectX", type: "PROJECT_NAME", regex: false }];
    mockDetectPII.mockResolvedValueOnce([
      { entity_type: "EMAIL_ADDRESS", start: 6, end: 23, score: 0.95 },
    ]);

    try {
      const res = await app.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: "Email ProjectX@corp.com" }),
      });

      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        masked: string;
        context: Record<string, string>;
        entities: { type: string; placeholder: string }[];
      };
      expect(body.masked).toBe("Email [[EMAIL_ADDRESS_1]]");
      expect(body.context["[[EMAIL_ADDRESS_1]]"]).toBe("ProjectX@corp.com");
      expect(body.entities).toEqual([
        { type: "EMAIL_ADDRESS", placeholder: "[[EMAIL_ADDRESS_1]]" },
      ]);
    } finally {
      testConfig.masking.denylist = previousDenylist;
    }
  });

  test("respects startFrom counters", async () => {
    mockDetectPII.mockResolvedValueOnce([
      { entity_type: "EMAIL_ADDRESS", start: 0, end: 16, score: 0.9 },
    ]);

    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: "jane@example.com",
        startFrom: { EMAIL_ADDRESS: 5 },
      }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      masked: string;
      counters: Record<string, number>;
    };
    expect(body.masked).toBe("[[EMAIL_ADDRESS_6]]");
    expect(body.counters.EMAIL_ADDRESS).toBe(6);
  });

  test("respects detect parameter for PII only", async () => {
    mockDetectPII.mockResolvedValueOnce([]);

    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: "Test text",
        detect: ["pii"],
      }),
    });

    expect(res.status).toBe(200);
    expect(mockDetectPII).toHaveBeenCalled();
  });

  test("masks secrets irreversibly by default when detected", async () => {
    // Skip PII detection
    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----",
        detect: ["secrets"],
      }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      masked: string;
      context: Record<string, string>;
      entities: { type: string; placeholder: string }[];
    };
    expect(body.masked).toContain("[REDACTED_PEM_PRIVATE_KEY]");
    expect(body.context).toEqual({});
    expect(body.entities.some((e) => e.type === "PEM_PRIVATE_KEY")).toBe(true);
  });

  test("returns counters for multi-turn support", async () => {
    mockDetectPII.mockResolvedValueOnce([
      { entity_type: "PERSON", start: 0, end: 4, score: 0.9 },
      { entity_type: "EMAIL_ADDRESS", start: 5, end: 21, score: 0.9 },
    ]);

    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "John john@example.com" }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      counters: Record<string, number>;
    };
    expect(body.counters.PERSON).toBe(1);
    expect(body.counters.EMAIL_ADDRESS).toBe(1);
  });

  test("masks both PII and secrets in single request (PII restorable, secrets irreversible)", async () => {
    mockDetectPII.mockResolvedValueOnce([
      { entity_type: "EMAIL_ADDRESS", start: 8, end: 24, score: 0.9 },
    ]);

    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: "Contact john@example.com with key -----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----",
      }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      masked: string;
      context: Record<string, string>;
      entities: { type: string; placeholder: string }[];
    };

    // Both PII and secrets should be masked
    expect(body.masked).toContain("[[EMAIL_ADDRESS_1]]");
    expect(body.masked).toContain("[REDACTED_PEM_PRIVATE_KEY]");

    // Context contains restorable PII only; secret NEVER enters restore map
    expect(body.context["[[EMAIL_ADDRESS_1]]"]).toBe("john@example.com");
    expect(Object.keys(body.context)).toEqual(["[[EMAIL_ADDRESS_1]]"]);

    // Entities should include both types
    expect(body.entities.some((e) => e.type === "EMAIL_ADDRESS")).toBe(true);
    expect(body.entities.some((e) => e.type === "PEM_PRIVATE_KEY")).toBe(true);
  });

  test("masks a connection string as a secret even when a PII email span overlaps it", async () => {
    // Mock mirrors the real email detector: matches only if the email survived (i.e. secrets ran first).
    mockDetectPII.mockImplementationOnce((text: string) => {
      const m = text.match(/[\w.+-]+@[\w.-]+\.\w+/);
      return Promise.resolve(
        m && m.index !== undefined
          ? [
              {
                entity_type: "EMAIL_ADDRESS",
                start: m.index,
                end: m.index + m[0].length,
                score: 0.9,
              },
            ]
          : [],
      );
    });

    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: "Connection: postgres://admin:S3cretPass@db.example.com:5432/appdb",
      }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      masked: string;
      entities: { type: string }[];
    };
    expect(body.masked).toContain("[REDACTED_CONNECTION_STRING]");
    expect(body.entities.some((e) => e.type === "CONNECTION_STRING")).toBe(true);
    expect(body.masked).not.toContain("[[EMAIL_ADDRESS");
    expect(body.entities.some((e) => e.type === "EMAIL_ADDRESS")).toBe(false);
  });

  test("denylist does not corrupt an existing secret placeholder", async () => {
    const previousDenylist = testConfig.masking.denylist;
    testConfig.masking.denylist = [{ pattern: "REDACTED", type: "WORD", regex: false }];
    mockDetectPII.mockResolvedValueOnce([]);

    try {
      const res = await app.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: "Connection: postgres://admin:S3cretPass@db.example.com:5432/appdb",
        }),
      });

      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        masked: string;
        context: Record<string, string>;
        entities: { type: string }[];
      };
      expect(body.masked).toContain("[REDACTED_CONNECTION_STRING]");
      expect(body.masked).not.toContain("[[WORD");
      expect(body.entities.some((e) => e.type === "WORD")).toBe(false);
      expect(body.context).toEqual({});
    } finally {
      testConfig.masking.denylist = previousDenylist;
    }
  });

  test("masks a detector fragment beside a secret placeholder without corrupting it", async () => {
    const connectionString = "postgres://admin:S3cretPass@db.example.com:5432/appdb";
    mockDetectPII.mockImplementationOnce((text: string) => {
      expect(text).toBe("hunter2 [REDACTED_CONNECTION_STRING]");
      return Promise.resolve([
        {
          entity_type: "PERSON",
          start: 0,
          end: text.length,
          score: 0.93,
        },
      ]);
    });

    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: `hunter2 ${connectionString}` }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      masked: string;
      context: Record<string, string>;
      entities: { type: string; placeholder: string }[];
    };
    expect(body.masked).toBe("[[PERSON_1]][REDACTED_CONNECTION_STRING]");
    expect(body.context["[[PERSON_1]]"]).toBe("hunter2 ");
    expect(Object.keys(body.context)).toEqual(["[[PERSON_1]]"]);
    expect(body.entities).toContainEqual({
      type: "CONNECTION_STRING",
      placeholder: "[REDACTED_CONNECTION_STRING]",
    });
    expect(body.entities).toContainEqual({ type: "PERSON", placeholder: "[[PERSON_1]]" });
  });

  test("returns 400 for malformed JSON", async () => {
    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "not valid json",
    });

    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { type: string } };
    expect(body.error.type).toBe("validation_error");
  });

  test("returns 503 when PII detection fails", async () => {
    mockDetectPII.mockRejectedValueOnce(new Error("Detector connection failed"));

    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "Contact john@example.com" }),
    });

    expect(res.status).toBe(503);
    const body = (await res.json()) as {
      error: { type: string; message: string; details: { message: string }[] };
    };
    expect(body.error.type).toBe("detection_error");
    expect(body.error.message).toBe("PII detection failed");
    expect(body.error.details[0].message).toBe("Detector connection failed");
  });

  test("respects multiple entity types in startFrom", async () => {
    mockDetectPII.mockResolvedValueOnce([
      { entity_type: "PERSON", start: 0, end: 4, score: 0.9 },
      { entity_type: "EMAIL_ADDRESS", start: 5, end: 21, score: 0.9 },
    ]);

    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: "John john@example.com",
        startFrom: { PERSON: 3, EMAIL_ADDRESS: 7 },
      }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      masked: string;
      counters: Record<string, number>;
    };
    expect(body.masked).toContain("[[PERSON_4]]");
    expect(body.masked).toContain("[[EMAIL_ADDRESS_8]]");
    expect(body.counters.PERSON).toBe(4);
    expect(body.counters.EMAIL_ADDRESS).toBe(8);
  });

  test("skips both detections when detect is empty array", async () => {
    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: "john@example.com -----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----",
        detect: [],
      }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      masked: string;
      entities: unknown[];
    };
    // Nothing should be masked when detect is empty
    expect(body.masked).toContain("john@example.com");
    expect(body.masked).toContain("-----BEGIN RSA PRIVATE KEY-----");
    expect(body.entities).toHaveLength(0);
  });

  test("does not allow per-request header or body to downgrade admin strict_all_prices", async () => {
    realConfig.setRuntimeStrictAllPrices(true);
    mockDetectPII.mockResolvedValueOnce([]);

    const res = await app.request("/api/mask", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-PasteGuard-Strict-Prices": "0",
      },
      body: JSON.stringify({
        text: "公开售价 29.99美元",
        strict_all_prices: false,
      }),
    });

    expect(res.status).toBe(200);
    expect(mockDetectPII).toHaveBeenLastCalledWith("公开售价 29.99美元", {
      strictAllPrices: true,
    });
  });

  test("allowlist overrides exact denylist hits without leaking longer entities", async () => {
    testConfig.masking.allowlist = [
      { pattern: "ALT", regex: false },
      { pattern: "CTR", regex: false },
      { pattern: "SKU-\\d+", regex: true },
      { pattern: "\\bPART-[A-Za-z0-9_-]{3,}\\b", regex: true },
    ];
    testConfig.masking.denylist = [
      { pattern: "(?<![A-Za-z0-9])ALT(?![A-Za-z0-9])", type: "CUSTOMER_NAME", regex: true },
      { pattern: "CTR", type: "CUSTOMER_NAME", regex: false },
      { pattern: "SKU-123", type: "CUSTOMER_NAME", regex: false },
      { pattern: "PART-ABC", type: "CUSTOMER_NAME", regex: false },
      { pattern: "ALT SYNTHETIC VENDOR 01", type: "CUSTOMER_NAME", regex: false },
      { pattern: "SYNACME", type: "CUSTOMER_NAME", regex: false },
    ];
    const input =
      "Check ALT, CTR, SKU-123, PART-ABC, REF_PART-ABC, ALT SYNTHETIC VENDOR 01, SYNACME, SYNTHETIC WALTER 01";
    const personStart = input.indexOf("SYNTHETIC WALTER 01");
    mockDetectPII.mockResolvedValueOnce([
      {
        entity_type: "PERSON",
        start: personStart,
        end: personStart + "SYNTHETIC WALTER 01".length,
        score: 0.95,
      },
    ]);

    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: input }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as { masked: string };
    expect(body.masked).toContain("ALT");
    expect(body.masked).toContain("CTR");
    expect(body.masked).toContain("SKU-123");
    expect(body.masked).toMatch(/\bPART-ABC\b/);
    expect(body.masked).toContain("REF_[[CUSTOMER_NAME_");
    expect(body.masked).not.toContain("REF_PART-ABC");
    expect(body.masked).not.toContain("ALT SYNTHETIC VENDOR 01");
    expect(body.masked).not.toContain("SYNACME");
    expect(body.masked).not.toContain("SYNTHETIC WALTER 01");
  });

  test("treats underscore as a word char for literal-only allowlist SKU-123 in REF_SKU-123", async () => {
    testConfig.masking.allowlist = [{ pattern: "SKU-123", regex: false }];
    testConfig.masking.denylist = [{ pattern: "SKU-123", type: "CUSTOMER_NAME", regex: false }];

    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "Check REF_SKU-123 and SKU-123" }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as { masked: string };
    expect(body.masked).toContain("REF_[[CUSTOMER_NAME_");
    expect(body.masked).not.toContain("REF_SKU-123");
    expect(body.masked).toMatch(/ and SKU-123$/);
  });
});

describe("GET/POST /api/policy security", () => {
  test("fails closed (403) when neither policy_token nor dashboard.auth is configured", async () => {
    const prevEnv = process.env.PASTEGUARD_POLICY_TOKEN;
    delete process.env.PASTEGUARD_POLICY_TOKEN;
    try {
      const res = await app.request("/api/policy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ strict_all_prices: true }),
      });
      expect(res.status).toBe(403);
    } finally {
      if (prevEnv !== undefined) process.env.PASTEGUARD_POLICY_TOKEN = prevEnv;
    }
  });

  test("rejects Origin and Sec-Fetch-Site: cross-site even with valid token", async () => {
    testConfig.server.policy_token = "strong-policy-token";

    const originRes = await app.request("/api/policy", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://attacker.example",
        Authorization: "Bearer strong-policy-token",
      },
      body: JSON.stringify({ strict_all_prices: true }),
    });
    expect(originRes.status).toBe(403);

    const crossSiteRes = await app.request("/api/policy", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Sec-Fetch-Site": "cross-site",
        Authorization: "Bearer strong-policy-token",
      },
      body: JSON.stringify({ strict_all_prices: true }),
    });
    expect(crossSiteRes.status).toBe(403);
  });

  test("accepts matching Bearer policy_token and rejects missing/wrong token (401)", async () => {
    testConfig.server.policy_token = "strong-policy-token";

    const missing = await app.request("/api/policy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ strict_all_prices: true }),
    });
    expect(missing.status).toBe(401);

    const wrong = await app.request("/api/policy", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer wrong-token",
      },
      body: JSON.stringify({ strict_all_prices: true }),
    });
    expect(wrong.status).toBe(401);

    const valid = await app.request("/api/policy", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer strong-policy-token",
      },
      body: JSON.stringify({ strict_all_prices: true }),
    });
    expect(valid.status).toBe(200);
    expect(await valid.json()).toEqual({
      strict_all_prices: true,
      redaction_mode: "strict_all_prices",
    });
  });

  test("accepts matching PASTEGUARD_POLICY_TOKEN env var", async () => {
    const prevEnv = process.env.PASTEGUARD_POLICY_TOKEN;
    process.env.PASTEGUARD_POLICY_TOKEN = "env-policy-token-xyz";
    try {
      const valid = await app.request("/api/policy", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer env-policy-token-xyz",
        },
        body: JSON.stringify({ strict_all_prices: true }),
      });
      expect(valid.status).toBe(200);
    } finally {
      if (prevEnv === undefined) delete process.env.PASTEGUARD_POLICY_TOKEN;
      else process.env.PASTEGUARD_POLICY_TOKEN = prevEnv;
    }
  });

  test("accepts matching dashboard.auth Basic Auth and rejects wrong password (401)", async () => {
    testConfig.dashboard.auth = { username: "admin", password: "dashboard-secret-password" };

    const wrongBasic = `Basic ${Buffer.from("admin:wrong").toString("base64")}`;
    const denied = await app.request("/api/policy", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: wrongBasic,
      },
      body: JSON.stringify({ strict_all_prices: true }),
    });
    expect(denied.status).toBe(401);

    const validBasic = `Basic ${Buffer.from("admin:dashboard-secret-password").toString("base64")}`;
    const ok = await app.request("/api/policy", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: validBasic,
      },
      body: JSON.stringify({ strict_all_prices: true }),
    });
    expect(ok.status).toBe(200);
  });

  test("POST /api/policy/reload enforces fail-closed auth, reloads denylist into /api/mask, and preserves strict policy", async () => {
    const { mkdtempSync, rmSync, writeFileSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");

    const prevEnv = process.env.PASTEGUARD_POLICY_TOKEN;
    delete process.env.PASTEGUARD_POLICY_TOKEN;
    const dir = mkdtempSync(join(tmpdir(), "pasteguard-api-reload-"));
    const cfgPath = join(dir, "config.yaml");

    try {
      const unconfigured = await app.request("/api/policy/reload", { method: "POST" });
      expect(unconfigured.status).toBe(403);

      testConfig.server.policy_token = "reload-secret-token";
      const crossSite = await app.request("/api/policy/reload", {
        method: "POST",
        headers: {
          Origin: "https://evil.example",
          Authorization: "Bearer reload-secret-token",
        },
      });
      expect(crossSite.status).toBe(403);

      const unauthorized = await app.request("/api/policy/reload", { method: "POST" });
      expect(unauthorized.status).toBe(401);

      writeFileSync(
        cfgPath,
        `
mode: mask
providers: {}
server:
  policy_token: reload-secret-token
pii_detection:
  detector_url: http://localhost:5002
  strict_all_prices: false
masking:
  denylist:
    - pattern: "测试新增供应商丙"
      type: SUPPLIER_NAME
      regex: false
`,
      );

      realConfig.setRuntimeStrictAllPrices(true);
      const reloadApp = new Hono();
      reloadApp.route(
        "/api",
        createApiRoutes(
          () => ({ detectPII: mockDetectPII }),
          () => {
            const reloaded = realConfig.loadConfig(cfgPath);
            testConfig.masking = reloaded.masking;
            return reloaded;
          },
        ),
      );

      const okRes = await reloadApp.request("/api/policy/reload", {
        method: "POST",
        headers: { Authorization: "Bearer reload-secret-token" },
      });
      expect(okRes.status).toBe(200);
      expect(await okRes.json()).toEqual({
        ok: true,
        reloaded: true,
        denylist_count: 1,
        allowlist_count: 1,
        entities_count: 18,
        strict_all_prices: true,
      });

      const policyRes = await reloadApp.request("/api/policy");
      expect(policyRes.status).toBe(200);
      expect(await policyRes.json()).toMatchObject({
        strict_all_prices: true,
        denylist_count: 1,
        allowlist_count: 1,
      });

      const maskRes = await reloadApp.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: "请核对测试新增供应商丙的报价" }),
      });
      expect(maskRes.status).toBe(200);
      const maskBody = (await maskRes.json()) as { masked: string };
      expect(maskBody.masked).not.toContain("测试新增供应商丙");
      expect(maskBody.masked).toContain("[[SUPPLIER_NAME_");

      // Invalid reload preserves previous working config and hides disk error details
      const failApp = new Hono();
      failApp.route(
        "/api",
        createApiRoutes(
          () => ({ detectPII: mockDetectPII }),
          () => {
            throw new Error("/secret/path/config.yaml failed");
          },
        ),
      );
      const failRes = await failApp.request("/api/policy/reload", {
        method: "POST",
        headers: { Authorization: "Bearer reload-secret-token" },
      });
      expect(failRes.status).toBe(500);
      const failBody = (await failRes.json()) as { error: { message: string; type: string } };
      expect(failBody.error).toEqual({
        message: "Failed to reload configuration",
        type: "config_reload_error",
      });
      expect(testConfig.masking.denylist).toHaveLength(1);
    } finally {
      if (prevEnv !== undefined) process.env.PASTEGUARD_POLICY_TOKEN = prevEnv;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("POST /api/mask protects ~/.hermes/profiles/<name> as single reversible LOCAL_PROFILE_PATH without denylist splitting", async () => {
    testConfig.masking.denylist = [
      { pattern: "\\bacme\\b", type: "CUSTOMER_NAME", regex: true, case_insensitive: true },
    ];
    mockDetectPII.mockResolvedValueOnce([
      { entity_type: "PERSON", start: 12, end: 17, score: 0.99 },
    ]);

    const res = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: "Read /Users/alice/.hermes/profiles/acme/cache/documents/spec.pdf for Acme Corp",
      }),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      masked: string;
      context: Record<string, string>;
    };
    expect(body.masked).toMatch(
      /^Read \[\[LOCAL_PROFILE_PATH_[0-9a-f]+\]\]\/cache\/documents\/spec\.pdf for \[\[CUSTOMER_NAME_[0-9a-f]+\]\] Corp$/,
    );
    expect(body.masked).not.toContain("alice");
    expect(body.masked).not.toContain("/acme/");
    expect(Object.values(body.context)).toContain("/Users/alice/.hermes/profiles/acme");
    expect(Object.values(body.context)).toContain("Acme");
  });

  describe("conversation_id persistence", () => {
    test("ignores conversation_id when conversation_persistence is disabled", async () => {
      testConfig.conversation_persistence.enabled = false;
      mockDetectPII.mockResolvedValueOnce([
        { entity_type: "EMAIL_ADDRESS", start: 8, end: 24, score: 0.9 },
      ]);
      mockDetectPII.mockResolvedValueOnce([
        { entity_type: "EMAIL_ADDRESS", start: 8, end: 24, score: 0.9 },
      ]);

      const first = await app.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: "Contact john@example.com", conversation_id: "conv-off" }),
      });
      const second = await app.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: "Contact jane@example.com", conversation_id: "conv-off" }),
      });

      expect(first.status).toBe(200);
      expect(second.status).toBe(200);
      const secondBody = (await second.json()) as {
        masked: string;
        context: Record<string, string>;
        counters: Record<string, number>;
      };
      expect(secondBody.masked).toBe("Contact [[EMAIL_ADDRESS_1]]");
      expect(secondBody.context).toEqual({ "[[EMAIL_ADDRESS_1]]": "jane@example.com" });
      expect(secondBody.counters).toEqual({ EMAIL_ADDRESS: 1 });
    });

    test("reuses placeholders and continues counters across requests with same conversation_id", async () => {
      testConfig.conversation_persistence.enabled = true;
      mockDetectPII.mockResolvedValueOnce([
        { entity_type: "EMAIL_ADDRESS", start: 8, end: 24, score: 0.9 },
      ]);
      mockDetectPII.mockResolvedValueOnce([
        { entity_type: "EMAIL_ADDRESS", start: 5, end: 21, score: 0.9 },
        { entity_type: "EMAIL_ADDRESS", start: 26, end: 42, score: 0.9 },
      ]);

      const first = await app.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: "Contact john@example.com", conversation_id: "conv-1" }),
      });
      expect(first.status).toBe(200);
      const firstBody = (await first.json()) as {
        masked: string;
        context: Record<string, string>;
        counters: Record<string, number>;
        entities: { type: string; placeholder: string }[];
      };
      expect(firstBody.masked).toBe("Contact [[EMAIL_ADDRESS_1]]");
      expect(firstBody.entities).toEqual([
        { type: "EMAIL_ADDRESS", placeholder: "[[EMAIL_ADDRESS_1]]" },
      ]);

      const second = await app.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: "Also jane@example.com and john@example.com",
          conversation_id: "conv-1",
        }),
      });
      expect(second.status).toBe(200);
      const secondBody = (await second.json()) as {
        masked: string;
        context: Record<string, string>;
        counters: Record<string, number>;
        entities: { type: string; placeholder: string }[];
      };
      expect(secondBody.masked).toBe("Also [[EMAIL_ADDRESS_2]] and [[EMAIL_ADDRESS_1]]");
      expect(secondBody.context).toEqual({
        "[[EMAIL_ADDRESS_1]]": "john@example.com",
        "[[EMAIL_ADDRESS_2]]": "jane@example.com",
      });
      expect(secondBody.counters).toEqual({ EMAIL_ADDRESS: 2 });
      expect(secondBody.entities).toEqual([
        { type: "EMAIL_ADDRESS", placeholder: "[[EMAIL_ADDRESS_1]]" },
        { type: "EMAIL_ADDRESS", placeholder: "[[EMAIL_ADDRESS_2]]" },
      ]);
    });

    test("startFrom only raises counters and large values do not hang", async () => {
      testConfig.conversation_persistence.enabled = true;
      mockDetectPII.mockResolvedValueOnce([
        { entity_type: "PERSON", start: 0, end: 5, score: 0.9 },
      ]);
      mockDetectPII.mockResolvedValueOnce([
        { entity_type: "PERSON", start: 0, end: 3, score: 0.9 },
      ]);

      await app.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: "Alice",
          conversation_id: "conv-start",
          startFrom: { PERSON: 5 },
        }),
      });

      const lower = await app.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: "Bob",
          conversation_id: "conv-start",
          startFrom: { PERSON: 1 },
        }),
      });
      expect(lower.status).toBe(200);
      const lowerBody = (await lower.json()) as {
        masked: string;
        counters: Record<string, number>;
      };
      expect(lowerBody.masked).toBe("[[PERSON_7]]");
      expect(lowerBody.counters.PERSON).toBe(7);

      // Large startFrom (>= 2^53) must complete immediately without looping over counter range
      mockDetectPII.mockResolvedValueOnce([
        { entity_type: "PERSON", start: 0, end: 4, score: 0.9 },
      ]);
      const huge = await app.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: "Dave",
          startFrom: { PERSON: 2 ** 53 },
        }),
      });
      expect(huge.status).toBe(200);
      const hugeBody = (await huge.json()) as { entities: { type: string; placeholder: string }[] };
      expect(hugeBody.entities).toHaveLength(1);
      expect(hugeBody.entities[0].type).toBe("PERSON");
    });

    test("keeps secrets irreversible across turns while reporting them in entities each turn", async () => {
      testConfig.conversation_persistence.enabled = true;
      const pem1 = "-----BEGIN RSA PRIVATE KEY-----\nMIIE111...\n-----END RSA PRIVATE KEY-----";
      const pem2 = "-----BEGIN RSA PRIVATE KEY-----\nMIIE222...\n-----END RSA PRIVATE KEY-----";

      const first = await app.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: `Key1: ${pem1}`,
          conversation_id: "conv-secret",
          detect: ["secrets"],
        }),
      });
      const second = await app.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: `Key2: ${pem2}`,
          conversation_id: "conv-secret",
          detect: ["secrets"],
        }),
      });

      expect(first.status).toBe(200);
      expect(second.status).toBe(200);
      const secondBody = (await second.json()) as {
        masked: string;
        context: Record<string, string>;
        entities: { type: string; placeholder: string }[];
      };
      expect(secondBody.masked).toBe("Key2: [REDACTED_PEM_PRIVATE_KEY]");
      expect(secondBody.context).toEqual({});
      expect(secondBody.entities).toEqual([
        { type: "PEM_PRIVATE_KEY", placeholder: "[REDACTED_PEM_PRIVATE_KEY]" },
      ]);
    });

    test("rejects empty or overlong conversation_id", async () => {
      const emptyRes = await app.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: "Hello", conversation_id: "" }),
      });
      expect(emptyRes.status).toBe(400);

      const longRes = await app.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: "Hello", conversation_id: "a".repeat(257) }),
      });
      expect(longRes.status).toBe(400);
    });

    test("clears in-memory conversation state when POST /api/policy/reload disables persistence", async () => {
      testConfig.conversation_persistence.enabled = true;
      testConfig.server.policy_token = "reload-conv-token";
      mockDetectPII.mockResolvedValueOnce([
        { entity_type: "EMAIL_ADDRESS", start: 8, end: 24, score: 0.9 },
      ]);

      const first = await app.request("/api/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: "Contact john@example.com", conversation_id: "conv-reload" }),
      });
      expect(first.status).toBe(200);
      expect(getConversationStore().size).toBe(1);

      const reloadApp = new Hono();
      reloadApp.route(
        "/api",
        createApiRoutes(
          () => ({ detectPII: mockDetectPII }),
          () => {
            testConfig.conversation_persistence.enabled = false;
            return testConfig;
          },
        ),
      );
      const reloadRes = await reloadApp.request("/api/policy/reload", {
        method: "POST",
        headers: { Authorization: "Bearer reload-conv-token" },
      });
      expect(reloadRes.status).toBe(200);
      expect(getConversationStore().size).toBe(0);
    });
  });
});
