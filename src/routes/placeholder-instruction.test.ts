import { afterEach, beforeEach, describe, expect, mock, test } from "bun:test";
import { Hono } from "hono";
import { getConfig } from "../config";
import { getLogger, Logger, normalizeRequestSource } from "../logging/logger";
import { PLACEHOLDER_INSTRUCTION } from "../masking/placeholder-instruction";
import { filterAllowlistedEntities, type PIIDetectionResult, PIIDetector } from "../pii/detect";

const noPII: PIIDetectionResult = {
  hasPII: false,
  spanEntities: [],
  allEntities: [],
  scanTimeMs: 0,
};

let nextPIIResult: PIIDetectionResult = noPII;

mock.module("../pii/detect", () => ({
  PIIDetector,
  filterAllowlistedEntities,
  getPIIDetector: () => ({
    analyzeRequest: () => Promise.resolve(nextPIIResult),
    detectPII: () => Promise.resolve([]),
    healthCheck: () => Promise.resolve(true),
  }),
}));

mock.module("../logging/logger", () => ({
  getLogger,
  Logger,
  logRequest: mock(() => {}),
  normalizeRequestSource,
}));

const { anthropicRoutes } = await import("./anthropic");
const { codexRoutes } = await import("./codex");
const { openaiRoutes } = await import("./openai");

const app = new Hono();
app.route("/openai", openaiRoutes);
app.route("/anthropic", anthropicRoutes);
app.route("/codex", codexRoutes);

const originalFetch = globalThis.fetch;
const config = getConfig();
const original = {
  mode: config.mode,
  local: config.local,
  masking: config.masking,
  secrets_detection: config.secrets_detection,
  providers: { ...config.providers },
};

const syntheticName = "Alice Example";
const piiPrompt = `Hello from ${syntheticName}`;
const piiHit: PIIDetectionResult = {
  hasPII: true,
  spanEntities: [
    [{ entity_type: "PERSON", start: 11, end: 11 + syntheticName.length, score: 0.99 }],
  ],
  allEntities: [{ entity_type: "PERSON", start: 11, end: 11 + syntheticName.length, score: 0.99 }],
  scanTimeMs: 1,
};

beforeEach(() => {
  nextPIIResult = noPII;
  config.mode = "mask";
  config.masking = {
    ...original.masking,
    placeholder_instruction: true,
    secrets_irreversible: true,
  };
  config.providers = {
    ...original.providers,
    anthropic: { ...original.providers.anthropic, api_key: "test-anthropic-token" },
  };
  config.secrets_detection = {
    ...original.secrets_detection,
    enabled: true,
    action: "mask",
    entities: ["API_KEY_SK"],
    scan_roles: ["user"],
  };
});

afterEach(() => {
  globalThis.fetch = originalFetch;
  config.mode = original.mode;
  config.local = original.local;
  config.masking = original.masking;
  config.secrets_detection = original.secrets_detection;
  config.providers = original.providers;
});

async function forwardedBody(path: string, body: object): Promise<Record<string, unknown>> {
  let forwarded: Record<string, unknown> = {};
  globalThis.fetch = (async (_target: string | URL | Request, init?: RequestInit) => {
    forwarded = JSON.parse(String(init?.body));
    return Response.json({ choices: [], content: [], output: [], input_tokens: 1 });
  }) as typeof fetch;

  const response = await app.request(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer client-token" },
    body: JSON.stringify({ model: "test-model", ...body }),
  });
  expect(response.status).toBe(200);
  return forwarded;
}

const messages = (content: string) => ({ messages: [{ role: "user", content }], max_tokens: 1 });
const input = (content: string) => ({ input: content });

const endpoints = [
  ["/openai/v1/chat/completions", messages],
  ["/openai/v1/responses", input],
  ["/anthropic/v1/messages", messages],
  ["/anthropic/v1/messages/count_tokens", messages],
  ["/codex/responses", input],
] as const;

describe("masking.placeholder_instruction", () => {
  test.each(endpoints)(
    "%s forwards the note with reversible masked content",
    async (path, body) => {
      nextPIIResult = piiHit;
      const forwarded = await forwardedBody(path, body(piiPrompt));
      const systemText =
        (forwarded.messages as Array<{ role: string; content: string }> | undefined)?.find(
          (message) => message.role === "system",
        )?.content ??
        forwarded.system ??
        forwarded.instructions;

      expect(systemText).toBe(PLACEHOLDER_INSTRUCTION);
      expect(JSON.stringify(forwarded)).not.toContain(syntheticName);
    },
  );

  test.each(endpoints)("%s omits the note when nothing was masked", async (path, body) => {
    const forwarded = await forwardedBody(path, body("Hello"));
    expect(JSON.stringify(forwarded)).not.toContain(PLACEHOLDER_INSTRUCTION);
  });

  test.each(endpoints)("%s omits the note when the setting is off", async (path, body) => {
    nextPIIResult = piiHit;
    config.masking = { ...config.masking, placeholder_instruction: false };
    const forwarded = await forwardedBody(path, body(piiPrompt));
    expect(JSON.stringify(forwarded)).not.toContain(PLACEHOLDER_INSTRUCTION);
  });

  test("/openai/v1/chat/completions omits the note when only irreversible secrets were masked", async () => {
    const secret = "sk-proj-abc123def456ghi789jkl012mno345pqr678stu901vwx";
    const forwarded = await forwardedBody(
      "/openai/v1/chat/completions",
      messages(`My key is ${secret}`),
    );
    expect(JSON.stringify(forwarded)).not.toContain(secret);
    expect(JSON.stringify(forwarded)).not.toContain(PLACEHOLDER_INSTRUCTION);
  });
});
