import { describe, expect, test } from "bun:test";
import { restorePlaceholders } from "../masking/context";
import { openaiExtractor } from "../masking/extractors/openai";
import type { OpenAIMessage, OpenAIRequest } from "../providers/openai/types";
import { createSecretsResultFromSpans } from "../test-utils/detection-results";
import type { SecretLocation } from "./detect";
import { createSecretsMaskingContext, maskRequest, maskSecrets } from "./mask";

const sampleSecret = "sk-proj-abc123def456ghi789jkl012mno345pqr678stu901vwx";
const stripeSecret = "sk_live_abc123def456ghi789jkl012";

/** Helper to create a minimal request from messages */
function createRequest(messages: OpenAIMessage[]): OpenAIRequest {
  return { model: "gpt-4", messages };
}

describe("secrets placeholder format (irreversible default)", () => {
  test("uses irreversible [REDACTED_<TYPE>] format by default and never enters restore map", () => {
    const text = `My API key is ${sampleSecret}`;
    const locations: SecretLocation[] = [
      { start: 14, end: 14 + sampleSecret.length, type: "API_KEY_SK" },
    ];
    const result = maskSecrets(text, locations);

    expect(result.masked).toBe("My API key is [REDACTED_API_KEY_SK]");
    expect(Object.keys(result.context.mapping)).toEqual([]);
    expect(result.context.irreversiblePlaceholders).toEqual(["[REDACTED_API_KEY_SK]"]);
    expect(restorePlaceholders(result.masked, result.context)).toBe(
      "My API key is [REDACTED_API_KEY_SK]",
    );
  });

  test("tracks counters per secret type while staying irreversible by default", () => {
    const anotherSecret = "sk-proj-xyz789abc123def456ghi789jkl012mno345pqr678";
    const text = `Key1: ${sampleSecret} Key2: ${anotherSecret}`;
    const locations: SecretLocation[] = [
      { start: 6, end: 6 + sampleSecret.length, type: "API_KEY_SK" },
      {
        start: 6 + sampleSecret.length + 7,
        end: 6 + sampleSecret.length + 7 + anotherSecret.length,
        type: "API_KEY_SK",
      },
    ];
    const result = maskSecrets(text, locations);

    expect(result.masked).toBe("Key1: [REDACTED_API_KEY_SK] Key2: [REDACTED_API_KEY_SK]");
    expect(result.context.counters.API_KEY_SK).toBe(2);
    expect(Object.keys(result.context.mapping)).toEqual([]);
  });

  test("tracks different secret types separately with irreversible placeholders", () => {
    const awsKey = "AKIAIOSFODNN7EXAMPLE";
    const text = `OpenAI: ${sampleSecret} AWS: ${awsKey}`;
    const locations: SecretLocation[] = [
      { start: 8, end: 8 + sampleSecret.length, type: "API_KEY_SK" },
      {
        start: 8 + sampleSecret.length + 6,
        end: 8 + sampleSecret.length + 6 + awsKey.length,
        type: "API_KEY_AWS",
      },
    ];
    const result = maskSecrets(text, locations);

    expect(result.masked).toContain("[REDACTED_API_KEY_SK]");
    expect(result.masked).toContain("[REDACTED_API_KEY_AWS]");
    expect(Object.keys(result.context.mapping)).toEqual([]);
  });

  test("masks sk_ prefix keys (Stripe) irreversibly by default", () => {
    const text = `Stripe key: ${stripeSecret}`;
    const locations: SecretLocation[] = [
      { start: 12, end: 12 + stripeSecret.length, type: "API_KEY_SK" },
    ];
    const result = maskSecrets(text, locations);

    expect(result.masked).toBe("Stripe key: [REDACTED_API_KEY_SK]");
    expect(result.context.mapping).toEqual({});
  });
});

describe("maskRequest with MessageSecretsResult (irreversible default)", () => {
  test("masks secrets irreversibly in multiple messages", () => {
    const request = createRequest([
      { role: "user", content: `My key is ${sampleSecret}` },
      { role: "assistant", content: "I'll help you with that." },
    ]);
    const detection = createSecretsResultFromSpans([
      [{ start: 10, end: 10 + sampleSecret.length, type: "API_KEY_SK" }],
      [],
    ]);

    const { masked, context } = maskRequest(request, detection, openaiExtractor);

    expect(masked.messages[0].content).toBe("My key is [REDACTED_API_KEY_SK]");
    expect(masked.messages[0].content).not.toContain(sampleSecret);
    expect(masked.messages[1].content).toBe("I'll help you with that.");
    expect(Object.keys(context.mapping)).toHaveLength(0);
    expect(context.irreversiblePlaceholders).toEqual(["[REDACTED_API_KEY_SK]"]);
  });

  test("masks repeated secrets across messages without storing them in restore map", () => {
    const request = createRequest([
      { role: "user", content: `Key1: ${sampleSecret}` },
      { role: "user", content: `Key2: ${sampleSecret}` },
    ]);
    const detection = createSecretsResultFromSpans([
      [{ start: 6, end: 6 + sampleSecret.length, type: "API_KEY_SK" }],
      [{ start: 6, end: 6 + sampleSecret.length, type: "API_KEY_SK" }],
    ]);

    const { masked, context } = maskRequest(request, detection, openaiExtractor);

    expect(masked.messages[0].content).toBe("Key1: [REDACTED_API_KEY_SK]");
    expect(masked.messages[1].content).toBe("Key2: [REDACTED_API_KEY_SK]");
    expect(Object.keys(context.mapping)).toHaveLength(0);
  });

  test("handles multimodal array content", () => {
    const request = createRequest([
      {
        role: "user",
        content: [
          { type: "text", text: `Key: ${sampleSecret}` },
          { type: "image_url", image_url: { url: "https://example.com/img.jpg" } },
        ],
      },
    ]);
    const detection = createSecretsResultFromSpans([
      [{ start: 5, end: 5 + sampleSecret.length, type: "API_KEY_SK" }],
    ]);

    const { masked } = maskRequest(request, detection, openaiExtractor);

    const content = masked.messages[0].content as Array<{ type: string; text?: string }>;
    expect(content[0].text).toBe("Key: [REDACTED_API_KEY_SK]");
    expect(content[1].type).toBe("image_url");
  });
});

describe("generic reversible helper (explicit irreversibleAll: false)", () => {
  test("supports sequential [[TYPE_N]] placeholders and roundtrip when explicitly requested", () => {
    const originalText = `
Here are my credentials:
OpenAI API Key: ${sampleSecret}
Please store them securely.
`;
    const locations: SecretLocation[] = [
      {
        start: originalText.indexOf(sampleSecret),
        end: originalText.indexOf(sampleSecret) + sampleSecret.length,
        type: "API_KEY_SK",
      },
    ];

    const { masked, context } = maskSecrets(originalText, locations, undefined, {
      irreversibleAll: false,
    });

    expect(masked).not.toContain(sampleSecret);
    expect(masked).toContain("[[API_KEY_SK_1]]");

    const restored = restorePlaceholders(masked, context);
    expect(restored).toBe(originalText);
  });

  test("reuses placeholder for duplicate values when explicitly reversible", () => {
    const text = `Key1: ${sampleSecret} Key2: ${sampleSecret}`;
    const locations: SecretLocation[] = [
      { start: 6, end: 6 + sampleSecret.length, type: "API_KEY_SK" },
      {
        start: 6 + sampleSecret.length + 7,
        end: 6 + sampleSecret.length * 2 + 7,
        type: "API_KEY_SK",
      },
    ];
    const result = maskSecrets(text, locations, undefined, { irreversibleAll: false });

    expect(result.masked).toBe("Key1: [[API_KEY_SK_1]] Key2: [[API_KEY_SK_1]]");
    expect(Object.keys(result.context.mapping)).toHaveLength(1);
  });

  test("preserves context across multiple calls when explicitly reversible", () => {
    const context = createSecretsMaskingContext();

    maskSecrets(
      `Key: ${sampleSecret}`,
      [{ start: 5, end: 5 + sampleSecret.length, type: "API_KEY_SK" }],
      context,
      { irreversibleAll: false },
    );

    const anotherSecret = "sk-proj-xyz789abc123def456ghi789jkl012mno345pqr678";
    const result2 = maskSecrets(
      `Another: ${anotherSecret}`,
      [{ start: 9, end: 9 + anotherSecret.length, type: "API_KEY_SK" }],
      context,
      { irreversibleAll: false },
    );

    expect(result2.masked).toBe("Another: [[API_KEY_SK_2]]");
    expect(Object.keys(context.mapping)).toHaveLength(2);
  });
});

describe("edge cases", () => {
  test("returns original text when no locations", () => {
    const text = "Hello world";
    const result = maskSecrets(text, []);
    expect(result.masked).toBe("Hello world");
    expect(Object.keys(result.context.mapping)).toHaveLength(0);
  });
});
