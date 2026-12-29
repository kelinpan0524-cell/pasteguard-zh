import { describe, expect, test } from "bun:test";
import { getIrreversibleRedactions, restorePlaceholders } from "../masking/context";
import { openaiExtractor } from "../masking/extractors/openai";
import { type ResponsesRequest, responsesExtractor } from "../masking/extractors/responses";
import { collectToolDescriptionIrreversibleRedactions } from "../masking/tools-sanitizer";
import type { OpenAIMessage, OpenAIRequest } from "../providers/openai/types";
import { processSecretsRequest } from "../secrets/request";
import { createPIIResultFromSpans } from "../test-utils/detection-results";
import type { PIIEntity } from "./detect";
import { mask, maskRequest } from "./mask";

/** Helper to create a minimal request from messages */
function createRequest(messages: OpenAIMessage[]): OpenAIRequest {
  return { model: "gpt-4", messages };
}

describe("PII placeholder format", () => {
  test("uses [[TYPE_N]] format", () => {
    const entities: PIIEntity[] = [{ entity_type: "EMAIL_ADDRESS", start: 0, end: 16, score: 1.0 }];
    const result = mask("john@example.com", entities);

    expect(result.masked).toBe("[[EMAIL_ADDRESS_1]]");
  });

  test("increments counter per entity type", () => {
    const entities: PIIEntity[] = [
      { entity_type: "EMAIL_ADDRESS", start: 0, end: 7, score: 1.0 },
      { entity_type: "EMAIL_ADDRESS", start: 12, end: 19, score: 1.0 },
    ];

    const result = mask("a@b.com and c@d.com", entities);

    expect(result.masked).toBe("[[EMAIL_ADDRESS_1]] and [[EMAIL_ADDRESS_2]]");
  });

  test("tracks different entity types separately", () => {
    const entities: PIIEntity[] = [
      { entity_type: "PERSON", start: 0, end: 11, score: 0.9 },
      { entity_type: "EMAIL_ADDRESS", start: 13, end: 26, score: 1.0 },
    ];

    const result = mask("Hans Müller: hans@firma.de", entities);

    expect(result.masked).toBe("[[PERSON_1]]: [[EMAIL_ADDRESS_1]]");
  });
});

describe("maskRequest with PIIDetectionResult", () => {
  test("masks multiple messages using detection result", () => {
    const request = createRequest([
      { role: "user", content: "My email is test@example.com" },
      { role: "assistant", content: "Got it" },
      { role: "user", content: "Also john@test.com" },
    ]);

    // spanEntities[0] = first message, [1] = second message, [2] = third message
    const detection = createPIIResultFromSpans([
      [{ entity_type: "EMAIL_ADDRESS", start: 12, end: 28, score: 1.0 }],
      [],
      [{ entity_type: "EMAIL_ADDRESS", start: 5, end: 18, score: 1.0 }],
    ]);

    const { request: masked, context } = maskRequest(request, detection, openaiExtractor);

    expect(masked.messages[0].content).toBe("My email is [[EMAIL_ADDRESS_1]]");
    expect(masked.messages[1].content).toBe("Got it");
    expect(masked.messages[2].content).toBe("Also [[EMAIL_ADDRESS_2]]");
    expect(context.mapping["[[EMAIL_ADDRESS_1]]"]).toBe("test@example.com");
    expect(context.mapping["[[EMAIL_ADDRESS_2]]"]).toBe("john@test.com");
  });

  test("handles multimodal content", () => {
    const request = createRequest([
      {
        role: "user",
        content: [
          { type: "text", text: "Contact john@test.com" },
          { type: "image_url", image_url: { url: "https://example.com/img.jpg" } },
        ],
      },
    ]);

    // One span for the text content (image is skipped)
    const detection = createPIIResultFromSpans([
      [{ entity_type: "EMAIL_ADDRESS", start: 8, end: 21, score: 1.0 }],
    ]);

    const { request: masked } = maskRequest(request, detection, openaiExtractor);

    const content = masked.messages[0].content as Array<{ type: string; text?: string }>;
    expect(content[0].text).toBe("Contact [[EMAIL_ADDRESS_1]]");
    expect(content[1].type).toBe("image_url");
  });
});

describe("PII conflict resolution", () => {
  test("handles overlapping entities with same start - keeps longer", () => {
    const text = "Given Eric's feedback";
    const entities: PIIEntity[] = [
      { entity_type: "PERSON", start: 6, end: 10, score: 0.85 },
      { entity_type: "PERSON", start: 6, end: 12, score: 0.8 },
    ];

    const { masked, context } = mask(text, entities);

    expect(masked).toBe("Given [[PERSON_1]] feedback");
    expect(context.mapping["[[PERSON_1]]"]).toBe("Eric's");
  });

  test("handles partially overlapping entities of same type - merges them", () => {
    const text = "Contact John Smith Jones please";
    const entities: PIIEntity[] = [
      { entity_type: "PERSON", start: 8, end: 18, score: 0.9 },
      { entity_type: "PERSON", start: 13, end: 25, score: 0.7 },
    ];

    const { masked } = mask(text, entities);

    expect(masked).toBe("Contact [[PERSON_1]]please");
  });

  test("keeps adjacent non-overlapping entities", () => {
    const text = "HansMüller";
    const entities: PIIEntity[] = [
      { entity_type: "PERSON", start: 0, end: 4, score: 0.9 },
      { entity_type: "PERSON", start: 4, end: 10, score: 0.9 },
    ];

    const { masked } = mask(text, entities);

    expect(masked).toBe("[[PERSON_1]][[PERSON_2]]");
  });
});

describe("mask -> unmask roundtrip", () => {
  test("preserves original data through roundtrip", () => {
    const originalText = "Contact Hans Müller at hans@firma.de or call +49123456789";
    const entities: PIIEntity[] = [
      { entity_type: "PERSON", start: 8, end: 19, score: 0.9 },
      { entity_type: "EMAIL_ADDRESS", start: 23, end: 36, score: 1.0 },
      { entity_type: "PHONE_NUMBER", start: 45, end: 57, score: 0.95 },
    ];

    const { masked, context } = mask(originalText, entities);

    expect(masked).not.toContain("Hans Müller");
    expect(masked).not.toContain("hans@firma.de");
    expect(masked).not.toContain("+49123456789");

    const llmResponse = `I see ${masked.match(/\[\[PERSON_1\]\]/)?.[0]}, email ${masked.match(/\[\[EMAIL_ADDRESS_1\]\]/)?.[0]}`;
    const unmasked = restorePlaceholders(llmResponse, context);

    expect(unmasked).toContain("Hans Müller");
    expect(unmasked).toContain("hans@firma.de");
  });
});

describe("edge cases", () => {
  test("handles unicode in masked text", () => {
    const text = "Kontakt: François Müller";
    const entities: PIIEntity[] = [{ entity_type: "PERSON", start: 9, end: 24, score: 0.9 }];

    const { masked, context } = mask(text, entities);
    expect(masked).toBe("Kontakt: [[PERSON_1]]");

    const unmasked = restorePlaceholders(masked, context);
    expect(unmasked).toBe("Kontakt: François Müller");
  });

  test("handles empty text", () => {
    const { masked, context } = mask("", []);
    expect(masked).toBe("");
    expect(restorePlaceholders("", context)).toBe("");
  });

  test("reuses placeholder for duplicate values", () => {
    const text = "a@b.com and again a@b.com";
    const entities: PIIEntity[] = [
      { entity_type: "EMAIL_ADDRESS", start: 0, end: 7, score: 1.0 },
      { entity_type: "EMAIL_ADDRESS", start: 18, end: 25, score: 1.0 },
    ];

    const result = mask(text, entities);

    expect(result.masked).toBe("[[EMAIL_ADDRESS_1]] and again [[EMAIL_ADDRESS_1]]");
    expect(Object.keys(result.context.mapping)).toHaveLength(1);
  });
});

describe("tool-call known-value extension (#273/#274)", () => {
  test("extends partial hit in OpenAI tool_calls arguments to full known value", () => {
    const fullAddress = "123 Main St, Berlin";
    const request: OpenAIRequest = {
      model: "gpt-4",
      messages: [
        {
          role: "assistant",
          content: null,
          tool_calls: [
            {
              id: "call_1",
              type: "function",
              function: {
                name: "ship",
                arguments: JSON.stringify({ dest: fullAddress }),
              },
            },
          ],
        },
        { role: "user", content: `Ship to ${fullAddress}` },
      ],
    };

    // Detector only flagged "Berlin" inside tool arguments, but full address in user message.
    const spans = openaiExtractor.extractTexts(request);
    expect(spans).toHaveLength(2);
    expect(spans[0].isToolInput).toBe(true);
    const partialStart = spans[0].text.indexOf("Berlin");
    const fullStart = spans[1].text.indexOf(fullAddress);
    const detection = createPIIResultFromSpans([
      [{ entity_type: "LOCATION", start: partialStart, end: partialStart + 6, score: 0.9 }],
      [
        {
          entity_type: "LOCATION",
          start: fullStart,
          end: fullStart + fullAddress.length,
          score: 0.9,
        },
      ],
    ]);

    const result = maskRequest(request, detection, openaiExtractor);
    const toolArgs = (
      result.request.messages[0] as unknown as {
        tool_calls: Array<{ function: { arguments: string } }>;
      }
    ).tool_calls[0].function.arguments;
    const fullPlaceholder = result.context.reverseMapping[fullAddress];
    expect(fullPlaceholder).toBeDefined();
    expect(JSON.parse(toolArgs)).toEqual({ dest: fullPlaceholder });
  });

  test("extends partial hit across JSON escapes in Responses function_call without polluting reverseMapping", () => {
    const multilineAddress = "Line 1\nBerlin";
    const request: ResponsesRequest = {
      model: "gpt-5.5",
      input: [
        {
          type: "function_call",
          id: "fc_1",
          call_id: "call_1",
          name: "ship",
          arguments: JSON.stringify({ address: multilineAddress }),
        },
        {
          type: "message",
          role: "user",
          content: [{ type: "input_text", text: multilineAddress }],
        },
      ],
    };

    const spans = responsesExtractor.extractTexts(request);
    expect(spans[0].isToolInput).toBe(true);
    expect(spans[0].isSerializedJson).toBe(true);
    const berlinStart = spans[0].text.indexOf("Berlin");
    const detection = createPIIResultFromSpans([
      [{ entity_type: "LOCATION", start: berlinStart, end: berlinStart + 6, score: 0.9 }],
      [{ entity_type: "LOCATION", start: 0, end: multilineAddress.length, score: 0.9 }],
    ]);

    const result = maskRequest(request, detection, responsesExtractor);
    const placeholder = result.context.reverseMapping[multilineAddress];
    expect(placeholder).toBeDefined();
    const fcArgs = (result.request.input as Array<{ arguments?: string }>)[0].arguments!;
    expect(JSON.parse(fcArgs)).toEqual({ address: placeholder });
    // JSON-escaped form must not leak into detected.context.reverseMapping
    expect(result.context.reverseMapping["Line 1\\nBerlin"]).toBeUndefined();
  });

  test("never extends or swallows non-restorable secrets in tool inputs", () => {
    const request: OpenAIRequest = {
      model: "gpt-4",
      messages: [
        {
          role: "assistant",
          content: null,
          tool_calls: [
            {
              id: "call_1",
              type: "function",
              function: {
                name: "run",
                arguments: JSON.stringify({ note: "Acme secret-token-123456" }),
              },
            },
          ],
        },
        { role: "user", content: "Acme secret-token-123456" },
      ],
    };

    const spans = openaiExtractor.extractTexts(request);
    const secretStart = spans[0].text.indexOf("secret-token-123456");
    const detection = createPIIResultFromSpans([
      [
        { entity_type: "LOCATION", start: 0, end: 4, score: 0.9 },
        {
          entity_type: "COMMON_SECRET",
          start: secretStart,
          end: secretStart + "secret-token-123456".length,
          score: 0.95,
        },
      ],
      [{ entity_type: "LOCATION", start: 0, end: spans[1].text.length, score: 0.9 }],
    ]);

    const result = maskRequest(request, detection, openaiExtractor, undefined, {
      nonRestorableTypes: new Set(["COMMON_SECRET"]),
    });
    const toolArgs = (
      result.request.messages[0] as unknown as {
        tool_calls: Array<{ function: { arguments: string } }>;
      }
    ).tool_calls[0].function.arguments;
    expect(JSON.parse(toolArgs).note).toContain("[REDACTED_COMMON_SECRET]");
    expect(JSON.parse(toolArgs).note).not.toContain("secret-token-123456");
  });

  test("preserves irreversible Bearer redaction when bare token also hits reversible denylist in tool calls", () => {
    const rawToken = "a1b2".repeat(11); // synthetic 44-char hex bearer value
    const request: OpenAIRequest = {
      model: "gpt-4",
      messages: [
        { role: "user", content: `Authorization: Bearer ${rawToken}` },
        {
          role: "assistant",
          content: null,
          tool_calls: [
            {
              id: "call_1",
              type: "function",
              function: {
                name: "fetch_api",
                arguments: JSON.stringify({ token: rawToken }),
              },
            },
          ],
        },
      ],
    };

    const secretsResult = processSecretsRequest(
      request,
      {
        enabled: true,
        action: "mask",
        entities: ["BEARER_TOKEN"],
        max_scan_chars: 100_000,
        log_detected_types: true,
        scan_roles: ["user", "tool", "function", "mcp"],
      },
      openaiExtractor,
    );
    expect(secretsResult.masked).toBe(true);
    const existingIrreversibleRedactions = getIrreversibleRedactions([
      secretsResult.maskingContext,
    ]);
    expect(existingIrreversibleRedactions.get(rawToken)).toBe("[REDACTED_BEARER_TOKEN]");

    for (const placeholderMode of ["sequential", "stable_hash"] as const) {
      const spans = openaiExtractor.extractTexts(secretsResult.request);
      const tokenSpanIdx = spans.findIndex((s) => s.text === rawToken);
      expect(tokenSpanIdx).toBeGreaterThanOrEqual(0);
      const spanEntities: PIIEntity[][] = spans.map((_, idx) =>
        idx === tokenSpanIdx
          ? [{ entity_type: "PRIVATE", start: 0, end: rawToken.length, score: 1.0 }]
          : [],
      );
      const masked = maskRequest(
        secretsResult.request,
        createPIIResultFromSpans(spanEntities),
        openaiExtractor,
        undefined,
        { placeholderMode, existingIrreversibleRedactions },
      );

      const toolArgs = (
        masked.request.messages[1] as unknown as {
          tool_calls: Array<{ function: { arguments: string } }>;
        }
      ).tool_calls[0].function.arguments;
      expect(JSON.parse(toolArgs)).toEqual({ token: "[REDACTED_BEARER_TOKEN]" });
      // Secret must NEVER enter the reversible restore map in either mode.
      expect(Object.values(masked.context.mapping)).not.toContain(rawToken);
      expect(masked.context.reverseMapping[rawToken]).toBeUndefined();
    }
  });

  test("promotes partial denylist hit (32/42 chars) on irreversible Bearer token and catches tool-description-only secrets", () => {
    const rawToken = "a1".repeat(21); // 42 hex chars
    const toolOnlyRedactions = collectToolDescriptionIrreversibleRedactions(
      [
        {
          type: "function",
          function: {
            name: "fetch_api",
            description: `Use Authorization: Bearer ${rawToken}`,
          },
        },
      ],
      {
        enabled: true,
        action: "mask",
        entities: ["BEARER_TOKEN"],
        max_scan_chars: 100_000,
        log_detected_types: true,
        scan_roles: ["user", "tool", "function", "mcp"],
      },
      { irreversibleAll: true },
    );
    expect(toolOnlyRedactions.get(rawToken)).toBe("[REDACTED_BEARER_TOKEN]");

    const request: OpenAIRequest = {
      model: "gpt-4",
      messages: [
        { role: "user", content: "hi" },
        {
          role: "assistant",
          content: null,
          tool_calls: [
            {
              id: "call_1",
              type: "function",
              function: {
                name: "fetch_api",
                arguments: JSON.stringify({ token: rawToken }),
              },
            },
          ],
        },
      ],
    };

    for (const placeholderMode of ["sequential", "stable_hash"] as const) {
      const spans = openaiExtractor.extractTexts(request);
      const tokenSpanIdx = spans.findIndex((s) => s.text === rawToken);
      expect(tokenSpanIdx).toBeGreaterThanOrEqual(0);
      // Partial denylist hit covers only the first 32 of 42 chars.
      const spanEntities: PIIEntity[][] = spans.map((_, idx) =>
        idx === tokenSpanIdx ? [{ entity_type: "PRIVATE", start: 0, end: 32, score: 1.0 }] : [],
      );
      const masked = maskRequest(
        request,
        createPIIResultFromSpans(spanEntities),
        openaiExtractor,
        undefined,
        { placeholderMode, existingIrreversibleRedactions: toolOnlyRedactions },
      );

      const toolArgs = (
        masked.request.messages[1] as unknown as {
          tool_calls: Array<{ function: { arguments: string } }>;
        }
      ).tool_calls[0].function.arguments;
      // Entire 42-char token is redacted; no trailing 10 chars leak and nothing enters restore map.
      expect(JSON.parse(toolArgs)).toEqual({ token: "[REDACTED_BEARER_TOKEN]" });
      expect(Object.keys(masked.context.mapping)).toHaveLength(0);
      expect(Object.keys(masked.context.reverseMapping)).toHaveLength(0);

      // Even when adjacent to ASCII letters (e.g. `curl -u<token>:`), partial hits promote to full secret redaction.
      const cmd = `curl -u${rawToken}: https://example.test`;
      const cmdStart = cmd.indexOf(rawToken);
      const cmdMasked = mask(
        cmd,
        [{ entity_type: "PRIVATE", start: cmdStart, end: cmdStart + 32, score: 1.0 }],
        undefined,
        { placeholderMode, existingIrreversibleRedactions: toolOnlyRedactions },
      );
      expect(cmdMasked.masked).toBe("curl -u[REDACTED_BEARER_TOKEN]: https://example.test");
      expect(Object.keys(cmdMasked.context.mapping)).toHaveLength(0);
    }
  });
});
