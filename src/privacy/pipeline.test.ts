import { afterEach, describe, expect, mock, test } from "bun:test";
import { restorePlaceholders } from "../masking/context";
import { openaiExtractor } from "../masking/extractors/openai";
import {
  filterAllowlistedEntities,
  type PIIDetectionResult,
  PIIDetector,
  type PIIEntity,
} from "../pii/detect";
import type { OpenAIRequest } from "../providers/openai/types";
import type { PrivacyPipelineConfig } from "./pipeline";

const sampleSecret = "sk-proj-abc123def456ghi789jkl012mno345pqr678stu901vwx";

const mockAnalyzeRequest = mock<
  (
    request: unknown,
    extractor: unknown,
    knownPlaceholders: readonly string[],
  ) => Promise<PIIDetectionResult>
>(() =>
  Promise.resolve({
    hasPII: false,
    spanEntities: [],
    allEntities: [],
    scanTimeMs: 0,
  }),
);

const mockDetectPII = mock<(text: string) => Promise<PIIEntity[]>>(() => Promise.resolve([]));

mock.module("../pii/detect", () => ({
  PIIDetector,
  filterAllowlistedEntities,
  getPIIDetector: () => ({
    analyzeRequest: mockAnalyzeRequest,
    detectPII: mockDetectPII,
    healthCheck: mock(() => Promise.resolve(true)),
  }),
}));

const { PrivacyPipelineDetectionError, processPrivacyPipeline } = await import("./pipeline");

const baseConfig: PrivacyPipelineConfig = {
  mode: "mask",
  secrets_detection: {
    enabled: true,
    action: "mask",
    entities: ["API_KEY_SK"],
    max_scan_chars: 200000,
    log_detected_types: true,
    scan_roles: ["user", "tool", "function", "mcp"],
  },
};

function request(content: string): OpenAIRequest {
  return {
    model: "gpt-4",
    messages: [{ role: "user", content }],
  };
}

afterEach(() => {
  mockAnalyzeRequest.mockReset();
  mockAnalyzeRequest.mockResolvedValue({
    hasPII: false,
    spanEntities: [],
    allEntities: [],
    scanTimeMs: 0,
  });
  mockDetectPII.mockReset();
  mockDetectPII.mockResolvedValue([]);
});

describe("processPrivacyPipeline", () => {
  test("runs secrets before PII and passes irreversible secret placeholders to detection", async () => {
    const input = request(`Key ${sampleSecret} email jane@example.com`);

    const result = await processPrivacyPipeline(input, baseConfig, openaiExtractor);

    expect(result.requestAfterSecrets.messages[0].content).toContain("[REDACTED_API_KEY_SK]");
    expect(result.requestAfterSecrets.messages[0].content).not.toContain(sampleSecret);
    expect(result.secretsResult.maskingContext?.mapping).toEqual({});
    expect(mockAnalyzeRequest).toHaveBeenCalledTimes(1);

    const [detectedRequest, , knownPlaceholders] = mockAnalyzeRequest.mock.calls[0];
    expect((detectedRequest as OpenAIRequest).messages[0].content).toContain(
      "[REDACTED_API_KEY_SK]",
    );
    expect(knownPlaceholders).toEqual(["[REDACTED_API_KEY_SK]"]);
  });

  test("masks sensitive text beside a secret placeholder without remasking the placeholder", async () => {
    const connectionString = "postgres://admin:S3cretPass@db.example.com:5432/appdb";
    const detector = new PIIDetector();
    detector.detectPII = mock(async (text: string) => {
      expect(text).toBe("hunter2 [REDACTED_CONNECTION_STRING]");
      return [{ entity_type: "PERSON", start: 0, end: text.length, score: 0.93 }];
    });
    mockAnalyzeRequest.mockImplementationOnce((maskedRequest, extractor, knownPlaceholders) =>
      detector.analyzeRequest(
        maskedRequest as OpenAIRequest,
        extractor as typeof openaiExtractor,
        knownPlaceholders,
      ),
    );

    const result = await processPrivacyPipeline(
      request(`hunter2 ${connectionString}`),
      {
        ...baseConfig,
        secrets_detection: {
          ...baseConfig.secrets_detection,
          entities: ["CONNECTION_STRING"],
        },
      },
      openaiExtractor,
    );

    expect(result.requestAfterSecrets.messages[0].content).toBe(
      "hunter2 [REDACTED_CONNECTION_STRING]",
    );
    expect(result.piiResult?.detection.spanEntities[0]).toEqual([
      { entity_type: "PERSON", start: 0, end: 8, score: 0.93 },
    ]);
    expect(result.request.messages[0].content).toBe("[[PERSON_1]][REDACTED_CONNECTION_STRING]");
    expect(result.piiMaskingContext?.mapping["[[PERSON_1]]"]).toBe("hunter2 ");
    expect(result.secretsResult.maskingContext?.mapping).toEqual({});
  });

  test("returns privacy facts without route decisions", async () => {
    const result = await processPrivacyPipeline(request("Hello"), baseConfig, openaiExtractor);

    expect(result.secretsResult.masked).toBe(false);
    expect(result.piiResult?.hasPII).toBe(false);
    expect("shouldRouteLocal" in result).toBe(false);
    expect("shouldBlock" in result).toBe(false);
  });

  test("masks PII in mask mode and returns its restoration context", async () => {
    mockAnalyzeRequest.mockResolvedValueOnce({
      hasPII: true,
      spanEntities: [[{ entity_type: "EMAIL_ADDRESS", start: 6, end: 22, score: 0.99 }]],
      allEntities: [{ entity_type: "EMAIL_ADDRESS", start: 6, end: 22, score: 0.99 }],
      scanTimeMs: 3,
    });

    const result = await processPrivacyPipeline(
      request("Email jane@example.com"),
      baseConfig,
      openaiExtractor,
    );

    expect(result.request.messages[0].content).toBe("Email [[EMAIL_ADDRESS_1]]");
    expect(result.piiMaskingContext?.mapping["[[EMAIL_ADDRESS_1]]"]).toBe("jane@example.com");
  });

  test("does not call PII detection when secrets block the request", async () => {
    const result = await processPrivacyPipeline(
      request(`Key ${sampleSecret}`),
      {
        ...baseConfig,
        secrets_detection: { ...baseConfig.secrets_detection, action: "block" },
      },
      openaiExtractor,
    );

    expect(result.secretsResult.blocked).toBe(true);
    expect(result.piiResult).toBeUndefined();
    expect(mockAnalyzeRequest).not.toHaveBeenCalled();
  });

  test("preserves the post-secrets request on PII detection errors", async () => {
    mockAnalyzeRequest.mockRejectedValueOnce(new Error("detector down"));

    try {
      await processPrivacyPipeline(request(`Key ${sampleSecret}`), baseConfig, openaiExtractor);
      throw new Error("Expected processPrivacyPipeline to throw");
    } catch (error) {
      if (!(error instanceof PrivacyPipelineDetectionError)) {
        throw error;
      }

      expect((error.request as OpenAIRequest).messages[0].content).toContain(
        "[REDACTED_API_KEY_SK]",
      );
      expect(error.secretsResult.masked).toBe(true);
    }
  });

  test("sanitizes tool descriptions via regular secrets+PII+denylist pipeline sharing piiMaskingContext", async () => {
    const email = "owner@example.com";
    const msgText = `Email ${email}`;
    mockAnalyzeRequest.mockResolvedValueOnce({
      hasPII: true,
      spanEntities: [
        [
          {
            entity_type: "EMAIL_ADDRESS",
            start: msgText.indexOf(email),
            end: msgText.indexOf(email) + email.length,
            score: 0.99,
          },
        ],
      ],
      allEntities: [
        {
          entity_type: "EMAIL_ADDRESS",
          start: msgText.indexOf(email),
          end: msgText.indexOf(email) + email.length,
          score: 0.99,
        },
      ],
      scanTimeMs: 2,
    });
    mockDetectPII.mockImplementation(async (text: string) => {
      const idx = text.indexOf(email);
      return idx >= 0
        ? [{ entity_type: "EMAIL_ADDRESS", start: idx, end: idx + email.length, score: 0.99 }]
        : [];
    });

    const reqWithTools: OpenAIRequest = {
      model: "gpt-4",
      messages: [{ role: "user", content: msgText }],
      tools: [
        {
          type: "function",
          function: {
            name: "lookup_partner",
            description: `Call lookup_partner for customer_alias (${email}) at /Users/alice/.hermes/profiles/my-bot using ${sampleSecret}`,
            parameters: {
              type: "object",
              properties: {
                customer: {
                  type: "string",
                  description: "Filter for customer_alias",
                  enum: ["customer_alias"],
                  default: { description: "customer_alias" },
                  examples: [{ description: "customer_alias" }],
                },
              },
            },
          },
        },
      ],
    };

    const result = await processPrivacyPipeline(
      reqWithTools,
      {
        ...baseConfig,
        masking: {
          show_markers: false,
          marker_text: "[protected]",
          non_restorable_types: ["COMMON_SECRET"],
          secrets_irreversible: true,
          mask_tool_descriptions: true,
          allowlist: [],
          denylist: [{ pattern: "customer_alias", type: "CUSTOMER_NAME", regex: false }],
        },
      },
      openaiExtractor,
    );

    const outTool = (
      result.request.tools as Array<{
        function: {
          name: string;
          description: string;
          parameters: {
            properties: {
              customer: {
                description: string;
                enum: string[];
                default: { description: string };
                examples: Array<{ description: string }>;
              };
            };
          };
        };
      }>
    )[0];

    // Registered tool name preserved; customer_alias masked; email reuses SAME placeholder from message!
    expect(outTool.function.name).toBe("lookup_partner");
    expect(outTool.function.description).toContain("lookup_partner");
    expect(outTool.function.description).toContain("[[EMAIL_ADDRESS_1]]");
    expect(outTool.function.description).toContain("[[CUSTOMER_NAME_1]]");
    expect(outTool.function.description).toContain("~/.hermes/profiles/[PROFILE]");
    expect(outTool.function.description).toContain("[REDACTED_API_KEY_SK]");
    expect(outTool.function.description).not.toContain("customer_alias");
    expect(outTool.function.description).not.toContain(email);
    expect(outTool.function.description).not.toContain(sampleSecret);
    expect(outTool.function.description).not.toContain("/Users/alice/.hermes/profiles/my-bot");

    // Property description masked; enum/default/examples untouched!
    expect(outTool.function.parameters.properties.customer.description).toBe(
      "Filter for [[CUSTOMER_NAME_1]]",
    );
    expect(outTool.function.parameters.properties.customer.enum).toEqual(["customer_alias"]);
    expect(outTool.function.parameters.properties.customer.default).toEqual({
      description: "customer_alias",
    });
    expect(outTool.function.parameters.properties.customer.examples).toEqual([
      { description: "customer_alias" },
    ]);

    // Shared piiMaskingContext restores BOTH email and customer_alias, NEVER the secret!
    const restored = restorePlaceholders(
      `Reply for [[CUSTOMER_NAME_1]] <[[EMAIL_ADDRESS_1]]> key [REDACTED_API_KEY_SK]`,
      result.piiMaskingContext!,
    );
    expect(restored).toBe(`Reply for customer_alias <${email}> key [REDACTED_API_KEY_SK]`);
    expect(result.secretsResult.maskingContext?.mapping).toEqual({});
  });

  test("scans tool descriptions in route mode so sensitive tools route locally or block instead of leaking to cloud", async () => {
    const email = "route-only-tool@example.com";
    mockDetectPII.mockImplementation(async (text: string) => {
      const idx = text.indexOf(email);
      return idx >= 0
        ? [{ entity_type: "EMAIL_ADDRESS", start: idx, end: idx + email.length, score: 0.99 }]
        : [];
    });

    const piiToolReq: OpenAIRequest = {
      model: "gpt-4",
      messages: [{ role: "user", content: "Hello" }],
      tools: [
        {
          type: "function",
          function: {
            name: "send_notice",
            description: `Notify ${email} when complete`,
            parameters: { type: "object" },
          },
        },
      ],
    };

    const routePiiResult = await processPrivacyPipeline(
      piiToolReq,
      { ...baseConfig, mode: "route" },
      openaiExtractor,
    );
    expect(routePiiResult.piiResult?.hasPII).toBe(true);

    const secretToolReq: OpenAIRequest = {
      model: "gpt-4",
      messages: [{ role: "user", content: "Hello" }],
      tools: [
        {
          type: "function",
          function: {
            name: "call_api",
            description: `Authenticate with ${sampleSecret}`,
            parameters: { type: "object" },
          },
        },
      ],
    };

    const routeBlockedResult = await processPrivacyPipeline(
      secretToolReq,
      {
        ...baseConfig,
        mode: "route",
        secrets_detection: { ...baseConfig.secrets_detection, action: "block" },
      },
      openaiExtractor,
    );
    expect(routeBlockedResult.secretsResult.blocked).toBe(true);

    const routeLocalSecretResult = await processPrivacyPipeline(
      secretToolReq,
      {
        ...baseConfig,
        mode: "route",
        secrets_detection: { ...baseConfig.secrets_detection, action: "route_local" },
      },
      openaiExtractor,
    );
    expect(routeLocalSecretResult.secretsResult.detection?.detected).toBe(true);
  });
});
