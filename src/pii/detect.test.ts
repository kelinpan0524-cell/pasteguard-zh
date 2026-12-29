import { afterEach, describe, expect, mock, test } from "bun:test";
import { getConfig, setConfigForTest } from "../config";
import { openaiExtractor } from "../masking/extractors/openai";
import type { RequestExtractor, TextSpan } from "../masking/types";
import type { OpenAIMessage, OpenAIRequest } from "../providers/openai/types";
import {
  filterAllowlistedEntities,
  filterExactAllowlistedEntities,
  findDenylistedEntities,
  MAX_BATCH_CHARS,
  mergeDenylistEntities,
  PIIDetector,
  subtractPlaceholderOverlaps,
} from "./detect";

const originalFetch = globalThis.fetch;

function matchMockEntities(
  text: string,
  responses: Record<
    string,
    Array<{ entity_type: string; start: number; end: number; score: number }>
  >,
) {
  for (const [key, entities] of Object.entries(responses)) {
    if (text.includes(key)) {
      return entities;
    }
  }
  return [];
}

function mockDetector(
  responses: Record<
    string,
    Array<{ entity_type: string; start: number; end: number; score: number }>
  >,
) {
  const analyzeRequests: unknown[] = [];

  globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
    const urlStr = url.toString();

    if (urlStr.includes("/health")) {
      return new Response("OK", { status: 200 });
    }

    if (urlStr.endsWith("/analyze/batch") && init?.body) {
      const body = JSON.parse(init.body as string) as { texts: string[]; [k: string]: unknown };
      const results = body.texts.map((text) => {
        analyzeRequests.push({ ...body, text });
        return matchMockEntities(text, responses);
      });
      return new Response(JSON.stringify(results), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (urlStr.endsWith("/analyze") && init?.body) {
      const body = JSON.parse(init.body as string);
      analyzeRequests.push(body);
      const text = body.text as string;

      return new Response(JSON.stringify(matchMockEntities(text, responses)), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    return originalFetch(url, init);
  }) as unknown as typeof fetch;

  return analyzeRequests;
}

function createRequest(messages: OpenAIMessage[]): OpenAIRequest {
  return { model: "gpt-4", messages };
}

const spanExtractor: RequestExtractor<TextSpan[], unknown> = {
  extractTexts: (request) => request,
  applyMasked: (request) => request,
  unmaskResponse: (response) => response,
};

describe("PIIDetector", () => {
  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  describe("analyzeRequest", () => {
    test("scans input roles by default and skips system/developer/assistant", async () => {
      const analyzeRequests = mockDetector({
        "system-pii": [{ entity_type: "PERSON", start: 0, end: 10, score: 0.9 }],
        "user-pii": [{ entity_type: "EMAIL_ADDRESS", start: 0, end: 8, score: 0.9 }],
        "tool-pii": [{ entity_type: "IP_ADDRESS", start: 0, end: 8, score: 0.9 }],
        "function-pii": [{ entity_type: "VAT_CODE", start: 0, end: 12, score: 0.9 }],
        "assistant-pii": [{ entity_type: "PHONE_NUMBER", start: 0, end: 13, score: 0.9 }],
      });

      const detector = new PIIDetector();
      const request = createRequest([
        { role: "system", content: "system-pii here" },
        { role: "developer", content: "developer-pii here" },
        { role: "user", content: "user-pii here" },
        { role: "assistant", content: "assistant-pii here" },
        { role: "tool", content: "tool-pii here" },
        { role: "function", content: "function-pii here" },
      ]);

      const result = await detector.analyzeRequest(request, openaiExtractor);

      expect(result.hasPII).toBe(true);
      expect(result.spanEntities).toHaveLength(6);
      expect(result.spanEntities[0]).toHaveLength(0);
      expect(result.spanEntities[1]).toHaveLength(0);
      expect(result.spanEntities[2]).toHaveLength(1);
      expect(result.spanEntities[3]).toHaveLength(0);
      expect(result.spanEntities[4]).toHaveLength(1);
      expect(result.spanEntities[5]).toHaveLength(1);
      expect(analyzeRequests).toEqual([
        expect.objectContaining({ text: "user-pii here" }),
        expect.objectContaining({ text: "tool-pii here" }),
        expect.objectContaining({ text: "function-pii here" }),
      ]);
    });

    test("ignores PII in system message when user message has none", async () => {
      const analyzeRequests = mockDetector({
        "John Doe": [{ entity_type: "PERSON", start: 18, end: 26, score: 0.95 }],
      });

      const detector = new PIIDetector();
      const request = createRequest([
        { role: "system", content: "Context from PDF: John Doe lives at 123 Main St" },
        { role: "user", content: "Extract the data into JSON" },
      ]);

      const result = await detector.analyzeRequest(request, openaiExtractor);

      expect(result.hasPII).toBe(false);
      expect(result.spanEntities[0]).toHaveLength(0);
      expect(result.spanEntities[1]).toHaveLength(0);
      expect(analyzeRequests).toEqual([
        expect.objectContaining({ text: "Extract the data into JSON" }),
      ]);
    });

    test("scans mcp spans by default", async () => {
      const analyzeRequests = mockDetector({
        "mcp-pii": [{ entity_type: "EMAIL_ADDRESS", start: 0, end: 7, score: 0.9 }],
      });

      const detector = new PIIDetector();
      const spans: TextSpan[] = [
        {
          text: "mcp-pii here",
          path: "input[0].output_text",
          messageIndex: 0,
          partIndex: 0,
          role: "mcp",
        },
      ];

      const result = await detector.analyzeRequest(spans, spanExtractor);

      expect(result.hasPII).toBe(true);
      expect(result.spanEntities[0]).toHaveLength(1);
      expect(analyzeRequests).toEqual([expect.objectContaining({ text: "mcp-pii here" })]);
    });

    test("scans spans sequentially to avoid detector-side inference queue timeouts", async () => {
      const config = getConfig();
      const previousBatchSize = config.pii_detection.batch_size;
      config.pii_detection.batch_size = 1;

      const analyzeRequests: string[] = [];
      let inFlight = 0;
      let maxInFlight = 0;

      globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
        const urlStr = url.toString();

        if (urlStr.endsWith("/analyze") && init?.body) {
          const body = JSON.parse(init.body as string);
          analyzeRequests.push(body.text);
          inFlight++;
          maxInFlight = Math.max(maxInFlight, inFlight);
          await new Promise((resolve) => setTimeout(resolve, 5));
          inFlight--;
          return new Response(JSON.stringify([]), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }

        return originalFetch(url, init);
      }) as unknown as typeof fetch;

      try {
        const detector = new PIIDetector();
        const spans: TextSpan[] = [
          { text: "first", path: "0", messageIndex: 0, partIndex: 0, role: "user" },
          { text: "second", path: "1", messageIndex: 1, partIndex: 0, role: "user" },
          { text: "third", path: "2", messageIndex: 2, partIndex: 0, role: "user" },
        ];

        const result = await detector.analyzeRequest(spans, spanExtractor);

        expect(result.hasPII).toBe(false);
        expect(analyzeRequests).toEqual(["first", "second", "third"]);
        expect(maxInFlight).toBe(1);
      } finally {
        config.pii_detection.batch_size = previousBatchSize;
      }
    });

    test("honors explicit scan_roles override", async () => {
      const config = getConfig();
      const previousScanRoles = config.pii_detection.scan_roles;
      config.pii_detection.scan_roles = ["system", "assistant"];
      mockDetector({
        "system-pii": [{ entity_type: "PERSON", start: 0, end: 10, score: 0.9 }],
        "assistant-pii": [{ entity_type: "PHONE_NUMBER", start: 0, end: 13, score: 0.9 }],
        "user-pii": [{ entity_type: "EMAIL_ADDRESS", start: 0, end: 8, score: 0.9 }],
      });

      try {
        const detector = new PIIDetector();
        const request = createRequest([
          { role: "system", content: "system-pii here" },
          { role: "user", content: "user-pii here" },
          { role: "assistant", content: "assistant-pii here" },
        ]);

        const result = await detector.analyzeRequest(request, openaiExtractor);

        expect(result.hasPII).toBe(true);
        expect(result.spanEntities[0]).toHaveLength(1);
        expect(result.spanEntities[1]).toHaveLength(0);
        expect(result.spanEntities[2]).toHaveLength(1);
      } finally {
        config.pii_detection.scan_roles = previousScanRoles;
      }
    });

    test("does not apply denylist to roles outside scan_roles", async () => {
      const config = getConfig();
      const previousDenylist = config.masking.denylist;
      config.masking.denylist = [{ pattern: "ProjectX", type: "PROJECT_NAME", regex: false }];
      mockDetector({});

      try {
        const detector = new PIIDetector();
        const request = createRequest([
          { role: "system", content: "Launch ProjectX" },
          { role: "user", content: "No sensitive data" },
        ]);

        const result = await detector.analyzeRequest(request, openaiExtractor);

        expect(result.hasPII).toBe(false);
        expect(result.spanEntities[0]).toHaveLength(0);
      } finally {
        config.masking.denylist = previousDenylist;
      }
    });

    test("applies denylist to roles outside scan_roles when denylist_scan_roles is set", async () => {
      const config = getConfig();
      const previousDenylist = config.masking.denylist;
      const previousDenylistRoles = config.masking.denylist_scan_roles;
      config.masking.denylist = [{ pattern: "ProjectX", type: "PROJECT_NAME", regex: false }];
      config.masking.denylist_scan_roles = ["user", "system"];
      const analyzeRequests = mockDetector({});

      try {
        const detector = new PIIDetector();
        const request = createRequest([
          { role: "system", content: "Launch ProjectX" },
          { role: "user", content: "No sensitive data" },
        ]);

        const result = await detector.analyzeRequest(request, openaiExtractor);

        expect(result.hasPII).toBe(true);
        expect(result.spanEntities[0]).toEqual([
          { entity_type: "PROJECT_NAME", start: 7, end: 15, score: 1 },
        ]);
        // The detector stays gated by pii_detection.scan_roles: only the user span is sent.
        expect(analyzeRequests.map((r) => (r as { text: string }).text)).toEqual([
          "No sensitive data",
        ]);
      } finally {
        config.masking.denylist = previousDenylist;
        config.masking.denylist_scan_roles = previousDenylistRoles;
      }
    });

    test("denylist_scan_roles replaces the denylist role set instead of extending it", async () => {
      const config = getConfig();
      const previousDenylist = config.masking.denylist;
      const previousDenylistRoles = config.masking.denylist_scan_roles;
      config.masking.denylist = [{ pattern: "ProjectX", type: "PROJECT_NAME", regex: false }];
      config.masking.denylist_scan_roles = ["system"];
      mockDetector({});

      try {
        const detector = new PIIDetector();
        const request = createRequest([
          { role: "system", content: "Launch ProjectX" },
          { role: "user", content: "Also ProjectX" },
        ]);

        const result = await detector.analyzeRequest(request, openaiExtractor);

        expect(result.spanEntities[0]).toHaveLength(1);
        expect(result.spanEntities[1]).toHaveLength(0);
      } finally {
        config.masking.denylist = previousDenylist;
        config.masking.denylist_scan_roles = previousDenylistRoles;
      }
    });

    test("detects PII in earlier user message", async () => {
      mockDetector({
        "secret@email.com": [{ entity_type: "EMAIL_ADDRESS", start: 12, end: 28, score: 0.99 }],
      });

      const detector = new PIIDetector();
      const request = createRequest([
        { role: "user", content: "My email is secret@email.com" },
        { role: "assistant", content: "Got it." },
        { role: "user", content: "Now do something else" },
      ]);

      const result = await detector.analyzeRequest(request, openaiExtractor);

      expect(result.hasPII).toBe(true);
      expect(result.spanEntities[0]).toHaveLength(1);
    });

    test("returns empty result for no messages", async () => {
      mockDetector({});

      const detector = new PIIDetector();
      const request = createRequest([]);

      const result = await detector.analyzeRequest(request, openaiExtractor);

      expect(result.hasPII).toBe(false);
      expect(result.spanEntities).toHaveLength(0);
      expect(result.allEntities).toHaveLength(0);
    });

    test("handles multimodal content", async () => {
      mockDetector({
        "Hans Müller": [{ entity_type: "PERSON", start: 0, end: 11, score: 0.9 }],
      });

      const detector = new PIIDetector();
      const request = createRequest([
        {
          role: "user",
          content: [
            { type: "text", text: "Hans Müller in this image" },
            { type: "image_url", image_url: { url: "data:image/png;base64,..." } },
          ],
        },
      ]);

      const result = await detector.analyzeRequest(request, openaiExtractor);

      expect(result.hasPII).toBe(true);
      // Only text parts are extracted as spans (image is skipped)
      expect(result.spanEntities).toHaveLength(1);
      expect(result.spanEntities[0]).toHaveLength(1);
    });

    test("skips messages with empty content", async () => {
      mockDetector({
        test: [{ entity_type: "PERSON", start: 0, end: 4, score: 0.9 }],
      });

      const detector = new PIIDetector();
      const request = createRequest([
        { role: "user", content: "" },
        { role: "assistant", content: "test response" },
      ]);

      const result = await detector.analyzeRequest(request, openaiExtractor);

      expect(result.spanEntities).toHaveLength(2);
      // First message (empty string) has no entities
      expect(result.spanEntities[0]).toHaveLength(0);
    });

    test("adds denylist entities when detector returns none", async () => {
      const config = getConfig();
      const previousDenylist = config.masking.denylist;
      config.masking.denylist = [{ pattern: "ProjectX", type: "PROJECT_NAME", regex: false }];
      mockDetector({});

      try {
        const detector = new PIIDetector();
        const request = createRequest([{ role: "user", content: "Launch ProjectX" }]);

        const result = await detector.analyzeRequest(request, openaiExtractor);

        expect(result.hasPII).toBe(true);
        expect(result.spanEntities[0]).toEqual([
          { entity_type: "PROJECT_NAME", start: 7, end: 15, score: 1 },
        ]);
      } finally {
        config.masking.denylist = previousDenylist;
      }
    });

    test("applies denylist when PII detection is disabled", async () => {
      const config = getConfig();
      const previousEnabled = config.pii_detection.enabled;
      const previousDenylist = config.masking.denylist;
      config.pii_detection.enabled = false;
      config.masking.denylist = [{ pattern: "ProjectX", type: "PROJECT_NAME", regex: false }];
      const fetchMock = mock(async () => {
        throw new Error("Detector should not be called");
      });
      globalThis.fetch = fetchMock as unknown as typeof fetch;

      try {
        const detector = new PIIDetector();
        const request = createRequest([{ role: "user", content: "Launch ProjectX" }]);

        const result = await detector.analyzeRequest(request, openaiExtractor);

        expect(result.hasPII).toBe(true);
        expect(fetchMock).not.toHaveBeenCalled();
      } finally {
        config.pii_detection.enabled = previousEnabled;
        config.masking.denylist = previousDenylist;
      }
    });

    test("does not let a denylist substring shrink an overlapping detector entity", async () => {
      const config = getConfig();
      const previousDenylist = config.masking.denylist;
      config.masking.denylist = [{ pattern: "ProjectX", type: "PROJECT_NAME", regex: false }];
      mockDetector({
        "ProjectX@corp.com": [{ entity_type: "EMAIL_ADDRESS", start: 6, end: 23, score: 0.95 }],
      });

      try {
        const detector = new PIIDetector();
        const request = createRequest([{ role: "user", content: "Email ProjectX@corp.com" }]);

        const result = await detector.analyzeRequest(request, openaiExtractor);

        expect(result.spanEntities[0]).toEqual([
          { entity_type: "EMAIL_ADDRESS", start: 6, end: 23, score: 1 },
        ]);
      } finally {
        config.masking.denylist = previousDenylist;
      }
    });

    test("skips detection entirely when disabled and no denylist is configured", async () => {
      const config = getConfig();
      const previousEnabled = config.pii_detection.enabled;
      const previousDenylist = config.masking.denylist;
      config.pii_detection.enabled = false;
      config.masking.denylist = [];
      const fetchMock = mock(async () => {
        throw new Error("Detector should not be called");
      });
      globalThis.fetch = fetchMock as unknown as typeof fetch;

      try {
        const detector = new PIIDetector();
        const request = createRequest([{ role: "user", content: "Launch ProjectX" }]);

        const result = await detector.analyzeRequest(request, openaiExtractor);

        expect(result.hasPII).toBe(false);
        expect(result.spanEntities).toEqual([]);
        expect(fetchMock).not.toHaveBeenCalled();
      } finally {
        config.pii_detection.enabled = previousEnabled;
        config.masking.denylist = previousDenylist;
      }
    });

    test("allows exact allowlist entries to override matching denylist entries without un-masking longer names", async () => {
      const config = getConfig();
      const previousAllowlist = config.masking.allowlist;
      const previousDenylist = config.masking.denylist;
      const msg = "Compare CTR, ALT, SKU-42, ALT SYNTHETIC VENDOR 01, and CTR SYNTHETIC CARRIER 01";
      config.masking.allowlist = [
        { pattern: "CTR", regex: false },
        { pattern: "ALT", regex: false },
        { pattern: "SKU-\\d+", regex: true },
      ];
      config.masking.denylist = [
        { pattern: "(?<![A-Za-z0-9])CTR(?![A-Za-z0-9])", type: "CUSTOMER_NAME", regex: true },
        { pattern: "ALT", type: "CUSTOMER_NAME", regex: false },
        { pattern: "SKU-42", type: "CUSTOMER_NAME", regex: false },
        { pattern: "ALT SYNTHETIC VENDOR 01", type: "CUSTOMER_NAME", regex: false },
        { pattern: "CTR SYNTHETIC CARRIER 01", type: "CUSTOMER_NAME", regex: false },
      ];
      mockDetector({ [msg]: [] });

      try {
        const detector = new PIIDetector();
        const result = await detector.analyzeRequest(
          createRequest([{ role: "user", content: msg }]),
          openaiExtractor,
        );

        const maskedTexts = result.spanEntities[0].map((e) => msg.slice(e.start, e.end));
        expect(maskedTexts).toEqual(["ALT SYNTHETIC VENDOR 01", "CTR SYNTHETIC CARRIER 01"]);
      } finally {
        config.masking.allowlist = previousAllowlist;
        config.masking.denylist = previousDenylist;
      }
    });
  });

  describe("detectPII", () => {
    test("reports detector HTTP errors with provider-neutral wording", async () => {
      globalThis.fetch = mock(async () => {
        return new Response("service unavailable", {
          status: 503,
          statusText: "Service Unavailable",
        });
      }) as unknown as typeof fetch;

      const detector = new PIIDetector();

      await expect(detector.detectPII("Hello world")).rejects.toThrow(
        "Detector API error: 503 Service Unavailable - service unavailable",
      );
    });

    test("reports detector connection failures with provider-neutral wording", async () => {
      globalThis.fetch = mock(async () => {
        throw new TypeError("fetch failed");
      }) as unknown as typeof fetch;

      const detector = new PIIDetector();

      await expect(detector.detectPII("Hello world")).rejects.toThrow(
        "Failed to connect to the PII detector",
      );
    });

    test("uses the configured detector timeout", async () => {
      const config = getConfig();
      const previousTimeout = config.pii_detection.detector_timeout;
      const originalTimeout = AbortSignal.timeout;
      let timeoutMs: number | undefined;
      config.pii_detection.detector_timeout = 300;
      AbortSignal.timeout = mock((ms: number) => {
        timeoutMs = ms;
        return undefined as unknown as AbortSignal;
      }) as unknown as typeof AbortSignal.timeout;
      mockDetector({});

      try {
        const detector = new PIIDetector();
        await detector.detectPII("Hello world");

        expect(timeoutMs).toBe(300_000);
      } finally {
        config.pii_detection.detector_timeout = previousTimeout;
        AbortSignal.timeout = originalTimeout;
      }
    });

    test("disables detector request timeout when configured as 0", async () => {
      const config = getConfig();
      const previousTimeout = config.pii_detection.detector_timeout;
      let signal: AbortSignal | null | undefined;
      config.pii_detection.detector_timeout = 0;

      globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
        if (url.toString().includes("/analyze")) {
          signal = init?.signal;
          return new Response(JSON.stringify([]), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }

        return originalFetch(url, init);
      }) as unknown as typeof fetch;

      try {
        const detector = new PIIDetector();
        await detector.detectPII("Hello world");

        expect(signal).toBeUndefined();
      } finally {
        config.pii_detection.detector_timeout = previousTimeout;
      }
    });

    test("returns entities from the detector", async () => {
      mockDetector({
        "test@example.com": [{ entity_type: "EMAIL_ADDRESS", start: 0, end: 16, score: 0.99 }],
      });

      const detector = new PIIDetector();
      const entities = await detector.detectPII("test@example.com");

      expect(entities).toHaveLength(1);
      expect(entities[0].entity_type).toBe("EMAIL_ADDRESS");
    });

    test("returns empty array for text without PII", async () => {
      mockDetector({});

      const detector = new PIIDetector();
      const entities = await detector.detectPII("Hello world");

      expect(entities).toHaveLength(0);
    });

    test("sends configured phone regions to the detector", async () => {
      const config = getConfig();
      const previousPhoneRegions = config.pii_detection.phone_regions;
      config.pii_detection.phone_regions = ["US", "IN", "IT"];
      const analyzeRequests = mockDetector({});

      try {
        const detector = new PIIDetector();
        await detector.detectPII("Call 080 1234 5678");

        expect(analyzeRequests).toHaveLength(1);
        expect(analyzeRequests[0]).toMatchObject({
          text: "Call 080 1234 5678",
          phone_regions: ["US", "IN", "IT"],
        });
      } finally {
        config.pii_detection.phone_regions = previousPhoneRegions;
      }
    });
  });

  describe("healthCheck", () => {
    test("returns true when the detector is healthy", async () => {
      mockDetector({});

      const detector = new PIIDetector();
      const healthy = await detector.healthCheck();

      expect(healthy).toBe(true);
    });

    test("returns false when the detector is unavailable", async () => {
      globalThis.fetch = mock(async () => {
        throw new Error("Connection refused");
      }) as unknown as typeof fetch;

      const detector = new PIIDetector();
      const healthy = await detector.healthCheck();

      expect(healthy).toBe(false);
    });

    test("returns false when the detector health endpoint reports an error", async () => {
      globalThis.fetch = mock(async () => {
        return new Response("Unavailable", { status: 503 });
      }) as unknown as typeof fetch;

      const detector = new PIIDetector();
      const healthy = await detector.healthCheck();

      expect(healthy).toBe(false);
    });
  });

  describe("subtractPlaceholderOverlaps", () => {
    const text = "left [[TOKEN_1]] right";
    const placeholders = ["[[TOKEN_1]]"];

    test("removes an entity fully inside a placeholder", () => {
      const entities = [{ entity_type: "PERSON", start: 7, end: 14, score: 0.91 }];

      expect(subtractPlaceholderOverlaps(text, entities, placeholders)).toEqual([]);
    });

    test("leaves non-overlapping entities unchanged", () => {
      const entities = [
        { entity_type: "PERSON", start: 0, end: 4, score: 0.91 },
        { entity_type: "LOCATION", start: 17, end: 22, score: 0.82 },
      ];

      expect(subtractPlaceholderOverlaps(text, entities, placeholders)).toEqual(entities);
    });

    test("keeps the uncovered left fragment of a partial overlap", () => {
      const entities = [{ entity_type: "PERSON", start: 0, end: 10, score: 0.91 }];

      expect(subtractPlaceholderOverlaps(text, entities, placeholders)).toEqual([
        { entity_type: "PERSON", start: 0, end: 5, score: 0.91 },
      ]);
    });

    test("keeps the uncovered right fragment of a partial overlap", () => {
      const entities = [{ entity_type: "PERSON", start: 10, end: 22, score: 0.91 }];

      expect(subtractPlaceholderOverlaps(text, entities, placeholders)).toEqual([
        { entity_type: "PERSON", start: 16, end: 22, score: 0.91 },
      ]);
    });

    test("splits an entity around a placeholder", () => {
      const entities = [{ entity_type: "PERSON", start: 0, end: 22, score: 0.91 }];

      expect(subtractPlaceholderOverlaps(text, entities, placeholders)).toEqual([
        { entity_type: "PERSON", start: 0, end: 5, score: 0.91 },
        { entity_type: "PERSON", start: 16, end: 22, score: 0.91 },
      ]);
    });

    test("subtracts multiple placeholders from one spanning entity", () => {
      const multiText = "aa [[ONE_1]] bb [[TWO_2]] cc";
      const entities = [{ entity_type: "LOCATION", start: 1, end: 27, score: 0.83 }];

      expect(subtractPlaceholderOverlaps(multiText, entities, ["[[ONE_1]]", "[[TWO_2]]"])).toEqual([
        { entity_type: "LOCATION", start: 1, end: 3, score: 0.83 },
        { entity_type: "LOCATION", start: 12, end: 16, score: 0.83 },
        { entity_type: "LOCATION", start: 25, end: 27, score: 0.83 },
      ]);
    });
  });

  describe("filterAllowlistedEntities", () => {
    test("filters entities matching allowlist pattern", () => {
      const text = "You are Claude Code, Anthropic's official CLI for Claude.";
      const entities = [{ entity_type: "PERSON", start: 8, end: 14, score: 0.9 }];
      const allowlist = [
        { pattern: "You are Claude Code, Anthropic's official CLI for Claude.", regex: false },
      ];

      const result = filterAllowlistedEntities(text, entities, allowlist);

      expect(result).toHaveLength(0);
    });

    test("keeps entities not in allowlist", () => {
      const text = "Contact John Doe at john@example.com";
      const entities = [
        { entity_type: "PERSON", start: 8, end: 16, score: 0.9 },
        { entity_type: "EMAIL_ADDRESS", start: 20, end: 36, score: 0.95 },
      ];
      const allowlist = [{ pattern: "Claude", regex: false }];

      const result = filterAllowlistedEntities(text, entities, allowlist);

      expect(result).toHaveLength(2);
    });

    test("filters when entity text is contained in allowlist pattern", () => {
      const text = "Hello Claude, how are you?";
      const entities = [{ entity_type: "PERSON", start: 6, end: 12, score: 0.85 }];
      const allowlist = [{ pattern: "You are Claude Code", regex: false }];

      const result = filterAllowlistedEntities(text, entities, allowlist);

      expect(result).toHaveLength(0);
    });

    test("returns all entities when allowlist is empty", () => {
      const text = "Contact Claude at claude@example.com";
      const entities = [
        { entity_type: "PERSON", start: 8, end: 14, score: 0.9 },
        { entity_type: "EMAIL_ADDRESS", start: 18, end: 36, score: 0.95 },
      ];

      const result = filterAllowlistedEntities(text, entities, []);

      expect(result).toHaveLength(2);
    });

    test("filters entities matching regex allowlist pattern", () => {
      const text = "Reference TEST-1234 is public";
      const entities = [{ entity_type: "CUSTOMER_ID", start: 10, end: 19, score: 0.9 }];
      const allowlist = [{ pattern: "TEST-\\d+", regex: true }];

      const result = filterAllowlistedEntities(text, entities, allowlist);

      expect(result).toHaveLength(0);
    });

    test("does not filter when a regex allowlist only partially matches the entity", () => {
      const text = "card 1234567890123456 end";
      const entities = [{ entity_type: "CREDIT_CARD", start: 5, end: 21, score: 0.99 }];
      const allowlist = [{ pattern: "\\d{4}", regex: true }];

      const result = filterAllowlistedEntities(text, entities, allowlist);

      expect(result).toHaveLength(1);
    });

    test("does not let short ASCII allowlist literals un-mask longer detected entities", () => {
      const text = "SYNTHETIC WALTER 01 at FIRST SYNTHETIC CORP 01 bought ELECTRIC SYNTHETIC CO 01";
      const entities = [
        { entity_type: "PERSON", start: 0, end: "SYNTHETIC WALTER 01".length, score: 0.9 },
        {
          entity_type: "UNLISTED_ORG",
          start: text.indexOf("FIRST SYNTHETIC CORP 01"),
          end: text.indexOf("FIRST SYNTHETIC CORP 01") + "FIRST SYNTHETIC CORP 01".length,
          score: 0.92,
        },
        {
          entity_type: "UNLISTED_ORG",
          start: text.indexOf("ELECTRIC SYNTHETIC CO 01"),
          end: text.indexOf("ELECTRIC SYNTHETIC CO 01") + "ELECTRIC SYNTHETIC CO 01".length,
          score: 0.92,
        },
      ];
      const allowlist = [
        { pattern: "ALT", regex: false },
        { pattern: "IR", regex: false },
        { pattern: "CTR", regex: false },
      ];

      const result = filterAllowlistedEntities(text, entities, allowlist);

      expect(result).toHaveLength(3);
    });

    test("does not un-mask partial mid-word ASCII fragments inside an allowlist sentence", () => {
      const text = "Check ud and Claude";
      const entities = [
        { entity_type: "PERSON", start: 6, end: 8, score: 0.8 },
        { entity_type: "PERSON", start: 13, end: 19, score: 0.9 },
      ];
      const allowlist = [{ pattern: "You are Claude Code", regex: false }];

      const result = filterAllowlistedEntities(text, entities, allowlist);

      expect(result).toEqual([{ entity_type: "PERSON", start: 6, end: 8, score: 0.8 }]);
    });

    test("treats underscore as part of an ASCII word in literal and regex allowlist matching", () => {
      const text = "REF_PART-ABC REF_SKU-123 PART-ABC SKU-123";
      const entities = [
        { entity_type: "CUSTOMER_NAME", start: 4, end: 12, score: 0.9 },
        { entity_type: "CUSTOMER_NAME", start: 17, end: 24, score: 0.9 },
        { entity_type: "CUSTOMER_NAME", start: 25, end: 33, score: 0.9 },
        { entity_type: "CUSTOMER_NAME", start: 34, end: 41, score: 0.9 },
      ];
      const allowlist = [
        { pattern: "\\bPART-[A-Za-z0-9_-]{3,}\\b", regex: true },
        { pattern: "SKU-123", regex: false },
        { pattern: "has REF_Claude inside", regex: false },
      ];

      const result = filterAllowlistedEntities(text, entities, allowlist);
      expect(result.map((e) => text.slice(e.start, e.end))).toEqual(["PART-ABC", "SKU-123"]);

      const underText = "Claude";
      const underEntities = [{ entity_type: "PERSON", start: 0, end: 6, score: 0.9 }];
      expect(filterAllowlistedEntities(underText, underEntities, allowlist)).toHaveLength(1);
    });
  });

  describe("filterExactAllowlistedEntities", () => {
    test("only un-masks denylist matches that match an allowlist literal or anchored regex in full", () => {
      const text = "CTR, ALT, SKU-123, ALT SYNTHETIC VENDOR 01, CTR SYNTHETIC CARRIER 01";
      const denylisted = [
        { entity_type: "CUSTOMER_NAME", start: 0, end: 3, score: 1 },
        { entity_type: "CUSTOMER_NAME", start: 5, end: 8, score: 1 },
        { entity_type: "CUSTOMER_NAME", start: 10, end: 17, score: 1 },
        { entity_type: "CUSTOMER_NAME", start: 19, end: 42, score: 1 },
        { entity_type: "CUSTOMER_NAME", start: 44, end: 68, score: 1 },
      ];
      const allowlist = [
        { pattern: "CTR", regex: false },
        { pattern: "ALT", regex: false },
        { pattern: "SKU-\\d+", regex: true },
      ];

      const result = filterExactAllowlistedEntities(text, denylisted, allowlist);

      expect(result.map((e) => text.slice(e.start, e.end))).toEqual([
        "ALT SYNTHETIC VENDOR 01",
        "CTR SYNTHETIC CARRIER 01",
      ]);
    });

    test("does not un-mask exact allowlist literals when adjacent to ASCII alphanumeric characters", () => {
      const text = "SALT and ALT";
      const denylisted = [
        { entity_type: "CUSTOMER_NAME", start: 1, end: 4, score: 1 },
        { entity_type: "CUSTOMER_NAME", start: 9, end: 12, score: 1 },
      ];
      const allowlist = [{ pattern: "ALT", regex: false }];

      const result = filterExactAllowlistedEntities(text, denylisted, allowlist);

      expect(result).toEqual([{ entity_type: "CUSTOMER_NAME", start: 1, end: 4, score: 1 }]);
    });

    test("treats underscore as a word character so REF_PART-ABC and REF_SKU-123 are not un-masked", () => {
      const text = "REF_PART-ABC, REF_SKU-123, PART-ABC_1, PART-ABC, SKU-123";
      const partInRef = text.indexOf("PART-ABC", 0);
      const skuInRef = text.indexOf("SKU-123", 0);
      const partWithSuffix = text.indexOf("PART-ABC_1");
      const standalonePart = text.lastIndexOf("PART-ABC");
      const standaloneSku = text.lastIndexOf("SKU-123");
      const denylisted = [
        { entity_type: "CUSTOMER_NAME", start: partInRef, end: partInRef + 8, score: 1 },
        { entity_type: "CUSTOMER_NAME", start: skuInRef, end: skuInRef + 7, score: 1 },
        { entity_type: "CUSTOMER_NAME", start: partWithSuffix, end: partWithSuffix + 8, score: 1 },
        { entity_type: "CUSTOMER_NAME", start: standalonePart, end: standalonePart + 8, score: 1 },
        { entity_type: "CUSTOMER_NAME", start: standaloneSku, end: standaloneSku + 7, score: 1 },
      ];
      const allowlist = [
        { pattern: "\\bPART-[A-Za-z0-9_-]{3,}\\b", regex: true },
        { pattern: "SKU-123", regex: false },
      ];

      const result = filterExactAllowlistedEntities(text, denylisted, allowlist);

      expect(result).toEqual(denylisted.slice(0, 3));
    });
  });

  describe("findDenylistedEntities", () => {
    test("finds literal denylist patterns", () => {
      const result = findDenylistedEntities("ProjectX uses ProjectX-API", [
        { pattern: "ProjectX", type: "PROJECT_NAME", regex: false },
      ]);

      expect(result).toEqual([
        { entity_type: "PROJECT_NAME", start: 0, end: 8, score: 1 },
        { entity_type: "PROJECT_NAME", start: 14, end: 22, score: 1 },
      ]);
    });

    test("finds regex denylist patterns", () => {
      const result = findDenylistedEntities("Customers CUST-123456 and CUST-654321", [
        { pattern: "CUST-\\d{6}", type: "CUSTOMER_ID", regex: true },
      ]);

      expect(result).toEqual([
        { entity_type: "CUSTOMER_ID", start: 10, end: 21, score: 1 },
        { entity_type: "CUSTOMER_ID", start: 26, end: 37, score: 1 },
      ]);
    });

    test("matches regex syntax literally unless regex is enabled", () => {
      const result = findDenylistedEntities("Internal [ProjectX", [
        { pattern: "[ProjectX", type: "PROJECT_NAME", regex: false },
      ]);

      expect(result).toEqual([{ entity_type: "PROJECT_NAME", start: 9, end: 18, score: 1 }]);
    });

    test("matches regex patterns containing escaped non-syntax characters", () => {
      const result = findDenylistedEntities("Customer CUST-123456 onboarded", [
        { pattern: "CUST\\-\\d{6}", type: "CUSTOMER_ID", regex: true },
      ]);

      expect(result).toEqual([{ entity_type: "CUSTOMER_ID", start: 9, end: 20, score: 1 }]);
    });

    test("ignores matches that fall inside a known placeholder", () => {
      const result = findDenylistedEntities(
        "conn [[CONNECTION_STRING_1]] ProjectX",
        [
          { pattern: "\\d+", type: "NUM", regex: true },
          { pattern: "ProjectX", type: "PROJECT_NAME", regex: false },
        ],
        ["[[CONNECTION_STRING_1]]"],
      );

      expect(result).toEqual([{ entity_type: "PROJECT_NAME", start: 29, end: 37, score: 1 }]);
    });

    test("checks allowlist before slicing placeholders so partial fragments like ALT[[ORG_1]] stay masked", () => {
      const result = findDenylistedEntities(
        "ALT[[ORG_1]] and ALT",
        [
          { pattern: "ALT\\[\\[ORG_1\\]\\]", type: "CUSTOMER_NAME", regex: true },
          { pattern: "ALT", type: "CUSTOMER_NAME", regex: false },
        ],
        ["[[ORG_1]]"],
        [{ pattern: "ALT", regex: false }],
      );

      expect(result).toEqual([{ entity_type: "CUSTOMER_NAME", start: 0, end: 3, score: 1 }]);
    });
  });

  describe("mergeDenylistEntities", () => {
    test("returns detector entities unchanged when there is no denylist", () => {
      const detected = [{ entity_type: "EMAIL_ADDRESS", start: 0, end: 16, score: 0.9 }];

      expect(mergeDenylistEntities(detected, [])).toBe(detected);
    });

    test("adds non-overlapping denylist matches", () => {
      const detected = [{ entity_type: "EMAIL_ADDRESS", start: 0, end: 5, score: 0.9 }];
      const denylisted = [{ entity_type: "PROJECT_NAME", start: 10, end: 18, score: 1 }];

      expect(mergeDenylistEntities(detected, denylisted)).toEqual([
        { entity_type: "EMAIL_ADDRESS", start: 0, end: 5, score: 0.9 },
        { entity_type: "PROJECT_NAME", start: 10, end: 18, score: 1 },
      ]);
    });

    test("keeps the full detector span when a denylist match is contained within it", () => {
      const detected = [{ entity_type: "EMAIL_ADDRESS", start: 0, end: 17, score: 0.95 }];
      const denylisted = [{ entity_type: "PROJECT_NAME", start: 0, end: 8, score: 1 }];

      expect(mergeDenylistEntities(detected, denylisted)).toEqual([
        { entity_type: "EMAIL_ADDRESS", start: 0, end: 17, score: 1 },
      ]);
    });

    test("unions a partial overlap so no covered region is left unmasked", () => {
      const detected = [{ entity_type: "PERSON", start: 0, end: 10, score: 0.9 }];
      const denylisted = [{ entity_type: "PROJECT_NAME", start: 5, end: 15, score: 1 }];

      expect(mergeDenylistEntities(detected, denylisted)).toEqual([
        { entity_type: "PERSON", start: 0, end: 15, score: 1 },
      ]);
    });

    test("returns denylist-only matches when the detector found nothing", () => {
      const denylisted = [{ entity_type: "PROJECT_NAME", start: 0, end: 8, score: 1 }];

      expect(mergeDenylistEntities([], denylisted)).toEqual([
        { entity_type: "PROJECT_NAME", start: 0, end: 8, score: 1 },
      ]);
    });
  });

  describe("local profile path protection", () => {
    test("protects local .hermes/profiles/<name> prefix as LOCAL_PROFILE_PATH and prevents case-insensitive denylist corruption while still masking prose", async () => {
      const config = getConfig();
      const previousEnabled = config.pii_detection.enabled;
      const previousDenylist = config.masking.denylist;
      config.pii_detection.enabled = true;
      config.masking.denylist = [
        { pattern: "\\bacme\\b", type: "CUSTOMER_NAME", regex: true, case_insensitive: true },
      ];
      mockDetector({
        alice: [{ entity_type: "PERSON", start: 12, end: 17, score: 0.99 }],
      });

      const content =
        "Read /Users/alice/.hermes/profiles/acme/cache/documents/contract.pdf for Acme Corp";

      try {
        const detector = new PIIDetector();
        const request = createRequest([{ role: "user", content }]);
        const result = await detector.analyzeRequest(request, openaiExtractor);

        expect(result.hasPII).toBe(true);
        const entities = result.spanEntities[0];
        const profileEntity = entities.find((e) => e.entity_type === "LOCAL_PROFILE_PATH");
        expect(profileEntity).toBeDefined();
        expect(content.slice(profileEntity?.start, profileEntity?.end)).toBe(
          "/Users/alice/.hermes/profiles/acme",
        );
        const customerEntities = entities.filter((e) => e.entity_type === "CUSTOMER_NAME");
        expect(customerEntities).toHaveLength(1);
        expect(content.slice(customerEntities[0].start, customerEntities[0].end)).toBe("Acme");
      } finally {
        config.pii_detection.enabled = previousEnabled;
        config.masking.denylist = previousDenylist;
      }
    });
  });

  describe("batching and hash-only LRU cache", () => {
    test("reuses cached detector outputs across multi-turn requests and isolates mutations", async () => {
      let httpCalls = 0;
      const batchPayloads: string[][] = [];
      const singlePayloads: string[] = [];

      globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
        const urlStr = url.toString();
        if (urlStr.endsWith("/analyze/batch") && init?.body) {
          httpCalls++;
          const body = JSON.parse(init.body as string) as { texts: string[] };
          batchPayloads.push(body.texts);
          return new Response(
            JSON.stringify(
              body.texts.map((t) =>
                t.includes("alice@example.com")
                  ? [{ entity_type: "EMAIL_ADDRESS", start: 0, end: 17, score: 0.99 }]
                  : [],
              ),
            ),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (urlStr.endsWith("/analyze") && init?.body) {
          httpCalls++;
          const body = JSON.parse(init.body as string) as { text: string };
          singlePayloads.push(body.text);
          return new Response(JSON.stringify([]), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        return originalFetch(url, init);
      }) as unknown as typeof fetch;

      const detector = new PIIDetector();
      const turn1 = createRequest([
        { role: "user", content: "alice@example.com sent a file" },
        { role: "user", content: "follow up without pii" },
      ]);
      const r1 = await detector.analyzeRequest(turn1, openaiExtractor);
      expect(httpCalls).toBe(1);
      expect(batchPayloads).toEqual([["alice@example.com sent a file", "follow up without pii"]]);
      expect(r1.spanEntities[0]).toHaveLength(1);

      // Mutate returned entity to verify cache returns defensive copies
      r1.spanEntities[0][0].entity_type = "TAMPERED";

      // Turn 2 adds only one new message: history hits cache, only new message calls /analyze
      const turn2 = createRequest([
        { role: "user", content: "alice@example.com sent a file" },
        { role: "user", content: "follow up without pii" },
        { role: "user", content: "brand new third turn" },
      ]);
      const r2 = await detector.analyzeRequest(turn2, openaiExtractor);
      expect(httpCalls).toBe(2);
      expect(singlePayloads).toEqual(["brand new third turn"]);
      expect(r2.spanEntities[0][0].entity_type).toBe("EMAIL_ADDRESS");
      expect(r2.spanEntities[2]).toHaveLength(0);
    });

    test("isolates cache entries by strictAllPrices, detector params, and clears on config revision", async () => {
      const analyzeRequests = mockDetector({
        "price 100": [{ entity_type: "COST_FLOOR", start: 0, end: 9, score: 0.95 }],
      });
      const detector = new PIIDetector();

      await detector.detectPII("price 100", { strictAllPrices: false });
      await detector.detectPII("price 100", { strictAllPrices: false });
      expect(analyzeRequests).toHaveLength(1);

      // Different strictAllPrices option must miss cache
      await detector.detectPII("price 100", { strictAllPrices: true });
      expect(analyzeRequests).toHaveLength(2);

      // Config reload / setConfigForTest bumps revision and invalidates cache
      const current = getConfig();
      setConfigForTest(current);
      await detector.detectPII("price 100", { strictAllPrices: false });
      expect(analyzeRequests).toHaveLength(3);
    });

    test("applies live allowlist and denylist changes even when raw detector output hits cache", async () => {
      const config = getConfig();
      const prevAllow = config.masking.allowlist;
      const prevDeny = config.masking.denylist;
      const analyzeRequests = mockDetector({
        "Bob Smith": [{ entity_type: "PERSON", start: 0, end: 9, score: 0.95 }],
      });

      try {
        const detector = new PIIDetector();
        const req = createRequest([{ role: "user", content: "Bob Smith works at Acme" }]);

        const first = await detector.analyzeRequest(req, openaiExtractor);
        expect(analyzeRequests).toHaveLength(1);
        expect(first.spanEntities[0].map((e) => e.entity_type)).toEqual(["PERSON"]);

        // Add allowlist for Bob Smith + denylist for Acme without touching detector
        config.masking.allowlist = [...prevAllow, { pattern: "Bob Smith", regex: false }];
        config.masking.denylist = [{ pattern: "Acme", type: "ORG_NAME", regex: false }];

        const second = await detector.analyzeRequest(req, openaiExtractor);
        expect(analyzeRequests).toHaveLength(1); // detector cache hit
        expect(second.spanEntities[0].map((e) => e.entity_type)).toEqual(["ORG_NAME"]);
      } finally {
        config.masking.allowlist = prevAllow;
        config.masking.denylist = prevDeny;
      }
    });

    test("enforces LRU max entries, TTL expiration, and within-request dedup when cache disabled", async () => {
      const config = getConfig();
      const prevMax = config.pii_detection.cache_max_entries;
      const prevTtl = config.pii_detection.cache_ttl_seconds;
      const analyzeRequests = mockDetector({});

      try {
        config.pii_detection.cache_max_entries = 2;
        config.pii_detection.cache_ttl_seconds = 60;
        const detector = new PIIDetector();

        await detector.detectPII("alpha");
        await detector.detectPII("beta");
        await detector.detectPII("alpha"); // refreshes alpha recency
        await detector.detectPII("gamma"); // evicts beta
        expect(analyzeRequests).toHaveLength(3);

        await detector.detectPII("alpha"); // still cached
        expect(analyzeRequests).toHaveLength(3);
        await detector.detectPII("beta"); // evicted -> re-fetched
        expect(analyzeRequests).toHaveLength(4);

        // Disable cross-request cache; within-request duplicate spans still deduplicate
        config.pii_detection.cache_max_entries = 0;
        const dupReq = createRequest([
          { role: "user", content: "repeated span" },
          { role: "user", content: "repeated span" },
        ]);
        await detector.analyzeRequest(dupReq, openaiExtractor);
        expect(analyzeRequests).toHaveLength(5);
        await detector.analyzeRequest(dupReq, openaiExtractor);
        expect(analyzeRequests).toHaveLength(6);
      } finally {
        config.pii_detection.cache_max_entries = prevMax;
        config.pii_detection.cache_ttl_seconds = prevTtl;
      }
    });

    test("chunks batches sequentially by batch_size and MAX_BATCH_CHARS with maxInFlight=1", async () => {
      const config = getConfig();
      const prevBatch = config.pii_detection.batch_size;
      config.pii_detection.batch_size = 2;

      const callShapes: Array<{ endpoint: string; count: number }> = [];
      let inFlight = 0;
      let maxInFlight = 0;

      globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
        const urlStr = url.toString();
        inFlight++;
        maxInFlight = Math.max(maxInFlight, inFlight);
        await new Promise((resolve) => setTimeout(resolve, 5));
        inFlight--;

        if (urlStr.endsWith("/analyze/batch") && init?.body) {
          const body = JSON.parse(init.body as string) as { texts: string[] };
          callShapes.push({ endpoint: "batch", count: body.texts.length });
          return new Response(JSON.stringify(body.texts.map(() => [])), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        if (urlStr.endsWith("/analyze") && init?.body) {
          callShapes.push({ endpoint: "single", count: 1 });
          return new Response(JSON.stringify([]), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        return originalFetch(url, init);
      }) as unknown as typeof fetch;

      try {
        const detector = new PIIDetector();
        const huge = "x".repeat(MAX_BATCH_CHARS + 10);
        const spans: TextSpan[] = [
          { text: "one", path: "0", messageIndex: 0, partIndex: 0, role: "user" },
          { text: "two", path: "1", messageIndex: 1, partIndex: 0, role: "user" },
          { text: huge, path: "2", messageIndex: 2, partIndex: 0, role: "user" },
          { text: "four", path: "3", messageIndex: 3, partIndex: 0, role: "user" },
        ];
        await detector.analyzeRequest(spans, spanExtractor);

        expect(maxInFlight).toBe(1);
        expect(callShapes).toEqual([
          { endpoint: "batch", count: 2 },
          { endpoint: "single", count: 1 },
          { endpoint: "single", count: 1 },
        ]);
      } finally {
        config.pii_detection.batch_size = prevBatch;
      }
    });

    test("falls back seamlessly to /analyze when /analyze/batch returns 404 or 405", async () => {
      for (const unsupportedStatus of [404, 405]) {
        let batchAttempts = 0;
        const singleTexts: string[] = [];

        globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
          const urlStr = url.toString();
          if (urlStr.endsWith("/analyze/batch")) {
            batchAttempts++;
            return new Response("Not Found", { status: unsupportedStatus });
          }
          if (urlStr.endsWith("/analyze") && init?.body) {
            const body = JSON.parse(init.body as string) as { text: string };
            singleTexts.push(body.text);
            return new Response(JSON.stringify([]), {
              status: 200,
              headers: { "Content-Type": "application/json" },
            });
          }
          return originalFetch(url, init);
        }) as unknown as typeof fetch;

        const detector = new PIIDetector();
        await detector.analyzeRequest(
          createRequest([
            { role: "user", content: "msg-a" },
            { role: "user", content: "msg-b" },
          ]),
          openaiExtractor,
        );
        // Subsequent request remembers unsupported URL and skips /analyze/batch probe
        await detector.analyzeRequest(
          createRequest([
            { role: "user", content: "msg-c" },
            { role: "user", content: "msg-d" },
          ]),
          openaiExtractor,
        );

        expect(batchAttempts).toBe(1);
        expect(singleTexts).toEqual(["msg-a", "msg-b", "msg-c", "msg-d"]);
      }
    });

    test("fails closed on /analyze/batch 500 or length-mismatched response without fallback or caching", async () => {
      // 500 error must throw, never fall back to /analyze
      let singleCalled = false;
      globalThis.fetch = mock(async (url: string | URL | Request) => {
        const urlStr = url.toString();
        if (urlStr.endsWith("/analyze/batch")) {
          return new Response("boom", { status: 500, statusText: "Internal Server Error" });
        }
        if (urlStr.endsWith("/analyze")) {
          singleCalled = true;
        }
        return originalFetch(url);
      }) as unknown as typeof fetch;

      const detector = new PIIDetector();
      await expect(
        detector.analyzeRequest(
          createRequest([
            { role: "user", content: "fail-1" },
            { role: "user", content: "fail-2" },
          ]),
          openaiExtractor,
        ),
      ).rejects.toThrow("Detector API error: 500 Internal Server Error - boom");
      expect(singleCalled).toBe(false);

      // Mismatched batch array length must fail closed
      globalThis.fetch = mock(async (url: string | URL | Request) => {
        if (url.toString().endsWith("/analyze/batch")) {
          return new Response(JSON.stringify([[]]), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        return originalFetch(url);
      }) as unknown as typeof fetch;

      await expect(
        detector.analyzeRequest(
          createRequest([
            { role: "user", content: "fail-1" },
            { role: "user", content: "fail-2" },
          ]),
          openaiExtractor,
        ),
      ).rejects.toThrow("invalid /analyze/batch response format");
    });

    test("prevents stale in-flight responses from overwriting post-reload cache or batch support state", async () => {
      let releaseStaleSingle: (() => void) | undefined;
      let releaseStaleBatch404: (() => void) | undefined;
      let singleCalls = 0;
      let batchCalls = 0;

      globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
        const urlStr = url.toString();
        if (urlStr.endsWith("/analyze") && init?.body) {
          singleCalls++;
          const callNum = singleCalls;
          if (callNum === 1) {
            // Stale pre-reload request resolves AFTER the post-reload request finishes
            await new Promise<void>((resolve) => {
              releaseStaleSingle = resolve;
            });
            return new Response(JSON.stringify([]), {
              status: 200,
              headers: { "Content-Type": "application/json" },
            });
          }
          return new Response(
            JSON.stringify([{ entity_type: "PERSON", start: 0, end: 5, score: 0.95 }]),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        if (urlStr.endsWith("/analyze/batch") && init?.body) {
          batchCalls++;
          const body = JSON.parse(init.body as string) as { texts: string[] };
          if (batchCalls === 1) {
            await new Promise<void>((resolve) => {
              releaseStaleBatch404 = resolve;
            });
            return new Response("Not Found", { status: 404 });
          }
          return new Response(JSON.stringify(body.texts.map(() => [])), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }

        return originalFetch(url, init);
      }) as unknown as typeof fetch;

      const detector = new PIIDetector();
      // Start stale single request under revision R0
      const staleSinglePromise = detector.detectPII("Alice Smith");
      // Config reloads -> revision R1
      setConfigForTest(getConfig());
      // Post-reload request populates R1 cache with 1 entity
      const freshEntities = await detector.detectPII("Alice Smith");
      expect(freshEntities).toHaveLength(1);
      // Now let stale R0 response finish; it must NOT overwrite R1 cache
      releaseStaleSingle?.();
      expect(await staleSinglePromise).toEqual([]);
      expect(await detector.detectPII("Alice Smith")).toHaveLength(1);
      expect(singleCalls).toBe(2);

      // Same guard for stale /analyze/batch 404 arriving after reload
      const staleBatchPromise = detector.analyzeRequest(
        createRequest([
          { role: "user", content: "old-a" },
          { role: "user", content: "old-b" },
        ]),
        openaiExtractor,
      );
      setConfigForTest(getConfig());
      await detector.analyzeRequest(
        createRequest([
          { role: "user", content: "new-a" },
          { role: "user", content: "new-b" },
        ]),
        openaiExtractor,
      );
      releaseStaleBatch404?.();
      await staleBatchPromise;

      // Subsequent post-reload request must still use /analyze/batch (not downgraded by stale 404)
      const batchCallsBefore = batchCalls;
      await detector.analyzeRequest(
        createRequest([
          { role: "user", content: "new-c" },
          { role: "user", content: "new-d" },
        ]),
        openaiExtractor,
      );
      expect(batchCalls).toBe(batchCallsBefore + 1);
    });

    test("scales batch request timeout by batch length while preserving fail-closed timeout", async () => {
      const config = getConfig();
      const previousTimeout = config.pii_detection.detector_timeout;
      const originalTimeout = AbortSignal.timeout;
      const recordedTimeouts: number[] = [];

      config.pii_detection.detector_timeout = 2;
      AbortSignal.timeout = mock((ms: number) => {
        recordedTimeouts.push(ms);
        return originalTimeout(ms);
      }) as unknown as typeof AbortSignal.timeout;

      globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
        if (url.toString().endsWith("/analyze/batch") && init?.body) {
          const body = JSON.parse(init.body as string) as { texts: string[] };
          return new Response(JSON.stringify(body.texts.map(() => [])), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        return originalFetch(url, init);
      }) as unknown as typeof fetch;

      try {
        const detector = new PIIDetector();
        await detector.analyzeRequest(
          createRequest([
            { role: "user", content: "t-1" },
            { role: "user", content: "t-2" },
            { role: "user", content: "t-3" },
          ]),
          openaiExtractor,
        );
        // 3 texts in one batch with detector_timeout=2s -> 6000ms budget
        expect(recordedTimeouts).toEqual([6000]);

        // Disabling timeout (0) keeps signal undefined for batch too
        config.pii_detection.detector_timeout = 0;
        let observedSignal: AbortSignal | null | undefined = null;
        globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
          if (url.toString().endsWith("/analyze/batch") && init?.body) {
            observedSignal = init.signal;
            const body = JSON.parse(init.body as string) as { texts: string[] };
            return new Response(JSON.stringify(body.texts.map(() => [])), {
              status: 200,
              headers: { "Content-Type": "application/json" },
            });
          }
          return originalFetch(url, init);
        }) as unknown as typeof fetch;

        await detector.analyzeRequest(
          createRequest([
            { role: "user", content: "t-4" },
            { role: "user", content: "t-5" },
          ]),
          openaiExtractor,
        );
        expect(observedSignal).toBeUndefined();
      } finally {
        config.pii_detection.detector_timeout = previousTimeout;
        AbortSignal.timeout = originalTimeout;
      }
    });

    test("replaces lone UTF-16 surrogates with U+FFFD on both single and batch analyze", async () => {
      const seenSingle: string[] = [];
      const seenBatch: string[][] = [];

      globalThis.fetch = mock(async (url: string | URL | Request, init?: RequestInit) => {
        const urlStr = url.toString();
        if (urlStr.endsWith("/analyze") && init?.body) {
          const body = JSON.parse(init.body as string) as { text: string };
          seenSingle.push(body.text);
          return new Response(JSON.stringify([]), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        if (urlStr.endsWith("/analyze/batch") && init?.body) {
          const body = JSON.parse(init.body as string) as { texts: string[] };
          seenBatch.push(body.texts);
          return new Response(JSON.stringify(body.texts.map(() => [])), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        return originalFetch(url, init);
      }) as unknown as typeof fetch;

      const detector = new PIIDetector();
      const broken = "prefix \ud83d suffix";
      await detector.detectPII(broken, { cache: false });
      await detector.detectPIIMany([broken, "clean"]);

      expect(seenSingle).toEqual(["prefix \ufffd suffix"]);
      expect(seenBatch).toEqual([["prefix \ufffd suffix", "clean"]]);
      expect(seenSingle[0].length).toBe(broken.length);
    });
  });
});
