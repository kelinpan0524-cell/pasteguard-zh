import { afterEach, describe, expect, mock, test } from "bun:test";
import { Hono } from "hono";
import { getConfig } from "../config";
import { getLogger, Logger, normalizeRequestSource } from "../logging/logger";
import { filterAllowlistedEntities, type PIIDetectionResult, PIIDetector } from "../pii/detect";

const mockAnalyzeRequest = mock<() => Promise<PIIDetectionResult>>(() =>
  Promise.resolve({
    hasPII: false,
    spanEntities: [],
    allEntities: [],
    scanTimeMs: 0,
  }),
);
const mockLogRequest = mock(() => {});

mock.module("../pii/detect", () => ({
  PIIDetector,
  filterAllowlistedEntities,
  getPIIDetector: () => ({
    analyzeRequest: mockAnalyzeRequest,
    detectPII: mock(() => Promise.resolve([])),
    healthCheck: mock(() => Promise.resolve(true)),
  }),
}));

mock.module("../logging/logger", () => ({
  getLogger,
  Logger,
  logRequest: mockLogRequest,
  normalizeRequestSource,
}));

const { codexRoutes } = await import("./codex");

const app = new Hono();
app.route("/codex", codexRoutes);

const originalFetch = globalThis.fetch;
const config = getConfig();
const originalMode = config.mode;
const originalSecretsAction = config.secrets_detection.action;
const originalSecretsIrreversible = config.masking.secrets_irreversible;
const originalPlaceholderMode = config.masking.placeholder_mode;
const originalShowMarkers = config.masking.show_markers;
const originalMarkerText = config.masking.marker_text;
const originalRequestTimeout = config.server.request_timeout;

interface CapturedRequest {
  url: string;
  method: string;
  headers: Headers;
  body: string;
}

afterEach(() => {
  globalThis.fetch = originalFetch;
  config.mode = originalMode;
  config.secrets_detection.action = originalSecretsAction;
  config.masking.secrets_irreversible = originalSecretsIrreversible;
  config.masking.placeholder_mode = originalPlaceholderMode;
  config.masking.show_markers = originalShowMarkers;
  config.masking.marker_text = originalMarkerText;
  config.server.request_timeout = originalRequestTimeout;
  mockAnalyzeRequest.mockResolvedValue({
    hasPII: false,
    spanEntities: [],
    allEntities: [],
    scanTimeMs: 0,
  });
  mockLogRequest.mockClear();
});

describe("Codex proxy", () => {
  test.each(["single", "item", "all"])("restores Responses SSE by event (%s)", async (fold) => {
    config.masking.placeholder_mode = "stable_hash";
    config.masking.show_markers = false;
    const input = "合成星云零号机构";
    const org = { entity_type: "ORG_NAME", start: 0, end: input.length, score: 0.99 };
    mockAnalyzeRequest.mockResolvedValueOnce({
      hasPII: true,
      spanEntities: [[org]],
      allEntities: [org],
      scanTimeMs: 0,
    });
    const events = (text: string) => {
      const item = { type: "message", role: "assistant", content: [{ type: "output_text", text }] };
      return [
        { type: "response.output_text.delta", delta: text },
        { type: "response.output_item.done", item },
        { type: "response.completed", response: { output: [item] } },
      ];
    };
    let outbound = "";
    globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
      outbound = String(init?.body);
      const wire = events(JSON.parse(outbound).input)
        .map((event) => {
          const json = JSON.stringify(event);
          const split = fold === "all" || (fold === "item" && event.item);
          return `event: ${event.type}\ndata: ${split ? json.replace(",", ",\ndata: ") : json}\n\n`;
        })
        .join("");
      return new Response(wire, { headers: { "Content-Type": "text/event-stream" } });
    }) as typeof fetch;
    const res = await app.request("/codex/responses", {
      method: "POST",
      body: JSON.stringify({ model: "gpt-5.5", input, stream: true }),
      headers: { Authorization: "Bearer synthetic", "Content-Type": "application/json" },
    });
    expect(res.status).toBe(200);
    expect(outbound).not.toContain(input);
    expect(JSON.parse(outbound).input).toMatch(/^\[\[ORG_NAME_[0-9a-f]{6}\]\]$/);
    const frames = (await res.text()).replaceAll("\r\n", "\n").split("\n\n");
    expect(frames.pop()).toBe("");
    const parsed = frames.map((frame) => {
      const lines = frame.split("\n");
      const data = lines
        .filter((line) => line.startsWith("data:"))
        .map((line) => line.replace(/^data: ?/, ""))
        .join("\n");
      const payload = JSON.parse(data);
      expect(lines[0]).toBe(`event: ${payload.type}`);
      return payload;
    });
    expect(parsed).toEqual(events(input));
  });

  test("inspects and forwards POST /codex/responses to the configured Codex upstream", async () => {
    const calls: CapturedRequest[] = [];
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init);
      calls.push({
        url: request.url,
        method: request.method,
        headers: new Headers(request.headers),
        body: await request.clone().text(),
      });
      return Promise.resolve(new Response("ok", { status: 200 }));
    }) as typeof fetch;

    const res = await app.request("/codex/responses", {
      method: "POST",
      body: JSON.stringify({ model: "gpt-5.5", input: "Reply ok", stream: true }),
      headers: {
        Authorization: "Bearer chatgpt-token",
        "Content-Type": "application/json",
      },
    });

    expect(res.status).toBe(200);
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(
      `${getConfig().providers.codex.base_url.replace(/\/$/, "")}/responses`,
    );
    expect(calls[0].method).toBe("POST");
    expect(calls[0].headers.get("authorization")).toBe("Bearer chatgpt-token");
    expect(JSON.parse(calls[0].body)).toEqual({
      model: "gpt-5.5",
      input: "Reply ok",
      stream: true,
    });
    expect(mockLogRequest).toHaveBeenCalled();
  });

  test("forwards client headers without PasteGuard or transport headers on protected responses", async () => {
    let upstreamHeaders = new Headers();
    globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      upstreamHeaders = new Headers(init?.headers);
      return Response.json({ output: [] });
    }) as typeof fetch;

    const res = await app.request("/codex/responses", {
      method: "POST",
      body: JSON.stringify({ model: "gpt-5.5", input: "Reply ok" }),
      headers: {
        Authorization: "Bearer chatgpt-token",
        "X-Future-Provider-Feature": "enabled",
        "X-PasteGuard-Internal": "private",
        "X-OpenWebUI-User-Email": "identity@example.com",
        "X-OpenWebUI-Chat-Id": "chat-123",
        Host: "pasteguard.example",
        "X-Forwarded-Host": "client-supplied.example",
        "Content-Type": "application/json; charset=utf-8",
        "Content-Encoding": "gzip",
        "Content-Length": "999",
        Connection: "keep-alive, X-Client-Connection",
        "Keep-Alive": "timeout=5",
        "X-Client-Connection": "private",
      },
    });

    expect(res.status).toBe(200);
    expect(upstreamHeaders.get("authorization")).toBe("Bearer chatgpt-token");
    expect(upstreamHeaders.get("x-future-provider-feature")).toBe("enabled");
    expect(upstreamHeaders.get("x-forwarded-host")).toBe("pasteguard.example");
    expect(upstreamHeaders.get("content-type")).toBe("application/json");
    for (const name of [
      "x-pasteguard-internal",
      "x-openwebui-user-email",
      "x-openwebui-chat-id",
      "host",
      "content-length",
      "content-encoding",
      "connection",
      "keep-alive",
      "x-client-connection",
    ]) {
      expect(upstreamHeaders.has(name)).toBe(false);
    }
  });

  test("masks PII in POST /codex/responses and logs it for the dashboard", async () => {
    mockAnalyzeRequest.mockResolvedValueOnce({
      hasPII: true,
      spanEntities: [[{ entity_type: "EMAIL_ADDRESS", start: 6, end: 22, score: 0.99 }]],
      allEntities: [{ entity_type: "EMAIL_ADDRESS", start: 6, end: 22, score: 0.99 }],
      scanTimeMs: 3,
    });

    const calls: CapturedRequest[] = [];
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init);
      calls.push({
        url: request.url,
        method: request.method,
        headers: new Headers(request.headers),
        body: await request.clone().text(),
      });
      return Promise.resolve(
        new Response("data: {}\n\n", {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        }),
      );
    }) as typeof fetch;

    const res = await app.request("/codex/responses", {
      method: "POST",
      body: JSON.stringify({ model: "gpt-5.5", input: "Email john@example.com" }),
      headers: {
        Authorization: "Bearer chatgpt-token",
        "Content-Type": "application/json",
      },
    });

    expect(res.status).toBe(200);
    expect(res.headers.get("X-PasteGuard-Provider")).toBe("codex");
    expect(res.headers.get("X-PasteGuard-PII-Detected")).toBe("true");
    expect(res.headers.get("X-PasteGuard-PII-Masked")).toBe("true");
    expect(JSON.parse(calls[0].body)).toEqual({
      model: "gpt-5.5",
      input: "Email [[EMAIL_ADDRESS_1]]",
    });
    expect(mockLogRequest).toHaveBeenCalledWith(
      expect.objectContaining({
        provider: "codex",
        statusCode: 200,
      }),
      null,
    );
  });

  test("masks and logs Codex MCP output fields", async () => {
    const calls: CapturedRequest[] = [];
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init);
      calls.push({
        url: request.url,
        method: request.method,
        headers: new Headers(request.headers),
        body: await request.clone().text(),
      });
      return Promise.resolve(
        Response.json({
          output: [{ type: "message", content: [{ type: "output_text", text: "ok" }] }],
        }),
      );
    }) as typeof fetch;

    const res = await app.request("/codex/responses", {
      method: "POST",
      body: JSON.stringify({
        model: "gpt-5.5",
        input: [
          {
            type: "message",
            role: "user",
            content: [
              {
                type: "input_text",
                text: "Find ANSWER_CODE in the file output.",
              },
            ],
          },
          {
            type: "mcp_tool_call",
            output: "mcp output\nDATABASE_URL=postgres://mcp:secret@db.example.com/app",
          },
        ],
      }),
      headers: {
        Authorization: "Bearer chatgpt-token",
        "Content-Type": "application/json",
      },
    });

    expect(res.status).toBe(200);
    expect(calls).toHaveLength(1);

    const forwarded = JSON.parse(calls[0].body) as {
      input: Array<{ output?: string }>;
    };
    expect(forwarded.input[1].output).toContain("[REDACTED_CONNECTION_STRING]");
    expect(forwarded.input[1].output).not.toContain("postgres://mcp:secret");

    const logCalls = mockLogRequest.mock.calls as unknown as Array<
      [{ maskedContent?: string }, string | null]
    >;
    const logData = logCalls.at(-1)?.[0];
    expect(logData?.maskedContent).toContain("[mcp result]");
    expect(logData?.maskedContent).toContain("[REDACTED_CONNECTION_STRING]");
    expect(logData?.maskedContent).not.toContain("postgres://");
  });

  test("remasks known irreversible secrets and PII in Codex function_call.arguments history", async () => {
    const secret = "sk-proj-codexhistory123456789012345678901234567890123456";
    const email = "codex-user@example.com";
    const userText = `Use ${secret} for ${email}`;
    const emailStart = userText.indexOf(email);
    // Note: secret is replaced first with [REDACTED_API_KEY_SK], shifting email offset in masked text
    const maskedText = `Use [REDACTED_API_KEY_SK] for ${email}`;
    const maskedEmailStart = maskedText.indexOf(email);
    expect(emailStart).toBeGreaterThan(0);

    mockAnalyzeRequest.mockResolvedValueOnce({
      hasPII: true,
      spanEntities: [
        [
          {
            entity_type: "EMAIL_ADDRESS",
            start: maskedEmailStart,
            end: maskedEmailStart + email.length,
            score: 0.99,
          },
        ],
        [],
      ],
      allEntities: [
        {
          entity_type: "EMAIL_ADDRESS",
          start: maskedEmailStart,
          end: maskedEmailStart + email.length,
          score: 0.99,
        },
      ],
      scanTimeMs: 2,
    });

    const calls: CapturedRequest[] = [];
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init);
      calls.push({
        url: request.url,
        method: request.method,
        headers: new Headers(request.headers),
        body: await request.text(),
      });
      return Response.json({
        output: [{ type: "message", content: [{ type: "output_text", text: "ok" }] }],
      });
    }) as typeof fetch;

    const res = await app.request("/codex/responses", {
      method: "POST",
      body: JSON.stringify({
        model: "gpt-5.5",
        input: [
          {
            type: "message",
            role: "user",
            content: [{ type: "input_text", text: userText }],
          },
          {
            type: "function_call",
            role: "assistant",
            id: "fc_secret",
            call_id: "call_secret",
            name: "configure_client",
            arguments: JSON.stringify({ apiKey: secret, contact: email }),
          },
        ],
      }),
      headers: {
        Authorization: "Bearer chatgpt-token",
        "Content-Type": "application/json",
      },
    });

    expect(res.status).toBe(200);
    expect(calls).toHaveLength(1);
    const forwarded = JSON.parse(calls[0].body) as {
      input: Array<{ arguments?: string }>;
    };
    expect(calls[0].body).not.toContain(secret);
    expect(calls[0].body).not.toContain(email);
    expect(JSON.parse(forwarded.input[1].arguments!)).toEqual({
      apiKey: "[REDACTED_API_KEY_SK]",
      contact: "[[EMAIL_ADDRESS_1]]",
    });
  });

  test("blocks sensitive Codex requests in route mode instead of forwarding them", async () => {
    config.mode = "route";
    mockAnalyzeRequest.mockResolvedValueOnce({
      hasPII: true,
      spanEntities: [[{ entity_type: "EMAIL_ADDRESS", start: 6, end: 22, score: 0.99 }]],
      allEntities: [{ entity_type: "EMAIL_ADDRESS", start: 6, end: 22, score: 0.99 }],
      scanTimeMs: 3,
    });

    let fetchCalled = false;
    globalThis.fetch = (async (_input: string | URL | Request, _init?: RequestInit) => {
      fetchCalled = true;
      return Promise.resolve(new Response("unexpected"));
    }) as typeof fetch;

    const res = await app.request("/codex/responses", {
      method: "POST",
      body: JSON.stringify({ model: "gpt-5.5", input: "Email john@example.com" }),
      headers: {
        Authorization: "Bearer chatgpt-token",
        "Content-Type": "application/json",
      },
    });

    expect(res.status).toBe(400);
    expect(fetchCalled).toBe(false);
    expect(res.headers.get("X-PasteGuard-Mode")).toBe("route");
    expect(res.headers.get("X-PasteGuard-Provider")).toBe("codex");
    expect(res.headers.get("X-PasteGuard-PII-Detected")).toBe("true");
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe("route_mode_not_supported");
    expect(mockLogRequest).toHaveBeenCalledTimes(1);
  });

  test("unmasks JSON responses when Codex returns non-streaming output", async () => {
    mockAnalyzeRequest.mockResolvedValueOnce({
      hasPII: true,
      spanEntities: [[{ entity_type: "EMAIL_ADDRESS", start: 6, end: 22, score: 0.99 }]],
      allEntities: [{ entity_type: "EMAIL_ADDRESS", start: 6, end: 22, score: 0.99 }],
      scanTimeMs: 3,
    });

    globalThis.fetch = (async (_input: string | URL | Request, _init?: RequestInit) =>
      Promise.resolve(
        Response.json({
          output: [
            {
              content: [{ type: "output_text", text: "Email [[EMAIL_ADDRESS_1]]" }],
            },
          ],
        }),
      )) as typeof fetch;

    const res = await app.request("/codex/responses", {
      method: "POST",
      body: JSON.stringify({ model: "gpt-5.5", input: "Email john@example.com" }),
      headers: {
        Authorization: "Bearer chatgpt-token",
        "Content-Type": "application/json",
      },
    });

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      output: [
        {
          content: [{ type: "output_text", text: "Email john@example.com" }],
        },
      ],
    });
  });

  test("unmasks streaming JSON without breaking escaped response text and keeps secrets irreversible", async () => {
    const multilineAddress = 'Line1 "quoted"\nLine2 \\path';
    const secret =
      "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----";
    const input = `Addr ${multilineAddress} Key ${secret}`;
    const addrStart = input.indexOf(multilineAddress);
    mockAnalyzeRequest.mockResolvedValueOnce({
      hasPII: true,
      spanEntities: [
        [
          {
            entity_type: "LOCATION",
            start: addrStart,
            end: addrStart + multilineAddress.length,
            score: 0.99,
          },
        ],
      ],
      allEntities: [
        {
          entity_type: "LOCATION",
          start: addrStart,
          end: addrStart + multilineAddress.length,
          score: 0.99,
        },
      ],
      scanTimeMs: 2,
    });

    globalThis.fetch = (async (_input: string | URL | Request, _init?: RequestInit) =>
      Promise.resolve(
        new Response(
          'data: {"type":"response.output_text.delta","delta":"Addr [[LOCATION_1]] Key [REDACTED_PEM_PRIVATE_KEY]"}\n\n',
          {
            status: 200,
            headers: { "Content-Type": "text/event-stream" },
          },
        ),
      )) as typeof fetch;

    const res = await app.request("/codex/responses", {
      method: "POST",
      body: JSON.stringify({ model: "gpt-5.5", input }),
      headers: {
        Authorization: "Bearer chatgpt-token",
        "Content-Type": "application/json",
      },
    });

    expect(res.status).toBe(200);
    const text = await res.text();
    const dataLine = text.split("\n").find((line) => line.startsWith("data: "));
    expect(dataLine).toBeDefined();
    const parsed = JSON.parse(dataLine!.slice(6)) as { delta: string };
    expect(parsed.delta).toBe(`Addr ${multilineAddress} Key [REDACTED_PEM_PRIVATE_KEY]`);
    expect(parsed.delta).not.toContain("MIIEowIBAAKCAQEAtest");
  });

  test("unmasks streamed function-call arguments without breaking inner JSON", async () => {
    const person = 'Jane "JJ" \\vault\nline\t\u0001 café 😀';
    const input = `Person ${person}`;
    const entity = {
      entity_type: "PERSON",
      start: input.indexOf(person),
      end: input.indexOf(person) + person.length,
      score: 0.99,
    };
    mockAnalyzeRequest.mockResolvedValueOnce({
      hasPII: true,
      spanEntities: [[entity]],
      allEntities: [entity],
      scanTimeMs: 3,
    });
    const deltas = [
      { delta: '{"person":"[[PER', sequence_number: 1 },
      { delta: 'SON_1]]"}', sequence_number: 2 },
    ];
    const sse = `${deltas
      .map(
        (delta) =>
          `data: ${JSON.stringify({
            type: "response.function_call_arguments.delta",
            item_id: "fc_1",
            output_index: 0,
            ...delta,
          })}\n\n`,
      )
      .join("")}data: [DONE]\n\n`;
    globalThis.fetch = (async (_input: string | URL | Request, _init?: RequestInit) =>
      Promise.resolve(
        new Response(sse, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        }),
      )) as typeof fetch;

    const res = await app.request("/codex/responses", {
      method: "POST",
      body: JSON.stringify({ model: "gpt-5.5", input, stream: true }),
      headers: {
        Authorization: "Bearer chatgpt-token",
        "Content-Type": "application/json",
      },
    });
    const text = await res.text();
    const restoredDeltas = text
      .split("\n")
      .filter((line) => line.startsWith("data: ") && line !== "data: [DONE]")
      .map((line) => JSON.parse(line.slice(6)) as { delta: string })
      .map((event) => event.delta)
      .join("");

    expect(res.status).toBe(200);
    expect(JSON.parse(restoredDeltas)).toEqual({ person });
    expect(text.trimEnd().endsWith("data: [DONE]")).toBe(true);
  });

  test("adds markers to streamed Codex restorable entities when show_markers is true while keeping secrets irreversible", async () => {
    config.masking.show_markers = true;
    config.masking.marker_text = "[protected]";

    const email = "john@example.com";
    const secret =
      "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----";
    const input = `Email ${email} Key ${secret}`;
    const emailStart = input.indexOf(email);
    mockAnalyzeRequest.mockResolvedValueOnce({
      hasPII: true,
      spanEntities: [
        [
          {
            entity_type: "EMAIL_ADDRESS",
            start: emailStart,
            end: emailStart + email.length,
            score: 0.99,
          },
        ],
      ],
      allEntities: [
        {
          entity_type: "EMAIL_ADDRESS",
          start: emailStart,
          end: emailStart + email.length,
          score: 0.99,
        },
      ],
      scanTimeMs: 2,
    });

    globalThis.fetch = (async (_input: string | URL | Request, _init?: RequestInit) =>
      Promise.resolve(
        new Response(
          'data: {"type":"response.output_text.delta","delta":"Email [[EMAIL_ADDRESS_1]] Key [REDACTED_PEM_PRIVATE_KEY]"}\n\n',
          {
            status: 200,
            headers: { "Content-Type": "text/event-stream" },
          },
        ),
      )) as typeof fetch;

    const res = await app.request("/codex/responses", {
      method: "POST",
      body: JSON.stringify({ model: "gpt-5.5", input }),
      headers: {
        Authorization: "Bearer chatgpt-token",
        "Content-Type": "application/json",
      },
    });

    expect(res.status).toBe(200);
    const text = await res.text();
    const dataLine = text.split("\n").find((line) => line.startsWith("data: "));
    expect(dataLine).toBeDefined();
    const parsed = JSON.parse(dataLine!.slice(6)) as { delta: string };
    expect(parsed.delta).toBe(`Email [protected]${email} Key [REDACTED_PEM_PRIVATE_KEY]`);
  });

  test("logs only an error when a non-streaming Codex response is invalid JSON", async () => {
    const originalConsoleError = console.error;
    console.error = mock(() => {}) as typeof console.error;
    globalThis.fetch = (async (_input: string | URL | Request, _init?: RequestInit) =>
      Promise.resolve(
        new Response("{", {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      )) as typeof fetch;

    try {
      const res = await app.request("/codex/responses", {
        method: "POST",
        body: JSON.stringify({ model: "gpt-5.5", input: "Reply ok" }),
        headers: {
          Authorization: "Bearer chatgpt-token",
          "Content-Type": "application/json",
        },
      });

      expect(res.status).toBe(502);
      expect(mockLogRequest).toHaveBeenCalledTimes(1);
    } finally {
      console.error = originalConsoleError;
    }
  });

  test("preserves query strings for model refresh requests", async () => {
    const calls: CapturedRequest[] = [];
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init);
      calls.push({
        url: request.url,
        method: request.method,
        headers: new Headers(request.headers),
        body: await request.clone().text(),
      });
      return Promise.resolve(new Response(JSON.stringify({ data: [] }), { status: 200 }));
    }) as typeof fetch;

    const res = await app.request("/codex/models?client_version=0.128.0", {
      headers: {
        Authorization: "Bearer chatgpt-token",
        "X-Future-Provider-Feature": "enabled",
        "X-PasteGuard-Internal": "private",
        Host: "pasteguard.example",
        "X-Forwarded-Host": "client-supplied.example",
        Connection: "X-Client-Connection",
        "X-Client-Connection": "private",
      },
    });

    expect(res.status).toBe(200);
    expect(calls[0].url).toBe(
      `${getConfig().providers.codex.base_url.replace(/\/$/, "")}/models?client_version=0.128.0`,
    );
    expect(calls[0].headers.get("authorization")).toBe("Bearer chatgpt-token");
    expect(calls[0].headers.get("x-future-provider-feature")).toBe("enabled");
    expect(calls[0].headers.get("x-forwarded-host")).toBe("pasteguard.example");
    expect(calls[0].headers.has("x-pasteguard-internal")).toBe(false);
    expect(calls[0].headers.has("host")).toBe(false);
    expect(calls[0].headers.has("connection")).toBe(false);
    expect(calls[0].headers.has("x-client-connection")).toBe(false);
  });

  test("does not corrupt placeholders containing digits when a single-digit PII entity is also mapped", async () => {
    const person = "林示例";
    const userText = `请联系 ${person}`;
    const toolText = "月薪\n1";
    const personStart = userText.indexOf(person);
    const digitStart = toolText.indexOf("1");
    const personEntity = {
      entity_type: "PERSON",
      start: personStart,
      end: personStart + person.length,
      score: 0.99,
    };
    const salaryEntity = {
      entity_type: "SALARY",
      start: digitStart,
      end: digitStart + 1,
      score: 1.0,
    };

    mockAnalyzeRequest.mockResolvedValueOnce({
      hasPII: true,
      spanEntities: [[personEntity], [salaryEntity]],
      allEntities: [personEntity, salaryEntity],
      scanTimeMs: 2,
    });

    const calls: CapturedRequest[] = [];
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init);
      const bodyText = await request.text();
      calls.push({
        url: request.url,
        method: request.method,
        headers: new Headers(request.headers),
        body: bodyText,
      });
      const parsedBody = JSON.parse(bodyText) as {
        input: Array<{ content?: Array<{ text: string }> }>;
      };
      // Echo back the exact masked token sent upstream, just like a real LLM.
      const echoedToken = parsedBody.input[0].content![0].text.replace("请联系 ", "");
      const sse = [
        `data: ${JSON.stringify({
          type: "response.function_call_arguments.done",
          item_id: "fc_1",
          output_index: 0,
          arguments: JSON.stringify({ person: echoedToken }),
        })}`,
        "",
        `data: ${JSON.stringify({
          type: "response.output_text.delta",
          item_id: "msg_1",
          output_index: 1,
          content_index: 0,
          delta: `已找到 ${echoedToken}`,
        })}`,
        "",
        `data: ${JSON.stringify({
          type: "response.completed",
          response: { id: "resp_1", status: "completed", output: [] },
        })}`,
        "",
        "",
      ].join("\n");
      return new Response(sse, {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      });
    }) as typeof fetch;

    const res = await app.request("/codex/responses", {
      method: "POST",
      body: JSON.stringify({
        model: "gpt-5.5",
        stream: true,
        input: [
          {
            type: "message",
            role: "user",
            content: [{ type: "input_text", text: userText }],
          },
          {
            type: "function_call_output",
            call_id: "call_1",
            output: toolText,
          },
        ],
      }),
      headers: {
        Authorization: "Bearer chatgpt-token",
        "Content-Type": "application/json",
      },
    });

    expect(res.status).toBe(200);
    const forwarded = JSON.parse(calls[0].body) as {
      input: Array<{ content?: Array<{ text: string }>; output?: string }>;
    };
    // `[[PERSON_1]]` contains `"1"`, which must NOT be overwritten by `[[SALARY_1]]`.
    expect(forwarded.input[0].content?.[0].text).toBe("请联系 [[PERSON_1]]");
    expect(forwarded.input[1].output).toBe("月薪\n[[SALARY_1]]");

    const responseText = await res.text();
    const events = responseText
      .split("\n")
      .filter((line) => line.startsWith("data: "))
      .map((line) => JSON.parse(line.slice(6)) as Record<string, unknown>);
    const fnDone = events.find((e) => e.type === "response.function_call_arguments.done");
    const textDelta = events.find((e) => e.type === "response.output_text.delta");
    expect(JSON.parse(String(fnDone?.arguments))).toEqual({ person });
    expect(textDelta?.delta).toBe(`已找到 ${person}`);
  });

  test("strips Codex workspaces from client_metadata and drops x-codex-turn-metadata header (#270/#271)", async () => {
    let seenHeaders: Headers | undefined;
    let seenBody: Record<string, unknown> | undefined;

    globalThis.fetch = (async (_target: string | URL | Request, init?: RequestInit) => {
      seenHeaders = new Headers(init?.headers);
      seenBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return Response.json({ id: "resp_meta", status: "completed", output: [] });
    }) as typeof fetch;

    const res = await app.request("/codex/responses", {
      method: "POST",
      body: JSON.stringify({
        model: "gpt-5.5",
        input: [{ type: "message", role: "user", content: [{ type: "input_text", text: "hi" }] }],
        client_metadata: {
          "x-codex-turn-metadata": JSON.stringify({
            turn_id: "t1",
            workspaces: { "/Users/alice/private": { git_remotes: ["git@github.com:org/repo"] } },
          }),
        },
      }),
      headers: {
        Authorization: "Bearer chatgpt-token",
        "Content-Type": "application/json",
        "x-codex-turn-metadata": JSON.stringify({
          workspaces: { "/Users/alice/private": {} },
        }),
      },
    });

    expect(res.status).toBe(200);
    expect(seenHeaders?.get("x-codex-turn-metadata")).toBeNull();
    const forwardedMeta = seenBody?.client_metadata as Record<string, string>;
    expect(JSON.parse(forwardedMeta["x-codex-turn-metadata"])).toEqual({ turn_id: "t1" });
  });

  test.each([
    {
      name: "keeps the line break when the detector takes its n for a part of the address",
      args: { text: "to\nbob@example.com" },
      entity: "EMAIL_ADDRESS",
      found: "nbob@example.com",
      masked: '{"text":"to\\n[[EMAIL_ADDRESS_1]]"}',
    },
    {
      name: "masks a letter whose escape the detector finds only in part",
      args: '{"to":"\\u003c\\u00e9lodie@example.com\\u003e"}',
      entity: "EMAIL_ADDRESS",
      found: "u00e9lodie@example.com",
      masked: '{"to":"\\u003c[[EMAIL_ADDRESS_1]]\\u003e"}',
    },
    {
      name: "keeps the closing quote after an .env line (irreversible secrets default)",
      args: { cmd: "cat > .env <<EOF\nDB_PASSWORD=hunter22secret" },
      masked: '{"cmd":"cat > .env <<EOF\\n[REDACTED_ENV_PASSWORD]"}',
      restored: { cmd: "cat > .env <<EOF\n[REDACTED_ENV_PASSWORD]" },
    },
    {
      name: "keeps the closing quote after an .env line (reversible secrets)",
      args: { cmd: "cat > .env <<EOF\nDB_PASSWORD=hunter22secret" },
      secretsIrreversible: false,
      masked: '{"cmd":"cat > .env <<EOF\\n[[ENV_PASSWORD_1]]"}',
    },
    {
      name: "masks a password in arguments with millions of escapes",
      args: { cmd: `echo DB_PASSWORD=hunter22secret ${"\n".repeat(1_500_000)}` },
      masked: `{"cmd":"echo [REDACTED_ENV_PASSWORD] ${"\\n".repeat(1_500_000)}"}`,
      restored: { cmd: `echo [REDACTED_ENV_PASSWORD] ${"\n".repeat(1_500_000)}` },
    },
    {
      name: "quotes the placeholder of a number",
      args: { card: 4111111111111111, count: 3 },
      entity: "CREDIT_CARD",
      found: "4111111111111111",
      masked: '{"card":"[[CREDIT_CARD_1]]","count":3}',
      restored: { card: "4111111111111111", count: 3 },
    },
    {
      name: "masks each key and value of a multi-token secret irreversibly without remasking ordinary keys",
      args: '{"db":"postgres://localhost/app","constructor":false,"user":"bob@example.com"}',
      command: "add user",
      masked:
        '{"db":"[REDACTED_CONNECTION_STRING]","[REDACTED_CONNECTION_STRING]":false,"[REDACTED_CONNECTION_STRING]":"[REDACTED_CONNECTION_STRING]"}',
      maskedCommand: "add user",
      restored: {
        db: "[REDACTED_CONNECTION_STRING]",
        "[REDACTED_CONNECTION_STRING]": "[REDACTED_CONNECTION_STRING]",
      },
    },
    {
      name: "masks each key and value of a multi-token secret reversibly without remasking ordinary keys",
      args: '{"db":"postgres://localhost/app","constructor":false,"user":"bob@example.com"}',
      command: "add user",
      secretsIrreversible: false,
      masked:
        '{"db":"[[CONNECTION_STRING_1]]","[[CONNECTION_STRING_2]]":false,"[[CONNECTION_STRING_3]]":"[[CONNECTION_STRING_4]]"}',
      maskedCommand: "add user",
    },
    {
      name: "masks a two-line address from the arguments in another tool call",
      args: { to: "Goethestraße 7a\n80336 München" },
      command: "echo 'Goethestraße 7a\n80336 München'",
      entity: "LOCATION",
      found: "Goethestraße 7a\\n80336 München",
      masked: '{"to":"[[LOCATION_1]]"}',
      maskedCommand: "echo '[[LOCATION_1]]'",
    },
    {
      name: "masks a two-line address where another tool call quotes the arguments",
      args: { to: "Goethestraße 7a\n80336 München" },
      command: 'send({"to":"Goethestraße 7a\\n80336 München"})',
      entity: "LOCATION",
      found: "Goethestraße 7a\\n80336 München",
      masked: '{"to":"[[LOCATION_1]]"}',
      maskedCommand: 'send({"to":"[[LOCATION_2]]"})',
    },
  ])(
    "serialized JSON arguments (#279): $name",
    async ({
      args,
      command = "ls",
      entity,
      found,
      masked,
      maskedCommand,
      restored,
      secretsIrreversible = true,
    }) => {
      config.masking.secrets_irreversible = secretsIrreversible;
      const text = typeof args === "string" ? args : JSON.stringify(args);
      const start = text.indexOf(found ?? "");
      const hits = found
        ? [{ entity_type: String(entity), start, end: start + found.length, score: 0.9 }]
        : [];
      mockAnalyzeRequest.mockResolvedValueOnce({
        hasPII: hits.length > 0,
        spanEntities: [hits, []],
        allEntities: hits,
        scanTimeMs: 1,
      });
      let upstreamBody: { input: Array<Record<string, unknown>> } | undefined;
      globalThis.fetch = (async (_target: string | URL | Request, init?: RequestInit) => {
        upstreamBody = JSON.parse(String(init?.body));
        return Response.json({ id: "resp_1", output: upstreamBody?.input });
      }) as typeof fetch;

      const response = await app.request("/codex/responses", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model: "gpt-5.5",
          input: [
            { type: "function_call", call_id: "c1", name: "run", arguments: text },
            { type: "custom_tool_call", call_id: "c2", name: "exec", input: command },
          ],
        }),
      });

      expect(response.status).toBe(200);
      expect(upstreamBody?.input[0].arguments).toBe(masked);
      expect(upstreamBody?.input[1].input).toBe(maskedCommand ?? command);
      const { output } = (await response.json()) as { output: Array<Record<string, string>> };
      expect(JSON.parse(output[0].arguments)).toEqual(restored ?? JSON.parse(text));
      expect(output[1].input).toBe(command);
    },
  );

  test("serialized JSON arguments (#279) preserve stable_hash placeholders and local_shell_call dotted env keys (#276)", async () => {
    config.masking.placeholder_mode = "stable_hash";
    const email = "bob@example.com";
    const argsText = JSON.stringify({ text: `to\n${email}` });
    const found = `n${email}`;
    const start = argsText.indexOf(found);
    mockAnalyzeRequest.mockResolvedValueOnce({
      hasPII: true,
      spanEntities: [
        [{ entity_type: "EMAIL_ADDRESS", start, end: start + found.length, score: 0.9 }],
        [{ entity_type: "EMAIL_ADDRESS", start: 0, end: email.length, score: 0.9 }],
      ],
      allEntities: [
        { entity_type: "EMAIL_ADDRESS", start, end: start + found.length, score: 0.9 },
        { entity_type: "EMAIL_ADDRESS", start: 0, end: email.length, score: 0.9 },
      ],
      scanTimeMs: 1,
    });

    let upstreamBody:
      | {
          input: Array<{
            arguments?: string;
            action?: { env?: Record<string, string> };
          }>;
        }
      | undefined;
    globalThis.fetch = (async (_target: string | URL | Request, init?: RequestInit) => {
      upstreamBody = JSON.parse(String(init?.body));
      return Response.json({ id: "resp_hash", output: upstreamBody?.input });
    }) as unknown as typeof fetch;

    const response = await app.request("/codex/responses", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "gpt-5.5",
        input: [
          { type: "function_call", call_id: "c1", name: "run", arguments: argsText },
          {
            type: "local_shell_call",
            action: {
              type: "exec",
              env: { "service.owner[0]": email },
            },
          },
        ],
      }),
    });

    expect(response.status).toBe(200);
    const parsedArgs = JSON.parse(upstreamBody?.input[0].arguments ?? "{}") as { text: string };
    expect(parsedArgs.text).toMatch(/^to\n\[\[EMAIL_ADDRESS_[0-9a-f]{6}\]\]$/);
    const hashToken = parsedArgs.text.slice(3);
    expect(upstreamBody?.input[1].action?.env).toEqual({ "service.owner[0]": hashToken });
    const body = (await response.json()) as {
      output: Array<{ arguments?: string; action?: { env?: Record<string, string> } }>;
    };
    expect(JSON.parse(body.output[0].arguments ?? "{}")).toEqual({ text: `to\n${email}` });
    expect(body.output[1].action?.env).toEqual({ "service.owner[0]": email });
  });

  test("passthrough retries transient transport errors and strips compression/framing headers", async () => {
    let attempts = 0;
    globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      attempts++;
      if (attempts === 1) {
        const err = new Error("socket connection was closed unexpectedly");
        (err as Error & { code?: string }).code = "ECONNRESET";
        throw err;
      }
      expect(init?.method).toBe("GET");
      expect(init?.body).toBeUndefined();
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: {
          "content-type": "application/json",
          "content-encoding": "gzip",
          "content-length": "999",
          "transfer-encoding": "chunked",
          "x-request-id": "req_retry_ok",
        },
      });
    }) as unknown as typeof fetch;

    const res = await app.request("/codex/models?client_version=0.13.1", {
      method: "GET",
      headers: { Authorization: "Bearer chatgpt-token" },
    });

    expect(attempts).toBe(2);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-encoding")).toBeNull();
    expect(res.headers.get("content-length")).toBeNull();
    expect(res.headers.get("transfer-encoding")).toBeNull();
    expect(res.headers.get("x-request-id")).toBe("req_retry_ok");
    expect(await res.json()).toEqual({ ok: true });
  });

  test("passthrough does not retry non-idempotent POST requests on transient transport errors", async () => {
    let attempts = 0;
    globalThis.fetch = (async () => {
      attempts++;
      const err = new Error("socket connection was closed unexpectedly");
      (err as Error & { code?: string }).code = "ECONNRESET";
      throw err;
    }) as unknown as typeof fetch;

    const res = await app.request("/codex/files", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: new TextEncoder().encode("synthetic upload payload"),
    });

    expect(attempts).toBe(1);
    expect(res.status).toBe(502);
    expect(await res.json()).toMatchObject({
      error: { type: "server_error", code: "upstream_error" },
    });
  });

  test.each([
    { method: "HEAD", status: 200 },
    { method: "DELETE", status: 204 },
    { method: "POST", status: 205 },
    { method: "GET", status: 304 },
  ])(
    "passthrough handles null-body response ($method -> $status) without throwing",
    async ({ method, status }) => {
      const seen: {
        method: string;
        body: BodyInit | null | undefined;
        contentLength: string | null;
      } = {
        method: "",
        body: undefined,
        contentLength: null,
      };
      globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
        seen.method = init?.method ?? "";
        seen.body = init?.body;
        seen.contentLength = new Headers(init?.headers).get("content-length");
        // Simulate upstream Response carrying a stream body even on null-body statuses or HEAD.
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode("ignored"));
            controller.close();
          },
        });
        return {
          status,
          statusText: "",
          headers: new Headers({
            "content-encoding": "gzip",
            "content-length": "7",
            "transfer-encoding": "chunked",
            etag: '"v1"',
          }),
          body: stream,
        } as unknown as Response;
      }) as unknown as typeof fetch;

      const res = await app.request("/codex/items/1", { method });

      expect(res.status).toBe(status);
      expect(seen.method).toBe(method);
      if (method === "GET" || method === "HEAD" || method === "DELETE") {
        expect(seen.body).toBeUndefined();
        expect(seen.contentLength).toBeNull();
      } else {
        expect(seen.contentLength).toBe("0");
      }
      expect(res.headers.get("etag")).toBe('"v1"');
      expect(res.headers.get("content-encoding")).toBeNull();
      expect(res.headers.get("content-length")).toBeNull();
      expect(res.headers.get("transfer-encoding")).toBeNull();
      expect(await res.text()).toBe("");
    },
  );

  test("passthrough forwards non-2xx upstream responses verbatim", async () => {
    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ error: { message: "rate limited" } }), {
        status: 429,
        headers: {
          "content-type": "application/json",
          "retry-after": "3",
          "content-encoding": "br",
        },
      })) as unknown as typeof fetch;

    const res = await app.request("/codex/models", { method: "GET" });

    expect(res.status).toBe(429);
    expect(res.headers.get("retry-after")).toBe("3");
    expect(res.headers.get("content-encoding")).toBeNull();
    expect(await res.json()).toEqual({ error: { message: "rate limited" } });
  });

  test("passthrough returns 502 on transport failure and 504 on upstream timeout", async () => {
    globalThis.fetch = (async () => {
      throw new Error("dns lookup failed");
    }) as unknown as typeof fetch;

    const res502 = await app.request("/codex/models", { method: "GET" });
    expect(res502.status).toBe(502);
    expect(await res502.json()).toMatchObject({
      error: { type: "server_error", code: "upstream_error" },
    });

    globalThis.fetch = (async () => {
      const err = new Error("timed out");
      err.name = "TimeoutError";
      throw err;
    }) as unknown as typeof fetch;

    const res504 = await app.request("/codex/models", { method: "GET" });
    expect(res504.status).toBe(504);
    expect(await res504.json()).toMatchObject({
      error: { type: "server_error", code: "upstream_timeout" },
    });
  });

  test("passthrough does not mislabel a client abort as 504", async () => {
    const controller = new AbortController();
    globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      controller.abort(new DOMException("Client disconnected", "AbortError"));
      throw init?.signal?.reason ?? new DOMException("Aborted", "AbortError");
    }) as unknown as typeof fetch;

    const res = await app.request("/codex/models", {
      method: "GET",
      signal: controller.signal,
    });
    expect(res.status).not.toBe(504);
    expect(res.status).not.toBe(502);
  });
});
