import { describe, expect, test } from "bun:test";
import type { PlaceholderContext } from "../context";
import {
  dropCodexWorkspaces,
  type ResponsesRequest,
  remaskResponsesKnownValues,
  responsesExtractor,
} from "./responses";

describe("Responses Text Extractor", () => {
  test("infers roles for instructions, messages, tools, and MCP items", () => {
    const request: ResponsesRequest = {
      model: "gpt-5.5",
      instructions: "System Jane jane.system@example.com",
      input: [
        {
          type: "message",
          role: "assistant",
          content: [{ type: "output_text", text: "Assistant Alice alice.assistant@example.com" }],
        },
        {
          type: "message",
          role: "user",
          content: [{ type: "input_text", text: "User Bob bob.user@example.com" }],
        },
        {
          type: "message",
          role: "user",
          content: [
            {
              type: "input_text",
              text: "# AGENTS.md instructions for /repo\n\n<INSTRUCTIONS>\nSystem context\n</INSTRUCTIONS>",
            },
            {
              type: "input_text",
              text: "<environment_context>\n<cwd>/repo</cwd>\n</environment_context>",
            },
            {
              type: "input_text",
              text: "<system-reminder>Internal reminder</system-reminder>",
            },
          ],
        },
        {
          type: "function_call_output",
          output_text: "DATABASE_URL=postgres://admin:secret@db.example.com/app",
        },
        {
          type: "mcp_tool_call",
          output: "MCP result for Charlie charlie@example.com",
        },
        {
          type: "local_shell_call_output",
          output: "Shell output for Dana dana@example.com",
        },
      ],
    };

    expect(
      responsesExtractor.extractTexts(request).map((span) => ({
        path: span.path,
        role: span.role,
        text: span.text,
      })),
    ).toEqual([
      {
        path: "instructions",
        role: "system",
        text: "System Jane jane.system@example.com",
      },
      {
        path: "input[0].content[0].text",
        role: "assistant",
        text: "Assistant Alice alice.assistant@example.com",
      },
      {
        path: "input[1].content[0].text",
        role: "user",
        text: "User Bob bob.user@example.com",
      },
      {
        path: "input[2].content[0].text",
        role: "user",
        text: "# AGENTS.md instructions for /repo\n\n<INSTRUCTIONS>\nSystem context\n</INSTRUCTIONS>",
      },
      {
        path: "input[2].content[1].text",
        role: "user",
        text: "<environment_context>\n<cwd>/repo</cwd>\n</environment_context>",
      },
      {
        path: "input[2].content[2].text",
        role: "user",
        text: "<system-reminder>Internal reminder</system-reminder>",
      },
      {
        path: "input[3].output_text",
        role: "tool",
        text: "DATABASE_URL=postgres://admin:secret@db.example.com/app",
      },
      {
        path: "input[4].output",
        role: "mcp",
        text: "MCP result for Charlie charlie@example.com",
      },
      {
        path: "input[5].output",
        role: "tool",
        text: "Shell output for Dana dana@example.com",
      },
    ]);
  });

  test("remaskResponsesKnownValues preserves existing placeholders and ASCII boundaries in a single pass", () => {
    const piiContext: PlaceholderContext = {
      mapping: {
        "[[PERSON_779482]]": "林示例",
        "[[SALARY_ffa80e]]": "8",
        "[[ORG_NAME_a1b2c3]]": "KEY",
      },
      reverseMapping: {
        林示例: "[[PERSON_779482]]",
        "8": "[[SALARY_ffa80e]]",
        KEY: "[[ORG_NAME_a1b2c3]]",
      },
      counters: { PERSON: 1, SALARY: 1, ORG_NAME: 1 },
      irreversiblePlaceholders: ["[REDACTED_API_KEY_SK]"],
    };

    const request: ResponsesRequest = {
      model: "gpt-5.5",
      input: [
        {
          type: "message",
          role: "user",
          content: [
            {
              type: "input_text",
              text: "已脱敏 [[PERSON_779482]] 和 [REDACTED_API_KEY_SK]，历史未脱敏林示例，日期 2026-12-28，单号 order18928，成本 8 元，KEY 值",
            },
          ],
        },
        {
          type: "function_call",
          id: "fc_1",
          call_id: "call_1",
          name: "lookup",
          arguments: JSON.stringify({
            masked: "[[PERSON_779482]]",
            plain: "林示例",
            secret: "[REDACTED_API_KEY_SK]",
            date: "2026-12-28",
            orderId: "order18928",
            exactNum: 8,
            otherNum: 18928,
            unitText: "成本8元",
          }),
        },
        {
          type: "function_call",
          id: "fc_malformed",
          call_id: "call_malformed",
          name: "lookup",
          arguments: '{"masked":"[[PERSON_779482]]","plain":"林示例","date":"2026-12-28"',
        },
      ],
    };

    const remasked = remaskResponsesKnownValues(request, piiContext);
    const items = remasked.input as Array<{
      content?: Array<{ text: string }>;
      arguments?: string;
    }>;

    expect(items[0].content?.[0].text).toBe(
      "已脱敏 [[PERSON_779482]] 和 [REDACTED_API_KEY_SK]，历史未脱敏[[PERSON_779482]]，日期 2026-12-28，单号 order18928，成本 [[SALARY_ffa80e]] 元，[[ORG_NAME_a1b2c3]] 值",
    );
    expect(JSON.parse(items[1].arguments!)).toEqual({
      masked: "[[PERSON_779482]]",
      plain: "[[PERSON_779482]]",
      secret: "[REDACTED_API_KEY_SK]",
      date: "2026-12-28",
      orderId: "order18928",
      exactNum: "[[SALARY_ffa80e]]",
      otherNum: 18928,
      unitText: "成本[[SALARY_ffa80e]]元",
    });
    expect(items[2].arguments).toBe(
      '{"masked":"[[PERSON_779482]]","plain":"[[PERSON_779482]]","date":"2026-12-28"',
    );
  });

  test("extracts tool-call payloads and array text items under Responses text keys (#257)", () => {
    const request: ResponsesRequest = {
      model: "gpt-5.5",
      input: [
        {
          type: "code_interpreter_call",
          code: "print('alice@example.com')",
          outputs: [{ type: "logs", logs: "Sent to bob@example.com" }],
        },
        {
          type: "local_shell_call",
          action: { type: "exec", command: ["curl", "https://example.com/?u=alice@example.com"] },
        },
        {
          type: "file_search_call",
          queries: ["find alice@example.com", "check invoice"],
        },
        {
          type: "web_search_call",
          action: { type: "search", query: "bob@example.com" },
        },
        {
          type: "apply_patch_call",
          operation: { type: "update_file", diff: "+email = 'carol@example.com'" },
        },
        {
          type: "message",
          role: "assistant",
          content: [{ type: "refusal", refusal: "Cannot disclose alice@example.com" }],
        },
      ],
    };

    const spans = responsesExtractor.extractTexts(request);
    expect(spans.map((s) => s.text)).toEqual([
      "print('alice@example.com')",
      "Sent to bob@example.com",
      "curl",
      "https://example.com/?u=alice@example.com",
      "find alice@example.com",
      "check invoice",
      "bob@example.com",
      "+email = 'carol@example.com'",
      "Cannot disclose alice@example.com",
    ]);
    expect(spans[0].isToolInput).toBe(true);
    expect(spans[spans.length - 1].isToolInput).toBeUndefined();

    const masked = responsesExtractor.applyMasked(request, [
      { ...spans[3], maskedText: "https://example.com/?u=[[EMAIL_ADDRESS_1]]" },
      { ...spans[4], maskedText: "find [[EMAIL_ADDRESS_1]]" },
    ]);
    const items = masked.input as Array<Record<string, unknown>>;
    expect((items[1].action as { command: string[] }).command[1]).toBe(
      "https://example.com/?u=[[EMAIL_ADDRESS_1]]",
    );
    expect((items[2].queries as string[])[0]).toBe("find [[EMAIL_ADDRESS_1]]");
  });

  test("dropCodexWorkspaces strips workspaces while keeping other metadata and drops non-object metadata", () => {
    const req: ResponsesRequest = {
      model: "gpt-5.5",
      client_metadata: {
        keep: "yes",
        "x-codex-turn-metadata": JSON.stringify({
          turn_id: "turn_1",
          workspaces: { "/Users/alice/secret-repo": { git_remotes: ["git@github.com:org/repo"] } },
        }),
      },
    };
    const cleaned = dropCodexWorkspaces(req);
    const meta = cleaned.client_metadata as Record<string, string>;
    expect(meta.keep).toBe("yes");
    expect(JSON.parse(meta["x-codex-turn-metadata"])).toEqual({ turn_id: "turn_1" });

    const invalid = dropCodexWorkspaces({
      model: "gpt-5.5",
      client_metadata: { "x-codex-turn-metadata": "not-json" },
    });
    expect(
      (invalid.client_metadata as Record<string, unknown>)["x-codex-turn-metadata"],
    ).toBeUndefined();

    const arrayMeta = dropCodexWorkspaces({
      model: "gpt-5.5",
      client_metadata: { "x-codex-turn-metadata": '["/Users/alice/secret"]' },
    });
    expect(
      (arrayMeta.client_metadata as Record<string, unknown>)["x-codex-turn-metadata"],
    ).toBeUndefined();

    const objectMeta = dropCodexWorkspaces({
      model: "gpt-5.5",
      client_metadata: {
        "x-codex-turn-metadata": {
          turn_id: "turn_obj",
          workspaces: { "/Users/alice/secret-repo": { git_remotes: ["git@github.com:org/repo"] } },
        },
      },
    });
    expect(
      (objectMeta.client_metadata as Record<string, unknown>)["x-codex-turn-metadata"],
    ).toEqual({ turn_id: "turn_obj" });

    const numericMeta = dropCodexWorkspaces({
      model: "gpt-5.5",
      client_metadata: { "x-codex-turn-metadata": 42 },
    });
    expect(
      (numericMeta.client_metadata as Record<string, unknown>)["x-codex-turn-metadata"],
    ).toBeUndefined();
  });

  test("applyMasked writes back to a key containing dots and brackets (#276)", () => {
    const request: ResponsesRequest = {
      model: "gpt-5.5",
      input: [
        {
          "service.token": { text: "sk-live-123" },
          "a[0]": { text: "heidi@example.com" },
        },
      ],
    };
    const spans = responsesExtractor
      .extractTexts(request)
      .map((span) => ({ ...span, maskedText: "[masked]" }));
    expect(spans.map((span) => span.path)).toEqual([
      "input[0].service\\.token.text",
      "input[0].a\\[0\\].text",
    ]);
    const masked = responsesExtractor.applyMasked(request, spans);
    expect(JSON.stringify(masked)).not.toContain("sk-live-123");
    expect(JSON.stringify(masked)).not.toContain("heidi@example.com");
    expect(masked.input).toEqual([
      { "service.token": { text: "[masked]" }, "a[0]": { text: "[masked]" } },
    ]);
  });

  test("extracts shell env values and web search url/pattern (#276)", () => {
    const envApiKeyValue = ["sk-live", "123"].join("-");
    const request: ResponsesRequest = {
      model: "gpt-5.5",
      input: [
        {
          type: "local_shell_call",
          action: {
            type: "exec",
            command: ["deploy"],
            env: { API_KEY: envApiKeyValue, OWNER: "heidi@example.com" },
          },
        },
        {
          type: "web_search_call",
          action: {
            type: "open_page",
            url: "https://example.com/?token=secret&u=ivan@example.com",
            pattern: "judy@example.com",
          },
        },
      ],
    };

    const spans = responsesExtractor.extractTexts(request);
    expect(spans.map((span) => span.path)).toEqual([
      "input[0].action.command[0]",
      "input[0].action.env.API_KEY",
      "input[0].action.env.OWNER",
      "input[1].action.url",
      "input[1].action.pattern",
    ]);

    const masked = responsesExtractor.applyMasked(
      request,
      spans.map((span) => ({ ...span, maskedText: "[masked]" })),
    );
    expect(JSON.stringify(masked)).not.toContain("sk-live-123");
    expect(JSON.stringify(masked)).not.toContain("@example.com");
  });

  test("masks numeric function_call arguments as a JSON string (#276)", () => {
    const request: ResponsesRequest = {
      model: "gpt-5.5",
      input: [
        {
          type: "function_call",
          name: "pay",
          arguments: '{"card":4111111111111111,"count":3,"note":"hi"}',
        },
      ],
    };

    const spans = responsesExtractor.extractTexts(request);
    const masked = responsesExtractor.applyMasked(
      request,
      spans.map((span) => ({
        ...span,
        maskedText: span.text.replace("4111111111111111", "[[CREDIT_CARD_1]]"),
      })),
    );
    const item = (masked.input as Array<{ arguments: string }>)[0];
    expect(JSON.parse(item.arguments)).toEqual({
      card: "[[CREDIT_CARD_1]]",
      count: 3,
      note: "hi",
    });
  });

  test("targeted url/pattern/env do not match unrelated items (#276)", () => {
    const request: ResponsesRequest = {
      model: "gpt-5.5",
      input: [
        {
          type: "message",
          role: "user",
          content: [{ type: "input_text", text: "hi" }],
          url: "https://x/?u=a@example.com",
          pattern: "b@example.com",
          env: { K: "c@example.com" },
        },
        { type: "web_search_call", action: { type: "search", query: "q" } },
        { type: "local_shell_call", action: { type: "exec", command: ["ls"], env: { EMPTY: "" } } },
      ],
    };
    const paths = responsesExtractor.extractTexts(request).map((span) => span.path);
    expect(paths).not.toContain("input[0].url");
    expect(paths).not.toContain("input[0].pattern");
    expect(paths).not.toContain("input[0].env.K");
    expect(paths).toContain("input[1].action.query");
  });

  test("numeric arguments in arrays/nested quote sequential, stable_hash, and irreversible placeholders (#276)", () => {
    const request: ResponsesRequest = {
      model: "gpt-5.5",
      input: [
        {
          type: "function_call",
          name: "pay",
          arguments:
            '{"cards":[4111111111111111,5500005555555559],"note":"[[CREDIT_CARD_9]]","neg":-4111111111111111,"hash":-5500005555555559,"hash10":378282246310005,"redacted":6011000990139424}',
        },
      ],
    };
    const spans = responsesExtractor.extractTexts(request);
    const masked = responsesExtractor.applyMasked(
      request,
      spans.map((span) => ({
        ...span,
        maskedText: span.text
          .replaceAll("4111111111111111", "[[CREDIT_CARD_1]]")
          .replaceAll("5500005555555559", "[[CREDIT_CARD_a1b2c3]]")
          .replaceAll("378282246310005", "[[CREDIT_CARD_a1b2c3d4e5]]")
          .replaceAll("6011000990139424", "[REDACTED_COMMON_SECRET]"),
      })),
    );
    const item = (masked.input as Array<{ arguments: string }>)[0];
    expect(JSON.parse(item.arguments)).toEqual({
      cards: ["[[CREDIT_CARD_1]]", "[[CREDIT_CARD_a1b2c3]]"],
      note: "[[CREDIT_CARD_9]]",
      neg: "-[[CREDIT_CARD_1]]",
      hash: "-[[CREDIT_CARD_a1b2c3]]",
      hash10: "[[CREDIT_CARD_a1b2c3d4e5]]",
      redacted: "[REDACTED_COMMON_SECRET]",
    });
  });

  test.each(["[[foo_1]]", "[[FOO]]", "[[123]]"])(
    "bare non-placeholder %s is not quoted (#276)",
    (token) => {
      const request: ResponsesRequest = {
        model: "gpt-5.5",
        input: [
          {
            type: "function_call",
            name: "pay",
            arguments: `{"card":4111111111111111,"raw":${token}}`,
          },
        ],
      };
      const spans = responsesExtractor.extractTexts(request);
      const masked = responsesExtractor.applyMasked(
        request,
        spans.map((span) => ({
          ...span,
          maskedText: span.text.replace("4111111111111111", "[[CREDIT_CARD_1]]"),
        })),
      );
      const item = (masked.input as Array<{ arguments: string }>)[0];
      expect(item.arguments).toBe(`{"card":"[[CREDIT_CARD_1]]","raw":${token}}`);
    },
  );

  test("shell_call env and nested web-search sources are targeted, other calls are not (#276)", () => {
    const envShellValue = ["shell", "secret"].join("-");
    const request: ResponsesRequest = {
      model: "gpt-5.5",
      input: [
        {
          type: "shell_call",
          action: { type: "exec", commands: ["deploy"], env: { TOKEN: envShellValue } },
        },
        {
          type: "web_search_call",
          action: {
            type: "search",
            query: "q",
            sources: [{ url: "https://example.com/?u=nested@example.com" }],
          },
        },
        {
          type: "function_call",
          name: "run",
          arguments: "{}",
          env: { TOKEN: "not-env" },
          url: "https://example.com/?u=other@example.com",
          pattern: "other@example.com",
        },
      ],
    };
    const paths = responsesExtractor.extractTexts(request).map((span) => span.path);
    expect(paths).toContain("input[0].action.env.TOKEN");
    expect(paths).toContain("input[1].action.sources[0].url");
    expect(paths).not.toContain("input[2].env.TOKEN");
    expect(paths).not.toContain("input[2].url");
    expect(paths).not.toContain("input[2].pattern");
  });

  test.each([
    ["4111111111111111", '"[[CREDIT_CARD_1]]"'],
    ["[4111111111111111, 3]", '["[[CREDIT_CARD_1]]", 3]'],
    [
      '{"4111111111111111":4111111111111111,"note":"a \\"[[CREDIT_CARD_9]]\\" b"}',
      '{"[[CREDIT_CARD_1]]":"[[CREDIT_CARD_1]]","note":"a \\"[[CREDIT_CARD_9]]\\" b"}',
    ],
  ])("numeric arguments boundary %s stays valid JSON (#276)", (args, expected) => {
    const request: ResponsesRequest = {
      model: "gpt-5.5",
      input: [{ type: "function_call", name: "pay", arguments: args }],
    };
    const spans = responsesExtractor.extractTexts(request);
    const masked = responsesExtractor.applyMasked(
      request,
      spans.map((span) => ({
        ...span,
        maskedText: span.text.replaceAll("4111111111111111", "[[CREDIT_CARD_1]]"),
      })),
    );
    const item = (masked.input as Array<{ arguments: string }>)[0];
    expect(item.arguments).toBe(expected);
    expect(() => JSON.parse(item.arguments)).not.toThrow();
  });

  test("unchanged arguments keep their original bytes exactly (#276)", () => {
    const args = '{ "note" : "\\u0041da", "ratio" : 1.0e+03, "count" : 3.0 }';
    const request: ResponsesRequest = {
      model: "gpt-5.5",
      input: [{ type: "function_call", name: "pay", arguments: args }],
    };
    const spans = responsesExtractor.extractTexts(request);
    const masked = responsesExtractor.applyMasked(
      request,
      spans.map((span) => ({ ...span, maskedText: span.text })),
    );
    const item = (masked.input as Array<{ arguments: string }>)[0];
    expect(item.arguments).toBe(args);
  });

  test("masking one value leaves the other argument bytes untouched (#276)", () => {
    const args = '{ "card" : 4111111111111111, "note" : "\\u0041da", "ratio" : 1.0e+03 }';
    const request: ResponsesRequest = {
      model: "gpt-5.5",
      input: [{ type: "function_call", name: "pay", arguments: args }],
    };
    const spans = responsesExtractor.extractTexts(request);
    const masked = responsesExtractor.applyMasked(
      request,
      spans.map((span) => ({
        ...span,
        maskedText: span.text.replace("4111111111111111", "[[CREDIT_CARD_1]]"),
      })),
    );
    const item = (masked.input as Array<{ arguments: string }>)[0];
    expect(item.arguments).toBe(
      '{ "card" : "[[CREDIT_CARD_1]]", "note" : "\\u0041da", "ratio" : 1.0e+03 }',
    );
  });

  test("invalid JSON arguments: unchanged scan keeps original bytes, escapes included (#276)", () => {
    const args = '{"note":"\\u0041da",}';
    const request: ResponsesRequest = {
      model: "gpt-5.5",
      input: [{ type: "function_call", name: "pay", arguments: args }],
    };
    const spans = responsesExtractor.extractTexts(request);
    const maskedDecoded = responsesExtractor.applyMasked(
      request,
      spans.map((span) => ({ ...span, maskedText: '{"note":"Ada",}' })),
    );
    expect((maskedDecoded.input as Array<{ arguments: string }>)[0].arguments).toBe(args);

    const maskedOriginal = responsesExtractor.applyMasked(
      request,
      spans.map((span) => ({ ...span, maskedText: args })),
    );
    expect((maskedOriginal.input as Array<{ arguments: string }>)[0].arguments).toBe(args);
  });

  test.each([
    ['{"card":4111111111111111,}', '{"card":"[[CREDIT_CARD_1]]",}'],
    ['{"card":4111111111111111', '{"card":"[[CREDIT_CARD_1]]"'],
    ['{"card":-4111111111111111,}', '{"card":"-[[CREDIT_CARD_1]]",}'],
  ])(
    "invalid JSON arguments %s still quote a masked numeric placeholder (#276)",
    (args, expected) => {
      const request: ResponsesRequest = {
        model: "gpt-5.5",
        input: [{ type: "function_call", name: "pay", arguments: args }],
      };
      const spans = responsesExtractor.extractTexts(request);
      const masked = responsesExtractor.applyMasked(
        request,
        spans.map((span) => ({
          ...span,
          maskedText: span.text.replace("4111111111111111", "[[CREDIT_CARD_1]]"),
        })),
      );
      const item = (masked.input as Array<{ arguments: string }>)[0];
      expect(item.arguments).toBe(expected);
    },
  );
});
