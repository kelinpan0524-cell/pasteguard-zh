import { describe, expect, test } from "bun:test";
import type { PlaceholderContext } from "../context";
import { type ResponsesRequest, remaskResponsesKnownValues, responsesExtractor } from "./responses";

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
});
