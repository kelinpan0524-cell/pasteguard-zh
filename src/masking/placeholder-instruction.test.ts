import { describe, expect, test } from "bun:test";
import { getConfig } from "../config";
import { createPlaceholderContext } from "./context";
import { appendAnthropicSystemText } from "./extractors/anthropic";
import { appendOpenAISystemText } from "./extractors/openai";
import { appendResponsesInstructions } from "./extractors/responses";
import { addPlaceholderInstruction, PLACEHOLDER_INSTRUCTION } from "./placeholder-instruction";
import { isHashSaltConfigured } from "./placeholders";

test("the note never contains a real sequential or stable_hash placeholder", () => {
  expect(PLACEHOLDER_INSTRUCTION).not.toMatch(/\[\[\w+_\d+\]\]/);
  expect(PLACEHOLDER_INSTRUCTION).not.toMatch(/\[\[\w+_[0-9a-f]{6}\]\]/);
});

test("isHashSaltConfigured trims whitespace and checks PASTEGUARD_HASH_SALT", () => {
  const prev = process.env.PASTEGUARD_HASH_SALT;
  try {
    delete process.env.PASTEGUARD_HASH_SALT;
    expect(isHashSaltConfigured()).toBe(false);
    process.env.PASTEGUARD_HASH_SALT = "   ";
    expect(isHashSaltConfigured()).toBe(false);
    process.env.PASTEGUARD_HASH_SALT = "synthetic-test-salt";
    expect(isHashSaltConfigured()).toBe(true);
  } finally {
    if (prev === undefined) delete process.env.PASTEGUARD_HASH_SALT;
    else process.env.PASTEGUARD_HASH_SALT = prev;
  }
});

describe("addPlaceholderInstruction", () => {
  const append = (request: string, text: string) => `${request}|${text}`;
  const enabled = { ...getConfig().masking, placeholder_instruction: true };
  const piiContext = {
    ...createPlaceholderContext(),
    mapping: { "[[PERSON_a1b2c3]]": "Alice" },
  };
  const irreversibleOnlyContext = {
    ...createPlaceholderContext(),
    irreversiblePlaceholders: ["[REDACTED_API_KEY_SK]"],
  };

  test("adds the note when enabled and reversible placeholders exist", () => {
    expect(addPlaceholderInstruction("req", append, enabled, { piiContext })).toBe(
      `req|${PLACEHOLDER_INSTRUCTION}`,
    );
  });

  test("leaves requests unchanged when disabled, empty, or irreversible-only", () => {
    expect(
      addPlaceholderInstruction(
        "req",
        append,
        { ...enabled, placeholder_instruction: false },
        {
          piiContext,
        },
      ),
    ).toBe("req");
    expect(addPlaceholderInstruction("req", append, enabled, {})).toBe("req");
    expect(
      addPlaceholderInstruction("req", append, enabled, { piiContext: createPlaceholderContext() }),
    ).toBe("req");
    expect(
      addPlaceholderInstruction("req", append, enabled, {
        secretsContext: irreversibleOnlyContext,
      }),
    ).toBe("req");
  });
});

describe("system prompt append helpers", () => {
  test("appendOpenAISystemText handles missing, empty, string, and array leading messages", () => {
    expect(appendOpenAISystemText({ model: "m", messages: [] }, "note").messages).toEqual([
      { role: "system", content: "note" },
    ]);

    expect(
      appendOpenAISystemText({ model: "m", messages: [{ role: "user", content: "hi" }] }, "note")
        .messages,
    ).toEqual([
      { role: "system", content: "note" },
      { role: "user", content: "hi" },
    ]);

    expect(
      appendOpenAISystemText(
        { model: "m", messages: [{ role: "developer", content: "base" }] },
        "note",
      ).messages,
    ).toEqual([{ role: "developer", content: "base\n\nnote" }]);

    expect(
      appendOpenAISystemText(
        {
          model: "m",
          messages: [{ role: "system", content: [{ type: "text", text: "base" }] }],
        },
        "note",
      ).messages,
    ).toEqual([
      {
        role: "system",
        content: [
          { type: "text", text: "base" },
          { type: "text", text: "note" },
        ],
      },
    ]);
  });

  test("appendAnthropicSystemText preserves string and block-list system prompts", () => {
    expect(
      appendAnthropicSystemText({ model: "m", max_tokens: 1, messages: [] }, "note").system,
    ).toBe("note");
    expect(
      appendAnthropicSystemText({ model: "m", max_tokens: 1, system: "base", messages: [] }, "note")
        .system,
    ).toBe("base\n\nnote");
    expect(
      appendAnthropicSystemText(
        {
          model: "m",
          max_tokens: 1,
          system: [{ type: "text", text: "base", cache_control: { type: "ephemeral" } }],
          messages: [],
        },
        "note",
      ).system,
    ).toEqual([
      { type: "text", text: "base", cache_control: { type: "ephemeral" } },
      { type: "text", text: "note" },
    ]);
  });

  test("appendResponsesInstructions appends text and leaves non-string instructions unchanged", () => {
    expect(appendResponsesInstructions({ input: "hi" }, "note").instructions).toBe("note");
    expect(
      appendResponsesInstructions({ input: "hi", instructions: "base" }, "note").instructions,
    ).toBe("base\n\nnote");
    expect(
      appendResponsesInstructions({ input: "hi", instructions: [{ text: "obj" }] }, "note")
        .instructions,
    ).toEqual([{ text: "obj" }]);
  });
});
