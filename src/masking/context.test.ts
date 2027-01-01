import { describe, expect, test } from "bun:test";
import type { Span } from "./conflict-resolver";
import {
  createOutboundRemasker,
  createPlaceholderContext,
  flushBuffer,
  getOutboundRemaskEntries,
  incrementAndGenerate,
  processStreamChunk,
  replaceWithPlaceholders,
  restorePlaceholders,
} from "./context";

test("ORG_NAME single brackets require exact local mappings at every split", () => {
  const ctx = createPlaceholderContext();
  const alias = "[ORG_NAME_1]";
  ctx.mapping[`[${alias}]`] = "甲社";
  const unchanged = "[ORG_NAME_11][PERSON_1][REDACTED_COMMON_SECRET]";
  const text = `服务${alias}[${alias}]运营${unchanged}`;
  for (let i = 0; i <= text.length; i++) {
    const first = processStreamChunk("", text.slice(0, i), ctx, restorePlaceholders);
    const last = processStreamChunk(first.remainingBuffer, text.slice(i), ctx, restorePlaceholders);
    expect(
      first.output + last.output + flushBuffer(last.remainingBuffer, ctx, restorePlaceholders),
    ).toBe(`服务甲社甲社运营${unchanged}`);
  }
  expect(restorePlaceholders(alias, ctx, (value) => `!${value}`)).toBe("!甲社");
  expect(restorePlaceholders(`[${alias}`, ctx)).toBe(`[${alias}`);
  ctx.mapping[alias] = "显式";
  expect(restorePlaceholders(alias, ctx)).toBe("显式");
});

/**
 * Simple placeholder format for testing: [[TYPE_N]]
 */
function testPlaceholder(type: string, count: number): string {
  return `[[${type}_${count}]]`;
}

/**
 * Simple conflict resolver that keeps non-overlapping items (first wins)
 */
function simpleResolveConflicts<T extends Span>(items: T[]): T[] {
  if (items.length <= 1) return [...items];
  const sorted = [...items].sort((a, b) => a.start - b.start);
  const result: T[] = [sorted[0]];
  for (let i = 1; i < sorted.length; i++) {
    const current = sorted[i];
    const last = result[result.length - 1];
    if (current.start >= last.end) {
      result.push(current);
    }
  }
  return result;
}

interface TestItem extends Span {
  type: string;
}

describe("createPlaceholderContext", () => {
  test("creates empty context", () => {
    const ctx = createPlaceholderContext();
    expect(ctx.mapping).toEqual({});
    expect(ctx.reverseMapping).toEqual({});
    expect(ctx.counters).toEqual({});
  });
});

describe("incrementAndGenerate", () => {
  test("increments counter and generates placeholder", () => {
    const ctx = createPlaceholderContext();

    const p1 = incrementAndGenerate("EMAIL", ctx, testPlaceholder);
    expect(p1).toBe("[[EMAIL_1]]");
    expect(ctx.counters.EMAIL).toBe(1);

    const p2 = incrementAndGenerate("EMAIL", ctx, testPlaceholder);
    expect(p2).toBe("[[EMAIL_2]]");
    expect(ctx.counters.EMAIL).toBe(2);
  });

  test("tracks different types separately", () => {
    const ctx = createPlaceholderContext();

    incrementAndGenerate("EMAIL", ctx, testPlaceholder);
    incrementAndGenerate("PERSON", ctx, testPlaceholder);
    incrementAndGenerate("EMAIL", ctx, testPlaceholder);

    expect(ctx.counters.EMAIL).toBe(2);
    expect(ctx.counters.PERSON).toBe(1);
  });
});

describe("replaceWithPlaceholders", () => {
  test("returns original text when no items", () => {
    const ctx = createPlaceholderContext();
    const result = replaceWithPlaceholders(
      "Hello world",
      [],
      ctx,
      (item: TestItem) => item.type,
      (type, ctx) => incrementAndGenerate(type, ctx, testPlaceholder),
      simpleResolveConflicts,
    );
    expect(result).toBe("Hello world");
  });

  test("replaces single item", () => {
    const ctx = createPlaceholderContext();
    const items: TestItem[] = [{ start: 0, end: 5, type: "WORD" }];

    const result = replaceWithPlaceholders(
      "Hello world",
      items,
      ctx,
      (item) => item.type,
      (type, ctx) => incrementAndGenerate(type, ctx, testPlaceholder),
      simpleResolveConflicts,
    );

    expect(result).toBe("[[WORD_1]] world");
    expect(ctx.mapping["[[WORD_1]]"]).toBe("Hello");
  });

  test("replaces multiple items", () => {
    const ctx = createPlaceholderContext();
    const items: TestItem[] = [
      { start: 0, end: 5, type: "WORD" },
      { start: 6, end: 11, type: "WORD" },
    ];

    const result = replaceWithPlaceholders(
      "Hello world",
      items,
      ctx,
      (item) => item.type,
      (type, ctx) => incrementAndGenerate(type, ctx, testPlaceholder),
      simpleResolveConflicts,
    );

    expect(result).toBe("[[WORD_1]] [[WORD_2]]");
  });

  test("reuses placeholder for duplicate values", () => {
    const ctx = createPlaceholderContext();
    const items: TestItem[] = [
      { start: 0, end: 3, type: "WORD" },
      { start: 8, end: 11, type: "WORD" },
    ];

    const result = replaceWithPlaceholders(
      "foo bar foo",
      items,
      ctx,
      (item) => item.type,
      (type, ctx) => incrementAndGenerate(type, ctx, testPlaceholder),
      simpleResolveConflicts,
    );

    expect(result).toBe("[[WORD_1]] bar [[WORD_1]]");
    expect(Object.keys(ctx.mapping)).toHaveLength(1);
  });

  test("preserves context across calls", () => {
    const ctx = createPlaceholderContext();

    replaceWithPlaceholders(
      "Hello",
      [{ start: 0, end: 5, type: "WORD" }],
      ctx,
      (item: TestItem) => item.type,
      (type, ctx) => incrementAndGenerate(type, ctx, testPlaceholder),
      simpleResolveConflicts,
    );

    const result = replaceWithPlaceholders(
      "World",
      [{ start: 0, end: 5, type: "WORD" }],
      ctx,
      (item: TestItem) => item.type,
      (type, ctx) => incrementAndGenerate(type, ctx, testPlaceholder),
      simpleResolveConflicts,
    );

    expect(result).toBe("[[WORD_2]]");
    expect(ctx.mapping["[[WORD_1]]"]).toBe("Hello");
    expect(ctx.mapping["[[WORD_2]]"]).toBe("World");
  });

  test("handles adjacent items", () => {
    const ctx = createPlaceholderContext();
    const items: TestItem[] = [
      { start: 0, end: 2, type: "A" },
      { start: 2, end: 4, type: "B" },
    ];

    const result = replaceWithPlaceholders(
      "AABB",
      items,
      ctx,
      (item) => item.type,
      (type, ctx) => incrementAndGenerate(type, ctx, testPlaceholder),
      simpleResolveConflicts,
    );

    expect(result).toBe("[[A_1]][[B_1]]");
  });

  test("records newly created, reused, and irreversible placeholders in usedPlaceholders", () => {
    const ctx = createPlaceholderContext();
    const firstUsed = new Set<string>();
    replaceWithPlaceholders(
      "Alice and secret",
      [
        { start: 0, end: 5, type: "PERSON" },
        { start: 10, end: 16, type: "COMMON_SECRET" },
      ],
      ctx,
      (item: TestItem) => item.type,
      (type, c) => incrementAndGenerate(type, c, testPlaceholder),
      simpleResolveConflicts,
      { nonRestorableTypes: new Set(["COMMON_SECRET"]), usedPlaceholders: firstUsed },
    );
    expect([...firstUsed]).toEqual(["[[PERSON_1]]", "[REDACTED_COMMON_SECRET]"]);

    const secondUsed = new Set<string>();
    replaceWithPlaceholders(
      "Alice again",
      [{ start: 0, end: 5, type: "PERSON" }],
      ctx,
      (item: TestItem) => item.type,
      (type, c) => incrementAndGenerate(type, c, testPlaceholder),
      simpleResolveConflicts,
      { usedPlaceholders: secondUsed },
    );
    expect([...secondUsed]).toEqual(["[[PERSON_1]]"]);
  });
});

describe("restorePlaceholders", () => {
  test("returns original text when no mappings", () => {
    const ctx = createPlaceholderContext();
    expect(restorePlaceholders("Hello world", ctx)).toBe("Hello world");
  });

  test("restores single placeholder", () => {
    const ctx = createPlaceholderContext();
    ctx.mapping["[[WORD_1]]"] = "Hello";

    expect(restorePlaceholders("[[WORD_1]] world", ctx)).toBe("Hello world");
  });

  test("restores multiple placeholders", () => {
    const ctx = createPlaceholderContext();
    ctx.mapping["[[A_1]]"] = "Hello";
    ctx.mapping["[[B_1]]"] = "World";

    expect(restorePlaceholders("[[A_1]] [[B_1]]", ctx)).toBe("Hello World");
  });

  test("restores repeated placeholders", () => {
    const ctx = createPlaceholderContext();
    ctx.mapping["[[X_1]]"] = "test";

    expect(restorePlaceholders("[[X_1]] and [[X_1]]", ctx)).toBe("test and test");
  });

  test("applies formatValue function", () => {
    const ctx = createPlaceholderContext();
    ctx.mapping["[[X_1]]"] = "secret";

    const result = restorePlaceholders("Value: [[X_1]]", ctx, (v) => `[REDACTED:${v}]`);
    expect(result).toBe("Value: [REDACTED:secret]");
  });

  test("leaves unknown placeholders unchanged", () => {
    const ctx = createPlaceholderContext();
    ctx.mapping["[[X_1]]"] = "known";

    expect(restorePlaceholders("[[X_1]] [[Y_1]]", ctx)).toBe("known [[Y_1]]");
  });
});

describe("replace -> restore roundtrip", () => {
  test("preserves original data", () => {
    const ctx = createPlaceholderContext();
    const original = "Contact john@example.com or call +1234567890";
    const items: TestItem[] = [
      { start: 8, end: 24, type: "EMAIL" },
      { start: 33, end: 44, type: "PHONE" },
    ];

    const replaced = replaceWithPlaceholders(
      original,
      items,
      ctx,
      (item) => item.type,
      (type, ctx) => incrementAndGenerate(type, ctx, testPlaceholder),
      simpleResolveConflicts,
    );

    expect(replaced).not.toContain("john@example.com");
    expect(replaced).not.toContain("+1234567890");

    const restored = restorePlaceholders(replaced, ctx);
    expect(restored).toBe(original);
  });
});

describe("processStreamChunk", () => {
  test("processes complete text without placeholders", () => {
    const ctx = createPlaceholderContext();
    const restore = (text: string) => text;

    const { output, remainingBuffer } = processStreamChunk("", "Hello world", ctx, restore);

    expect(output).toBe("Hello world");
    expect(remainingBuffer).toBe("");
  });

  test("processes complete placeholder", () => {
    const ctx = createPlaceholderContext();
    ctx.mapping["[[X_1]]"] = "secret";

    const { output, remainingBuffer } = processStreamChunk(
      "",
      "Value: [[X_1]]!",
      ctx,
      restorePlaceholders,
    );

    expect(output).toBe("Value: secret!");
    expect(remainingBuffer).toBe("");
  });

  test("buffers partial placeholder at end", () => {
    const ctx = createPlaceholderContext();

    const { output, remainingBuffer } = processStreamChunk(
      "",
      "Hello [[PARTIAL",
      ctx,
      restorePlaceholders,
    );

    expect(output).toBe("Hello ");
    expect(remainingBuffer).toBe("[[PARTIAL");
  });

  test("completes buffered placeholder", () => {
    const ctx = createPlaceholderContext();
    ctx.mapping["[[X_1]]"] = "done";

    const { output, remainingBuffer } = processStreamChunk(
      "[[X_",
      "1]] end",
      ctx,
      restorePlaceholders,
    );

    expect(output).toBe("done end");
    expect(remainingBuffer).toBe("");
  });

  test("handles multiple chunks with partial placeholders", () => {
    const ctx = createPlaceholderContext();
    ctx.mapping["[[LONG_PLACEHOLDER_1]]"] = "value";

    // First chunk
    const r1 = processStreamChunk("", "Start [[LONG_", ctx, restorePlaceholders);
    expect(r1.output).toBe("Start ");
    expect(r1.remainingBuffer).toBe("[[LONG_");

    // Second chunk
    const r2 = processStreamChunk(r1.remainingBuffer, "PLACEHOLDER_", ctx, restorePlaceholders);
    expect(r2.output).toBe("");
    expect(r2.remainingBuffer).toBe("[[LONG_PLACEHOLDER_");

    // Third chunk completes it
    const r3 = processStreamChunk(r2.remainingBuffer, "1]] end", ctx, restorePlaceholders);
    expect(r3.output).toBe("value end");
    expect(r3.remainingBuffer).toBe("");
  });
});

describe("flushBuffer", () => {
  test("returns empty string for empty buffer", () => {
    const ctx = createPlaceholderContext();
    expect(flushBuffer("", ctx, restorePlaceholders)).toBe("");
  });

  test("flushes incomplete placeholder as-is", () => {
    const ctx = createPlaceholderContext();
    expect(flushBuffer("[[INCOMPLETE", ctx, restorePlaceholders)).toBe("[[INCOMPLETE");
  });

  test("restores complete placeholder in buffer", () => {
    const ctx = createPlaceholderContext();
    ctx.mapping["[[X_1]]"] = "final";

    expect(flushBuffer("[[X_1]]", ctx, restorePlaceholders)).toBe("final");
  });
});

describe("edge cases", () => {
  test("handles unicode text", () => {
    const ctx = createPlaceholderContext();
    const items: TestItem[] = [{ start: 0, end: 11, type: "NAME" }];

    const result = replaceWithPlaceholders(
      "François Müller",
      items,
      ctx,
      (item) => item.type,
      (type, ctx) => incrementAndGenerate(type, ctx, testPlaceholder),
      simpleResolveConflicts,
    );

    // Note: JS string indices are UTF-16 code units
    expect(ctx.mapping["[[NAME_1]]"]).toBe("François Mü");

    const restored = restorePlaceholders(result, ctx);
    expect(restored).toContain("François Mü");
  });

  test("handles empty text", () => {
    const ctx = createPlaceholderContext();
    const result = replaceWithPlaceholders(
      "",
      [],
      ctx,
      (item: TestItem) => item.type,
      (type, ctx) => incrementAndGenerate(type, ctx, testPlaceholder),
      simpleResolveConflicts,
    );
    expect(result).toBe("");
  });

  test("handles placeholder-like text that is not in mapping", () => {
    const ctx = createPlaceholderContext();
    ctx.mapping["[[A_1]]"] = "known";

    const result = restorePlaceholders("[[A_1]] and [[B_1]]", ctx);
    expect(result).toBe("known and [[B_1]]");
  });
});

describe("restoreOnly placeholders (#279 + stable_hash + irreversible secrets)", () => {
  test("promotes a stable_hash restoreOnly entry when later masked standalone (isPart -> standalone)", () => {
    const ctx = createPlaceholderContext();
    const email = "bob@example.com";

    const partPlaceholder = replaceWithPlaceholders(
      email,
      [{ start: 0, end: email.length, type: "EMAIL_ADDRESS" }],
      ctx,
      (item) => item.type,
      (type, c) => incrementAndGenerate(type, c, testPlaceholder),
      simpleResolveConflicts,
      { placeholderMode: "stable_hash", restoreOnly: true },
    );

    expect(partPlaceholder).toMatch(/^\[\[EMAIL_ADDRESS_[0-9a-f]{6}\]\]$/);
    expect(ctx.mapping[partPlaceholder]).toBe(email);
    expect(ctx.reverseMapping[email]).toBeUndefined();
    expect(getOutboundRemaskEntries([ctx])).toEqual([]);
    expect(restorePlaceholders(`send ${partPlaceholder}`, ctx)).toBe(`send ${email}`);

    const standalonePlaceholder = replaceWithPlaceholders(
      email,
      [{ start: 0, end: email.length, type: "EMAIL_ADDRESS" }],
      ctx,
      (item) => item.type,
      (type, c) => incrementAndGenerate(type, c, testPlaceholder),
      simpleResolveConflicts,
      { placeholderMode: "stable_hash", restoreOnly: false },
    );

    expect(standalonePlaceholder).toBe(partPlaceholder);
    expect(ctx.reverseMapping[email]).toBe(partPlaceholder);
    expect(getOutboundRemaskEntries([ctx])).toEqual([[partPlaceholder, email]]);
    expect(createOutboundRemasker([ctx]).remaskText(`echo ${email}`)).toBe(
      `echo ${partPlaceholder}`,
    );
  });

  test("preserves outbound remasking when standalone precedes restoreOnly under stable_hash (standalone -> isPart)", () => {
    const ctx = createPlaceholderContext();
    const email = "alice@example.com";

    const standalonePlaceholder = replaceWithPlaceholders(
      email,
      [{ start: 0, end: email.length, type: "EMAIL_ADDRESS" }],
      ctx,
      (item) => item.type,
      (type, c) => incrementAndGenerate(type, c, testPlaceholder),
      simpleResolveConflicts,
      { placeholderMode: "stable_hash" },
    );

    const partPlaceholder = replaceWithPlaceholders(
      email,
      [{ start: 0, end: email.length, type: "EMAIL_ADDRESS" }],
      ctx,
      (item) => item.type,
      (type, c) => incrementAndGenerate(type, c, testPlaceholder),
      simpleResolveConflicts,
      { placeholderMode: "stable_hash", restoreOnly: true },
    );

    expect(partPlaceholder).toBe(standalonePlaceholder);
    expect(getOutboundRemaskEntries([ctx])).toEqual([[standalonePlaceholder, email]]);
    expect(createOutboundRemasker([ctx]).remaskText(`echo ${email}`)).toBe(
      `echo ${standalonePlaceholder}`,
    );
  });

  test("keeps irreversible secrets out of mapping and skips outbound redaction for restoreOnly parts", () => {
    const ctx = createPlaceholderContext();

    const partRedacted = replaceWithPlaceholders(
      "user",
      [{ start: 0, end: 4, type: "CONNECTION_STRING" }],
      ctx,
      (item) => item.type,
      (type, c) => incrementAndGenerate(type, c, testPlaceholder),
      simpleResolveConflicts,
      { irreversibleAll: true, restoreOnly: true },
    );

    expect(partRedacted).toBe("[REDACTED_CONNECTION_STRING]");
    expect(ctx.mapping).toEqual({});
    expect(ctx.reverseMapping).toEqual({});
    expect(getOutboundRemaskEntries([ctx])).toEqual([]);

    const rawConnStr = "postgres://admin:pass@db.example.com/app";
    const fullRedacted = replaceWithPlaceholders(
      rawConnStr,
      [{ start: 0, end: rawConnStr.length, type: "CONNECTION_STRING" }],
      ctx,
      (item) => item.type,
      (type, c) => incrementAndGenerate(type, c, testPlaceholder),
      simpleResolveConflicts,
      { irreversibleAll: true, restoreOnly: false },
    );

    expect(fullRedacted).toBe("[REDACTED_CONNECTION_STRING]");
    expect(ctx.mapping).toEqual({});
    expect(getOutboundRemaskEntries([ctx])).toEqual([["[REDACTED_CONNECTION_STRING]", rawConnStr]]);
    expect(createOutboundRemasker([ctx]).remaskText(`add user ${rawConnStr}`)).toBe(
      "add user [REDACTED_CONNECTION_STRING]",
    );
  });

  test("still includes manually constructed PlaceholderContext entries with empty reverseMapping", () => {
    const manualCtx = {
      mapping: { "[[EMAIL_ADDRESS_1]]": "manual@example.com" },
      reverseMapping: {},
      counters: { EMAIL_ADDRESS: 1 },
    };

    expect(getOutboundRemaskEntries([manualCtx])).toEqual([
      ["[[EMAIL_ADDRESS_1]]", "manual@example.com"],
    ]);
  });
});
