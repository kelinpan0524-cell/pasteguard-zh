import { describe, expect, test } from "bun:test";
import type { MaskingConfig } from "../config";
import { createPlaceholderContext, type PlaceholderContext, restorePlaceholders } from "./context";
import { StreamRestorer } from "./stream-restorer";

const defaultConfig: MaskingConfig = {
  show_markers: false,
  marker_text: "[protected]",
  non_restorable_types: ["COMMON_SECRET"],
  secrets_irreversible: true,
  mask_tool_descriptions: true,
  allowlist: [],
  denylist: [],
};

function context(mapping: Record<string, string>): PlaceholderContext {
  const ctx = createPlaceholderContext();
  ctx.mapping = mapping;
  return ctx;
}

describe("StreamRestorer", () => {
  test("passes chunks through unchanged with no contexts", () => {
    const restorer = new StreamRestorer({ config: defaultConfig });

    expect(restorer.restoreChunk("Hello [[PERSON_1]]")).toBe("Hello [[PERSON_1]]");
    expect(restorer.flush()).toBe("");
  });

  test("restores PII placeholders split across chunks", () => {
    const restorer = new StreamRestorer({
      config: defaultConfig,
      piiContext: context({ "[[EMAIL_ADDRESS_1]]": "jane@example.com" }),
    });

    expect(restorer.restoreChunk("Email [[EMAIL")).toBe("Email ");
    expect(restorer.restoreChunk("_ADDRESS_1]] sent")).toBe("jane@example.com sent");
    expect(restorer.flush()).toBe("");
  });

  test("restores secret placeholders split across chunks", () => {
    const restorer = new StreamRestorer({
      config: defaultConfig,
      secretsContext: context({ "[[API_KEY_SK_1]]": "sk-secret" }),
    });

    expect(restorer.restoreChunk("Key [[API_KEY")).toBe("Key ");
    expect(restorer.restoreChunk("_SK_1]] ready")).toBe("sk-secret ready");
    expect(restorer.flush()).toBe("");
  });

  test("keeps PII and secrets buffers independent", () => {
    const restorer = new StreamRestorer({
      config: defaultConfig,
      piiContext: context({ "[[PERSON_1]]": "Jane" }),
      secretsContext: context({ "[[API_KEY_SK_1]]": "sk-secret" }),
    });

    expect(restorer.restoreChunk("[[PERSON")).toBe("");
    expect(restorer.restoreChunk("_1]] uses [[API")).toBe("Jane uses ");
    expect(restorer.restoreChunk("_KEY_SK_1]]")).toBe("sk-secret");
    expect(restorer.flush()).toBe("");
  });

  test("flushes buffered PII then secrets", () => {
    const restorer = new StreamRestorer({
      config: defaultConfig,
      piiContext: context({ "[[PERSON_1]]": "Jane" }),
      secretsContext: context({ "[[API_KEY_SK_1]]": "sk-secret" }),
    });

    expect(restorer.restoreChunk("[[PERSON")).toBe("");
    expect(restorer.restoreChunk("_1]][[API_KEY")).toBe("Jane");
    expect(restorer.flush()).toBe("[[API_KEY");
  });

  test("applies markers to restored PII and secrets", () => {
    const restorer = new StreamRestorer({
      config: { ...defaultConfig, show_markers: true },
      piiContext: context({ "[[PERSON_1]]": "Jane" }),
      secretsContext: context({ "[[API_KEY_SK_1]]": "sk-secret" }),
    });

    expect(restorer.restoreChunk("[[PERSON_1]] and [[API_KEY_SK_1]]")).toBe(
      "[protected]Jane and [protected]sk-secret",
    );
  });

  test("flush preserves secrets-before-pii chronological order and restores secrets from piiBuffer", () => {
    const restorer = new StreamRestorer({
      config: defaultConfig,
      piiContext: context({ "[[PERSON_1]]": "lead [[API_KEY_" }),
      secretsContext: context({ "[[API_KEY_SK_1]]": "sk-live-secret" }),
    });

    // piiContext restores [[PERSON_1]] into "lead [[API_KEY_", which secretsContext holds in secretsBuffer.
    // Then a trailing "[" stays in piiBuffer; flushing must emit secretsBuffer BEFORE piiBuffer.
    expect(restorer.restoreChunk("[[PERSON_1]]")).toBe("lead ");
    expect(restorer.restoreChunk("SK_1]] tail[")).toBe("sk-live-secret tail");
    expect(restorer.flush()).toBe("[");

    // And when a secrets placeholder finishes right across piiBuffer -> secretsBuffer at flush:
    const restorer2 = new StreamRestorer({
      config: defaultConfig,
      piiContext: context({ "[[PERSON_1]]": "prefix[" }),
      secretsContext: context({ "[[API_KEY_SK_1]]": "sk-secret" }),
    });
    expect(restorer2.restoreChunk("[[PERSON_1]]")).toBe("prefix");
    expect(restorer2.restoreChunk("[[UNKNOWN")).toBe("");
    expect(restorer2.flush()).toBe("[[[UNKNOWN");
  });

  test("restorePlaceholders uses single pass so restored values are never re-substituted", () => {
    const piiContext = context({
      "[[PERSON_1]]": "literal [[EMAIL_ADDRESS_1]]",
      "[[EMAIL_ADDRESS_1]]": "jane@example.com",
    });

    expect(restorePlaceholders("Hi [[PERSON_1]] and [[EMAIL_ADDRESS_1]]", piiContext)).toBe(
      "Hi literal [[EMAIL_ADDRESS_1]] and jane@example.com",
    );
  });
});
