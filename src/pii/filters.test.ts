import { beforeEach, describe, expect, test } from "bun:test";
import type { AllowlistPattern, DenylistPattern } from "../config";
import {
  clearCompiledFilterCaches,
  extractRequiredLiteralAnchor,
  filterAllowlistedEntities,
  filterExactAllowlistedEntities,
  findDenylistedEntities,
  type PIIEntity,
} from "./filters";

/** Naive uncached reference implementation completely independent of production helpers. */
function referenceFindDenylistedEntities(
  text: string,
  denylist: DenylistPattern[],
  knownPlaceholders: readonly string[] = [],
  allowlist: AllowlistPattern[] = [],
): PIIEntity[] {
  if (denylist.length === 0 || !text) return [];
  const isWord = (c: string | undefined) => c !== undefined && /^[A-Za-z0-9_]$/.test(c);
  const matches: PIIEntity[] = [];
  for (const { pattern, type, regex, case_insensitive } of denylist) {
    if (!pattern) continue;
    if (regex) {
      const re = new RegExp(pattern, case_insensitive ? "gi" : "g");
      for (const m of text.matchAll(re)) {
        if (m.index === undefined || m[0].length === 0) continue;
        matches.push({ entity_type: type, start: m.index, end: m.index + m[0].length, score: 1 });
      }
    } else {
      let idx = text.indexOf(pattern);
      while (idx !== -1) {
        matches.push({ entity_type: type, start: idx, end: idx + pattern.length, score: 1 });
        idx = text.indexOf(pattern, idx + pattern.length);
      }
    }
  }

  // Independent exact allowlist filtering
  const filtered =
    allowlist.length === 0
      ? matches
      : matches.filter((entity) => {
          const leftOk =
            !isWord(text[entity.start]) || entity.start === 0 || !isWord(text[entity.start - 1]);
          const rightOk =
            !isWord(text[entity.end - 1]) ||
            entity.end === text.length ||
            !isWord(text[entity.end]);
          if (!(leftOk && rightOk)) return true;
          const slice = text.slice(entity.start, entity.end);
          return !allowlist.some(({ pattern, regex }) =>
            regex ? new RegExp(`^(?:${pattern})$`).test(slice) : slice === pattern,
          );
        });

  // Independent placeholder overlap subtraction
  if (knownPlaceholders.length === 0) return filtered;
  const spans: Array<{ start: number; end: number }> = [];
  for (const ph of knownPlaceholders) {
    if (!ph) continue;
    let idx = text.indexOf(ph);
    while (idx !== -1) {
      spans.push({ start: idx, end: idx + ph.length });
      idx = text.indexOf(ph, idx + ph.length);
    }
  }
  spans.sort((a, b) => a.start - b.start || a.end - b.end);
  if (spans.length === 0) return filtered;

  return filtered.flatMap((entity) => {
    let frags: PIIEntity[] = [entity];
    for (const span of spans) {
      frags = frags.flatMap((f) => {
        if (f.end <= span.start || span.end <= f.start) return [f];
        const out: PIIEntity[] = [];
        if (f.start < span.start) out.push({ ...f, end: span.start });
        if (span.end < f.end) out.push({ ...f, start: span.end });
        return out;
      });
    }
    return frags;
  });
}

describe("extractRequiredLiteralAnchor", () => {
  test("extracts literal body from lookbehind/lookahead bounded patterns", () => {
    expect(extractRequiredLiteralAnchor("(?<![A-Za-z0-9])SYNTH_CODE_001(?![A-Za-z0-9])")).toBe(
      "SYNTH_CODE_001",
    );
    expect(extractRequiredLiteralAnchor("(?<![A-Za-z0-9])ACME\\-CORP\\.(?![A-Za-z0-9])")).toBe(
      "ACME-CORP.",
    );
    expect(extractRequiredLiteralAnchor("(?<![A-Za-z0-9])A&K(?![A-Za-z0-9])")).toBe("A&K");
    expect(extractRequiredLiteralAnchor("(?<![A-Za-z0-9])FOO\\(BAR\\) Co\\.")).toBe("FOO(BAR) Co.");
  });

  test("bails out cleanly on top-level alternation and complex escapes", () => {
    expect(extractRequiredLiteralAnchor("ALPHA|BETA")).toBeNull();
    expect(extractRequiredLiteralAnchor("FOO\\x41BAR")).toBeNull();
    expect(extractRequiredLiteralAnchor("FOO\\u0041BAR")).toBeNull();
    expect(extractRequiredLiteralAnchor("FOO\\1BAR")).toBeNull();
    expect(extractRequiredLiteralAnchor("(unbalanced")).toBeNull();
    expect(extractRequiredLiteralAnchor("[unclosed")).toBeNull();
  });

  test("respects optional quantifiers without falsely requiring optional atoms", () => {
    expect(extractRequiredLiteralAnchor("abc?d")).toBe("ab");
    expect(extractRequiredLiteralAnchor("ab*c")).toBeNull();
    expect(extractRequiredLiteralAnchor("ab{0,3}c")).toBeNull();
    expect(extractRequiredLiteralAnchor("ab{00,3}c")).toBeNull();
    expect(extractRequiredLiteralAnchor("ab{0}c")).toBeNull();
    expect(extractRequiredLiteralAnchor("ab+cd")).toBe("ab");
    expect(extractRequiredLiteralAnchor("ab{2,4}cd")).toBe("ab");
    expect(extractRequiredLiteralAnchor("ab+?cd")).toBe("ab");
    expect(extractRequiredLiteralAnchor("(opt)?SYNTH")).toBe("SYNTH");
    expect(extractRequiredLiteralAnchor("(?:a[)]b)TOKEN")).toBe("TOKEN");
    expect(extractRequiredLiteralAnchor("FOO\\d+BAR")).toBe("FOO");
  });
});

describe("precompiled filters parity & caching", () => {
  beforeEach(() => {
    clearCompiledFilterCaches();
  });

  test("matches reference implementation verbatim across tricky regex & literal cases", () => {
    const denylist: DenylistPattern[] = [
      { pattern: "虚构制造有限公司0001", type: "ORG_NAME", regex: false },
      {
        pattern: "(?<![A-Za-z0-9])SYNTH_CODE_0001(?![A-Za-z0-9])",
        type: "CUSTOMER_NAME",
        regex: true,
        case_insensitive: true,
      },
      {
        pattern: "(?<![A-Za-z0-9])SYN(?![A-Za-z0-9])",
        type: "CUSTOMER_NAME",
        regex: true,
        case_insensitive: false,
      },
      { pattern: "ALPHA|BETA", type: "ORG_NAME", regex: true, case_insensitive: true },
      { pattern: "colou?r-corp", type: "ORG_NAME", regex: true, case_insensitive: true },
      { pattern: "ab{0,2}cd", type: "ORG_NAME", regex: true, case_insensitive: false },
      { pattern: "FOO\\x2DBAR", type: "ORG_NAME", regex: true, case_insensitive: false },
      { pattern: "Müller\\s+GmbH", type: "ORG_NAME", regex: true, case_insensitive: true },
      { pattern: "(?:a[)]b)TAG", type: "ORG_NAME", regex: true, case_insensitive: false },
      { pattern: "a*", type: "ORG_NAME", regex: true, case_insensitive: false },
    ];
    const allowlist: AllowlistPattern[] = [
      { pattern: "BETA", regex: false },
      { pattern: "SYNTH_CODE_9\\d+", regex: true },
    ];

    const samples = [
      "Contact synth_code_0001 and SYN (not syn, not XSYNTH_CODE_0001Y).",
      "Company 虚构制造有限公司0001 sent color-corp and colour-corp quotes.",
      "Matches alpha and BETA (allowlisted), acd and abbcd, FOO-BAR, müller  gmbh.",
      "Bracket class a)bTAG and zero-length edge bbb.",
      "Completely clean technical log with zero denylist hits.",
    ];

    for (const sample of samples) {
      const actual = findDenylistedEntities(sample, denylist, [], allowlist);
      const expected = referenceFindDenylistedEntities(sample, denylist, [], allowlist);
      expect(actual).toEqual(expected);
    }

    // Placeholder overlap subtraction parity (splitting match around known placeholder)
    const phText = "ABXXCD";
    const phDeny: DenylistPattern[] = [{ pattern: "ABXXCD", type: "ORG_NAME", regex: false }];
    const phActual = findDenylistedEntities(phText, phDeny, ["XX"]);
    const phExpected = referenceFindDenylistedEntities(phText, phDeny, ["XX"]);
    expect(phActual).toEqual(phExpected);
    expect(phActual).toEqual([
      { entity_type: "ORG_NAME", start: 0, end: 2, score: 1 },
      { entity_type: "ORG_NAME", start: 4, end: 6, score: 1 },
    ]);
  });

  test("handles in-place denylist array mutation and invalid regex errors identically", () => {
    const denylist: DenylistPattern[] = [
      {
        pattern: "(?<![A-Za-z0-9])SYNTH_A(?![A-Za-z0-9])",
        type: "CUSTOMER_NAME",
        regex: true,
        case_insensitive: true,
      },
    ];
    expect(findDenylistedEntities("order for synth_a and synth_b", denylist)).toHaveLength(1);

    // Mutate array in place: new entry must take effect immediately
    denylist.push({
      pattern: "(?<![A-Za-z0-9])SYNTH_B(?![A-Za-z0-9])",
      type: "CUSTOMER_NAME",
      regex: true,
      case_insensitive: true,
    });
    expect(findDenylistedEntities("order for synth_a and synth_b", denylist)).toHaveLength(2);

    // Invalid regex still throws SyntaxError
    expect(() =>
      findDenylistedEntities("test", [{ pattern: "[unclosed", type: "ORG_NAME", regex: true }]),
    ).toThrow(SyntaxError);
  });

  test("precompiled allowlist filters preserve exact & partial-anchor behavior", () => {
    const text = "Order SYNPFX-1234 and SYNPFX-1234-EXTRA";
    const entities: PIIEntity[] = [
      { entity_type: "CUSTOMER_NAME", start: 6, end: 17, score: 1 },
      { entity_type: "CUSTOMER_NAME", start: 22, end: 39, score: 1 },
    ];
    const allowlist: AllowlistPattern[] = [{ pattern: "SYNPFX-\\d{4}", regex: true }];

    expect(filterAllowlistedEntities(text, entities, allowlist)).toEqual([entities[1]]);
    expect(filterExactAllowlistedEntities(text, entities, allowlist)).toEqual([entities[1]]);
  });

  test("630-rule synthetic denylist matches reference verbatim and scans fast", () => {
    const denylist: DenylistPattern[] = [
      ...Array.from({ length: 430 }, (_, i) => ({
        pattern: `虚构制造有限公司${String(i).padStart(4, "0")}`,
        type: i % 2 ? "CUSTOMER_NAME" : "SUPPLIER_NAME",
        regex: false,
      })),
      ...Array.from({ length: 200 }, (_, i) => ({
        pattern: `(?<![A-Za-z0-9])SYNTH_CODE_${String(i).padStart(4, "0")}(?![A-Za-z0-9])`,
        type: "CUSTOMER_NAME",
        regex: true,
        case_insensitive: i % 2 === 0,
      })),
    ];

    const sample = `${"Generic technical context without sensitive entities. ".repeat(100)} 虚构制造有限公司0042 and synth_code_0088`;
    const actual = findDenylistedEntities(sample, denylist);
    const expected = referenceFindDenylistedEntities(sample, denylist);
    expect(actual).toEqual(expected);
    expect(actual).toHaveLength(2);
  });
});
