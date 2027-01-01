import {
  findPartialPlaceholderStart,
  generateIrreversiblePlaceholder,
  generateStablePlaceholder,
} from "../masking/placeholders";
import type { Span } from "./conflict-resolver";

export interface PlaceholderContext {
  mapping: Record<string, string>;
  reverseMapping: Record<string, string>;
  counters: Record<string, number>;
  irreversiblePlaceholders?: string[];
}

// Outbound-only lookup (original -> irreversible placeholder) kept outside
// `context.mapping` so irreversible secrets can still be redacted when echoed
// in assistant tool-call / tool-use history, while NEVER entering any restore
// map or API response context.
const outboundOnlyRedactions = new WeakMap<PlaceholderContext, Map<string, string>>();

// Restore-only placeholder tracking keyed by `context.mapping` (shared across
// `pass2Context` in `pii/mask.ts`). Used when a multi-token serialized JSON
// finding is split into individual key/value parts (`#279`): each part remains
// restorable and protected from corruption, while ordinary keys like `"user"`
// or `"constructor"` are excluded from outbound known-value remasking unless
// mapped standalone.
const restoreOnlyPlaceholders = new WeakMap<Record<string, string>, Set<string>>();

function markRestoreOnlyPlaceholder(context: PlaceholderContext, placeholder: string): void {
  let set = restoreOnlyPlaceholders.get(context.mapping);
  if (!set) {
    set = new Set<string>();
    restoreOnlyPlaceholders.set(context.mapping, set);
  }
  set.add(placeholder);
}

function unmarkRestoreOnlyPlaceholder(context: PlaceholderContext, placeholder: string): void {
  restoreOnlyPlaceholders.get(context.mapping)?.delete(placeholder);
}

function recordOutboundOnlyRedaction(
  context: PlaceholderContext,
  originalValue: string,
  placeholder: string,
): void {
  if (!originalValue) return;
  let map = outboundOnlyRedactions.get(context);
  if (!map) {
    map = new Map<string, string>();
    outboundOnlyRedactions.set(context, map);
  }
  if (!map.has(originalValue)) {
    map.set(originalValue, placeholder);
  }
}

/**
 * Returns `[placeholder, original]` pairs for outbound history remasking
 * (e.g. assistant tool-call arguments), covering both reversible mappings and
 * irreversible redactions without ever exposing irreversible values to
 * response restoration.
 */
export function getOutboundRemaskEntries(
  contexts: readonly (PlaceholderContext | undefined)[],
): Array<[placeholder: string, original: string]> {
  const entries: Array<[string, string]> = [];
  const seenOriginals = new Set<string>();

  for (const context of contexts) {
    if (!context) continue;
    const restoreOnly = restoreOnlyPlaceholders.get(context.mapping);
    for (const [placeholder, original] of Object.entries(context.mapping)) {
      if (!original || seenOriginals.has(original)) continue;
      if (
        restoreOnly?.has(placeholder) &&
        (!Object.hasOwn(context.reverseMapping, original) ||
          context.reverseMapping[original] !== placeholder)
      ) {
        continue;
      }
      seenOriginals.add(original);
      entries.push([placeholder, original]);
    }
    const redactions = outboundOnlyRedactions.get(context);
    if (redactions) {
      for (const [original, placeholder] of redactions.entries()) {
        if (!original || seenOriginals.has(original)) continue;
        seenOriginals.add(original);
        entries.push([placeholder, original]);
      }
    }
  }

  return entries;
}

/**
 * Returns `original -> [REDACTED_<TYPE>]` for irreversible secrets already
 * redacted in the given contexts so downstream PII/denylist passes never
 * register a secret value into a reversible restore map.
 */
export function getIrreversibleRedactions(
  contexts: readonly (PlaceholderContext | undefined)[],
): Map<string, string> {
  const map = new Map<string, string>();
  for (const context of contexts) {
    if (!context) continue;
    const redactions = outboundOnlyRedactions.get(context);
    if (!redactions) continue;
    for (const [original, placeholder] of redactions.entries()) {
      if (original && !map.has(original)) {
        map.set(original, placeholder);
      }
    }
  }
  return map;
}

// Matches PasteGuard's reversible ([[TYPE_ID]]) and irreversible ([REDACTED_TYPE]) placeholders.
const CANONICAL_PLACEHOLDER_RE =
  /\[\[[A-Z][A-Z0-9_]*_[A-Za-z0-9]+\]\]|\[REDACTED_[A-Z][A-Z0-9_]*\]/g;

export interface OutboundRemaskMatch {
  start: number;
  end: number;
  original: string;
  placeholder: string;
}

export interface OutboundRemasker {
  readonly entries: ReadonlyArray<readonly [placeholder: string, original: string]>;
  readonly exactMap: ReadonlyMap<string, string>;
  readonly protectedPlaceholders: readonly string[];
  findMatches(text: string): OutboundRemaskMatch[];
  remaskText(text: string): string;
}

export function getProtectedPlaceholders(
  contexts: readonly (PlaceholderContext | undefined)[],
): string[] {
  const placeholders = new Set<string>();

  for (const context of contexts) {
    if (!context) continue;
    for (const placeholder of Object.keys(context.mapping)) {
      if (placeholder) placeholders.add(placeholder);
    }
    for (const placeholder of context.irreversiblePlaceholders ?? []) {
      if (placeholder) placeholders.add(placeholder);
    }
    const redactions = outboundOnlyRedactions.get(context);
    if (redactions) {
      for (const placeholder of redactions.values()) {
        if (placeholder) placeholders.add(placeholder);
      }
    }
  }

  return [...placeholders];
}

function isAsciiAlnumCode(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) // a-z
  );
}

function hasAsciiAlnumBoundaries(text: string, start: number, end: number): boolean {
  if (start >= end) return false;
  const leftOk =
    !isAsciiAlnumCode(text.charCodeAt(start)) ||
    start === 0 ||
    !isAsciiAlnumCode(text.charCodeAt(start - 1));
  const rightOk =
    !isAsciiAlnumCode(text.charCodeAt(end - 1)) ||
    end === text.length ||
    !isAsciiAlnumCode(text.charCodeAt(end));
  return leftOk && rightOk;
}

function findProtectedPlaceholderSpans(
  text: string,
  placeholders: readonly string[],
): Array<{ start: number; end: number }> {
  if (!text.includes("[")) return [];

  const spans: Array<{ start: number; end: number }> = [];
  CANONICAL_PLACEHOLDER_RE.lastIndex = 0;
  let match = CANONICAL_PLACEHOLDER_RE.exec(text);
  while (match !== null) {
    spans.push({ start: match.index, end: match.index + match[0].length });
    match = CANONICAL_PLACEHOLDER_RE.exec(text);
  }

  for (const placeholder of placeholders) {
    if (!placeholder) continue;
    let index = text.indexOf(placeholder);
    while (index !== -1) {
      spans.push({ start: index, end: index + placeholder.length });
      index = text.indexOf(placeholder, index + placeholder.length);
    }
  }

  if (spans.length <= 1) return spans;
  spans.sort((a, b) => a.start - b.start || b.end - a.end);

  const merged: Array<{ start: number; end: number }> = [spans[0]];
  for (let i = 1; i < spans.length; i++) {
    const prev = merged[merged.length - 1];
    const curr = spans[i];
    if (curr.start <= prev.end) {
      if (curr.end > prev.end) prev.end = curr.end;
    } else {
      merged.push(curr);
    }
  }
  return merged;
}

function findOverlappingProtectedSpan(
  protectedSpans: ReadonlyArray<{ start: number; end: number }>,
  start: number,
  end: number,
): { start: number; end: number } | undefined {
  let lo = 0;
  let hi = protectedSpans.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const span = protectedSpans[mid];
    if (end <= span.start) {
      hi = mid - 1;
    } else if (start >= span.end) {
      lo = mid + 1;
    } else {
      return span;
    }
  }
  return undefined;
}

export function createOutboundRemaskerFromEntries(
  entries: ReadonlyArray<readonly [placeholder: string, original: string]>,
  extraProtectedPlaceholders: readonly string[] = [],
  options?: { enforceAsciiBoundaries?: boolean },
): OutboundRemasker {
  const enforceAsciiBoundaries = options?.enforceAsciiBoundaries ?? true;
  const exactMap = new Map<string, string>();
  const protectedSet = new Set<string>(extraProtectedPlaceholders);

  for (const [placeholder, original] of entries) {
    if (placeholder) protectedSet.add(placeholder);
    if (original && !exactMap.has(original)) {
      exactMap.set(original, placeholder);
    }
  }

  const ordered: Array<[placeholder: string, original: string]> = [...exactMap.entries()]
    .sort(([a], [b]) => b.length - a.length)
    .map(([original, placeholder]) => [placeholder, original]);
  const protectedPlaceholders = [...protectedSet];

  function findMatches(text: string): OutboundRemaskMatch[] {
    if (!text || ordered.length === 0) return [];

    const protectedSpans = findProtectedPlaceholderSpans(text, protectedPlaceholders);
    const candidates: OutboundRemaskMatch[] = [];

    for (const [placeholder, original] of ordered) {
      let pos = 0;
      const limit = text.length - original.length;
      while (pos <= limit) {
        const start = text.indexOf(original, pos);
        if (start === -1) break;
        const end = start + original.length;

        const protectedOverlap = findOverlappingProtectedSpan(protectedSpans, start, end);
        if (protectedOverlap) {
          pos = Math.max(start + 1, protectedOverlap.end);
          continue;
        }

        if (!enforceAsciiBoundaries || hasAsciiAlnumBoundaries(text, start, end)) {
          candidates.push({ start, end, original, placeholder });
        }
        pos = start + 1;
      }
    }

    if (candidates.length <= 1) return candidates;

    candidates.sort((a, b) => b.original.length - a.original.length || a.start - b.start);

    // Maintain disjoint selected matches sorted by `start` so overlap checks stay O(log N).
    const selected: OutboundRemaskMatch[] = [];
    for (const candidate of candidates) {
      let lo = 0;
      let hi = selected.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (selected[mid].start < candidate.start) {
          lo = mid + 1;
        } else {
          hi = mid;
        }
      }
      if (
        (lo > 0 && selected[lo - 1].end > candidate.start) ||
        (lo < selected.length && candidate.end > selected[lo].start)
      ) {
        continue;
      }
      selected.splice(lo, 0, candidate);
    }

    return selected;
  }

  function remaskText(text: string): string {
    const matches = findMatches(text);
    if (matches.length === 0) return text;

    const parts: string[] = [];
    let cursor = 0;
    for (const match of matches) {
      parts.push(text.slice(cursor, match.start), match.placeholder);
      cursor = match.end;
    }
    parts.push(text.slice(cursor));
    return parts.join("");
  }

  return {
    entries: ordered,
    exactMap,
    protectedPlaceholders,
    findMatches,
    remaskText,
  };
}

/**
 * Builds a single-pass outbound remasker from one or more placeholder contexts.
 * Existing placeholders (reversible `[[TYPE_ID]]`, irreversible `[REDACTED_TYPE]`,
 * and active context placeholders) are never rewritten, and ASCII alphanumeric
 * values respect alphanumeric boundaries so short numbers/tokens cannot shred
 * dates, IDs, or existing placeholders.
 */
export function createOutboundRemasker(
  contexts: readonly (PlaceholderContext | undefined)[],
): OutboundRemasker {
  return createOutboundRemaskerFromEntries(
    getOutboundRemaskEntries(contexts),
    getProtectedPlaceholders(contexts),
  );
}

export function hasMaskedValues(context: PlaceholderContext | undefined): boolean {
  if (!context) return false;
  if (Object.keys(context.mapping).length > 0) return true;
  if ((context.irreversiblePlaceholders?.length ?? 0) > 0) return true;
  return (outboundOnlyRedactions.get(context)?.size ?? 0) > 0;
}

export interface MaskReplaceOptions {
  nonRestorableTypes?: ReadonlySet<string>;
  placeholderMode?: "sequential" | "stable_hash";
  irreversibleAll?: boolean;
  /**
   * Irreversible secret redactions already recorded by an upstream secrets pass
   * (`original -> [REDACTED_<TYPE>]`). Prevents the same secret value from ever
   * being registered into a reversible PII restore map.
   */
  existingIrreversibleRedactions?: ReadonlyMap<string, string>;
  /**
   * Optional out-parameter: collects every placeholder that replaced text in
   * this call, including ones reused from an existing context and irreversible
   * secret placeholders.
   */
  usedPlaceholders?: Set<string>;
  /**
   * When true, placeholders generated by this call remain restorable and
   * protected from corruption, but are excluded from outbound known-value
   * remasking unless the same value is also mapped standalone.
   */
  restoreOnly?: boolean;
}

export function createPlaceholderContext(): PlaceholderContext {
  return {
    mapping: {},
    reverseMapping: {},
    counters: {},
    irreversiblePlaceholders: [],
  };
}

export function incrementAndGenerate(
  type: string,
  context: PlaceholderContext,
  format: (type: string, count: number) => string,
): string {
  const count = (context.counters[type] || 0) + 1;
  context.counters[type] = count;
  return format(type, count);
}

export function restorePlaceholders(
  text: string,
  context: PlaceholderContext,
  formatValue?: (original: string) => string,
): string {
  const keys = Object.keys(context.mapping);
  if (!text || keys.length === 0) return text;

  // Fast path: standard placeholders contain "[" so plain chunks skip sorting and scanning.
  if (!text.includes("[") && keys.every((key) => key.includes("["))) {
    return text;
  }

  // Single-pass non-overlapping restoration (longest placeholder wins on overlap)
  // prevents a restored value containing another placeholder literal from being
  // re-substituted on a subsequent iteration.
  const placeholders = keys.sort((a, b) => b.length - a.length);
  const candidates: Array<{ start: number; end: number; placeholder: string }> = [];

  for (const placeholder of placeholders) {
    if (!placeholder) continue;
    let pos = 0;
    const limit = text.length - placeholder.length;
    while (pos <= limit) {
      const start = text.indexOf(placeholder, pos);
      if (start === -1) break;
      candidates.push({ start, end: start + placeholder.length, placeholder });
      pos = start + placeholder.length;
    }
  }

  // Models sometimes echo just one bracket pair. Match only an exact local
  // organization token, without adding aliases to outbound or restore maps.
  for (const match of text.matchAll(/(?<!\[)\[ORG_NAME_[a-z0-9]+\]/g)) {
    const alias = match[0];
    const placeholder = `[${alias}]`;
    if (Object.hasOwn(context.mapping, placeholder) && !Object.hasOwn(context.mapping, alias)) {
      candidates.push({ start: match.index, end: match.index + alias.length, placeholder });
    }
  }

  if (candidates.length === 0) return text;

  let selected: Array<{ start: number; end: number; placeholder: string }>;
  if (candidates.length === 1) {
    selected = candidates;
  } else {
    candidates.sort((a, b) => b.placeholder.length - a.placeholder.length || a.start - b.start);
    selected = [];
    for (const candidate of candidates) {
      let lo = 0;
      let hi = selected.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (selected[mid].start < candidate.start) {
          lo = mid + 1;
        } else {
          hi = mid;
        }
      }
      if (
        (lo > 0 && selected[lo - 1].end > candidate.start) ||
        (lo < selected.length && candidate.end > selected[lo].start)
      ) {
        continue;
      }
      selected.splice(lo, 0, candidate);
    }
  }

  const parts: string[] = [];
  let cursor = 0;
  for (const match of selected) {
    const originalValue = context.mapping[match.placeholder];
    const replacement = formatValue ? formatValue(originalValue) : originalValue;
    parts.push(text.slice(cursor, match.start), replacement);
    cursor = match.end;
  }
  parts.push(text.slice(cursor));
  return parts.join("");
}

export function replaceWithPlaceholders<T extends Span>(
  text: string,
  items: T[],
  context: PlaceholderContext,
  getType: (item: T) => string,
  generatePlaceholder: (type: string, context: PlaceholderContext) => string,
  resolveConflicts: (items: T[]) => T[],
  options?: MaskReplaceOptions,
): string {
  if (items.length === 0) {
    return text;
  }

  // Resolve conflicts between overlapping items
  let resolved = resolveConflicts(items);

  const nonRestorable = options?.nonRestorableTypes;
  const irreversibleAll = Boolean(options?.irreversibleAll);
  const restoreOnly = Boolean(options?.restoreOnly);
  const existingIrreversible = options?.existingIrreversibleRedactions;
  const existingIrreversibleEntries =
    existingIrreversible && existingIrreversible.size > 0
      ? [...existingIrreversible.entries()].sort(([a], [b]) => b.length - a.length)
      : undefined;
  const stableHash = options?.placeholderMode === "stable_hash";

  // Promote any span overlapping a known irreversible secret (exact, partial,
  // or boundary-crossing) to full-secret irreversible redaction so partial hits
  // (e.g. first 32 chars of a 42-char Bearer token) never enter reversible
  // restore maps or leave trailing secret characters unmasked.
  const promotedSecretReplacements: OutboundRemaskMatch[] = [];
  if (existingIrreversibleEntries && resolved.length > 0) {
    const secretRemasker = createOutboundRemaskerFromEntries(
      existingIrreversibleEntries.map(([original, placeholder]) => [placeholder, original]),
      getProtectedPlaceholders([context]),
      { enforceAsciiBoundaries: false },
    );
    const secretMatches = secretRemasker.findMatches(text);
    if (secretMatches.length > 0) {
      const overlappingSecrets = secretMatches.filter((match) =>
        resolved.some(
          (item) =>
            item.start < match.end &&
            match.start < item.end &&
            !(item.start < match.start && item.end > match.end),
        ),
      );
      if (overlappingSecrets.length > 0) {
        const adjusted: T[] = [];
        for (const item of resolved) {
          let start = item.start;
          let end = item.end;
          let dropped = false;
          for (const secret of overlappingSecrets) {
            if (end <= secret.start || start >= secret.end) continue;
            if (start >= secret.start && end <= secret.end) {
              dropped = true;
              break;
            }
            if (start < secret.start && end > secret.end) {
              dropped = true;
              break;
            }
            if (start < secret.start) {
              end = secret.start;
            } else {
              start = secret.end;
            }
            if (start >= end) {
              dropped = true;
              break;
            }
          }
          if (!dropped) {
            adjusted.push(
              start === item.start && end === item.end ? item : { ...item, start, end },
            );
          }
        }
        resolved = adjusted;
        for (const secret of overlappingSecrets) {
          if (!context.irreversiblePlaceholders) {
            context.irreversiblePlaceholders = [];
          }
          if (!context.irreversiblePlaceholders.includes(secret.placeholder)) {
            context.irreversiblePlaceholders.push(secret.placeholder);
          }
          recordOutboundOnlyRedaction(context, secret.original, secret.placeholder);
          options?.usedPlaceholders?.add(secret.placeholder);
          promotedSecretReplacements.push(secret);
        }
      }
    }
  }

  // First pass: sort by start position ascending to assign placeholders in order
  const sortedByStart = [...resolved].sort((a, b) => a.start - b.start);

  // Assign placeholders in order of appearance
  const itemPlaceholders = new Map<T, string>();

  for (const item of sortedByStart) {
    const originalValue = text.slice(item.start, item.end);
    const itemType = getType(item);

    // Preserve irreversible secret precedence: if an upstream secrets pass already
    // redacted this exact value, reuse that irreversible placeholder and never
    // register the secret into a reversible restore map.
    const inheritedRedaction = existingIrreversible?.get(originalValue);
    if (inheritedRedaction) {
      if (!context.irreversiblePlaceholders) {
        context.irreversiblePlaceholders = [];
      }
      if (!context.irreversiblePlaceholders.includes(inheritedRedaction)) {
        context.irreversiblePlaceholders.push(inheritedRedaction);
      }
      if (!restoreOnly) {
        recordOutboundOnlyRedaction(context, originalValue, inheritedRedaction);
      }
      itemPlaceholders.set(item, inheritedRedaction);
      options?.usedPlaceholders?.add(inheritedRedaction);
      continue;
    }

    // Irreversible secret entity: replace with [REDACTED_<TYPE>], NEVER store in restore map
    if (irreversibleAll || nonRestorable?.has(itemType)) {
      const placeholder = generateIrreversiblePlaceholder(itemType);
      context.counters[itemType] = (context.counters[itemType] || 0) + 1;
      if (!context.irreversiblePlaceholders) {
        context.irreversiblePlaceholders = [];
      }
      if (!context.irreversiblePlaceholders.includes(placeholder)) {
        context.irreversiblePlaceholders.push(placeholder);
      }
      if (!restoreOnly) {
        recordOutboundOnlyRedaction(context, originalValue, placeholder);
      }
      itemPlaceholders.set(item, placeholder);
      options?.usedPlaceholders?.add(placeholder);
      continue;
    }

    // Never store a known irreversible secret verbatim inside a reversible restore map.
    let storableValue = originalValue;
    if (existingIrreversibleEntries) {
      for (const [secret, redaction] of existingIrreversibleEntries) {
        if (storableValue.includes(secret)) {
          storableValue = storableValue.split(secret).join(redaction);
        }
      }
    }

    // Check if we already have a standalone placeholder for this exact value.
    // Use Object.hasOwn so Object.prototype keys like "constructor" or "toString"
    // never collide with plain-object reverseMapping/mapping records.
    // Reusing an existing standalone entry never demotes it to restoreOnly.
    let placeholder = Object.hasOwn(context.reverseMapping, storableValue)
      ? context.reverseMapping[storableValue]
      : undefined;

    if (placeholder) {
      if (!restoreOnly) {
        unmarkRestoreOnlyPlaceholder(context, placeholder);
      }
    } else {
      if (stableHash) {
        let candidate = generateStablePlaceholder(itemType, storableValue, 6);
        if (
          Object.hasOwn(context.mapping, candidate) &&
          context.mapping[candidate] !== storableValue
        ) {
          candidate = generateStablePlaceholder(itemType, storableValue, 10);
        }
        placeholder = candidate;
        if (!Object.hasOwn(context.mapping, candidate)) {
          context.counters[itemType] = (context.counters[itemType] || 0) + 1;
        }
      } else {
        placeholder = generatePlaceholder(itemType, context);
      }
      context.mapping[placeholder] = storableValue;
      if (restoreOnly) {
        markRestoreOnlyPlaceholder(context, placeholder);
      } else {
        context.reverseMapping[storableValue] = placeholder;
        unmarkRestoreOnlyPlaceholder(context, placeholder);
      }
    }

    itemPlaceholders.set(item, placeholder);
    options?.usedPlaceholders?.add(placeholder);
  }

  // Second pass: apply all disjoint replacements from right to left so indices stay valid.
  const replacements: Array<{ start: number; end: number; placeholder: string }> = [
    ...resolved.map((item) => ({
      start: item.start,
      end: item.end,
      placeholder: itemPlaceholders.get(item)!,
    })),
    ...promotedSecretReplacements.map((secret) => ({
      start: secret.start,
      end: secret.end,
      placeholder: secret.placeholder,
    })),
  ].sort((a, b) => b.start - a.start);

  let result = text;
  for (const replacement of replacements) {
    result =
      result.slice(0, replacement.start) + replacement.placeholder + result.slice(replacement.end);
  }

  return result;
}

export function processStreamChunk(
  buffer: string,
  newChunk: string,
  context: PlaceholderContext,
  restore: (text: string, ctx: PlaceholderContext) => string,
): { output: string; remainingBuffer: string } {
  const combined = buffer + newChunk;

  let partialStart = findPartialPlaceholderStart(combined);
  // Keep a possible single-bracket echo only while it prefixes a known key.
  if (partialStart === -1) {
    const start = combined.lastIndexOf("[");
    if (start !== -1 && combined.length - start <= 97 && combined[start - 1] !== "[") {
      const suffix = combined.slice(start);
      if (
        !suffix.includes("]") &&
        Object.keys(context.mapping).some(
          (key) => key.startsWith("[[ORG_NAME_") && key.startsWith(suffix, 1),
        )
      ) {
        partialStart = start;
      }
    }
  }

  if (partialStart === -1) {
    // No partial placeholder, safe to restore everything
    return {
      output: restore(combined, context),
      remainingBuffer: "",
    };
  }

  // Partial placeholder detected, buffer it
  const safeToProcess = combined.slice(0, partialStart);
  const toBuffer = combined.slice(partialStart);

  return {
    output: restore(safeToProcess, context),
    remainingBuffer: toBuffer,
  };
}

export function flushBuffer(
  buffer: string,
  context: PlaceholderContext,
  restore: (text: string, ctx: PlaceholderContext) => string,
): string {
  if (!buffer) return "";
  return restore(buffer, context);
}
