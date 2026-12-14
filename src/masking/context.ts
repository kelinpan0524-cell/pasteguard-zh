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
    for (const [placeholder, original] of Object.entries(context.mapping)) {
      if (!original || seenOriginals.has(original)) continue;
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
   * Optional out-parameter: collects every placeholder that replaced text in
   * this call, including ones reused from an existing context and irreversible
   * secret placeholders.
   */
  usedPlaceholders?: Set<string>;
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
  let result = text;

  // Sort placeholders by length descending to avoid partial replacements
  const placeholders = Object.keys(context.mapping).sort((a, b) => b.length - a.length);

  for (const placeholder of placeholders) {
    const originalValue = context.mapping[placeholder];
    const replacement = formatValue ? formatValue(originalValue) : originalValue;
    // Replace all occurrences of the placeholder
    result = result.split(placeholder).join(replacement);
  }

  return result;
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
  const resolved = resolveConflicts(items);

  // First pass: sort by start position ascending to assign placeholders in order
  const sortedByStart = [...resolved].sort((a, b) => a.start - b.start);

  // Assign placeholders in order of appearance
  const itemPlaceholders = new Map<T, string>();
  const nonRestorable = options?.nonRestorableTypes;
  const irreversibleAll = Boolean(options?.irreversibleAll);
  const stableHash = options?.placeholderMode === "stable_hash";

  for (const item of sortedByStart) {
    const originalValue = text.slice(item.start, item.end);
    const itemType = getType(item);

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
      recordOutboundOnlyRedaction(context, originalValue, placeholder);
      itemPlaceholders.set(item, placeholder);
      options?.usedPlaceholders?.add(placeholder);
      continue;
    }

    // Check if we already have a placeholder for this exact value
    let placeholder = context.reverseMapping[originalValue];

    if (!placeholder) {
      if (stableHash) {
        let candidate = generateStablePlaceholder(itemType, originalValue, 6);
        if (context.mapping[candidate] && context.mapping[candidate] !== originalValue) {
          candidate = generateStablePlaceholder(itemType, originalValue, 10);
        }
        placeholder = candidate;
        context.counters[itemType] = (context.counters[itemType] || 0) + 1;
      } else {
        placeholder = generatePlaceholder(itemType, context);
      }
      context.mapping[placeholder] = originalValue;
      context.reverseMapping[originalValue] = placeholder;
    }

    itemPlaceholders.set(item, placeholder);
    options?.usedPlaceholders?.add(placeholder);
  }

  // Second pass: sort by start position descending for replacement
  // This ensures string indices remain valid as we replace
  const sortedByEnd = [...resolved].sort((a, b) => b.start - a.start);

  let result = text;
  for (const item of sortedByEnd) {
    const placeholder = itemPlaceholders.get(item)!;
    result = result.slice(0, item.start) + placeholder + result.slice(item.end);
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

  const partialStart = findPartialPlaceholderStart(combined);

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
