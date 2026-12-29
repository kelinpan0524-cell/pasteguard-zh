import { getConfig, isAllowedNonRestorableType } from "../config";
import { resolveConflicts, type Span } from "../masking/conflict-resolver";
import { incrementAndGenerate, type MaskReplaceOptions } from "../masking/context";
import {
  generatePlaceholder as generatePlaceholderFromFormat,
  PII_PLACEHOLDER_FORMAT,
} from "../masking/placeholders";
import { type MaskSpansResult, maskSpans, type PlaceholderContext } from "../masking/service";
import type { RequestExtractor, TextSpan } from "../masking/types";
import type { PIIDetectionResult, PIIEntity } from "./detect";

export { createMaskingContext, type PlaceholderContext } from "../masking/service";

export interface MaskResult {
  masked: string;
  context: PlaceholderContext;
  /**
   * Placeholders that replaced text in this operation, each once: newly
   * created ones, ones reused from an existing context, and irreversible
   * secret placeholders.
   */
  usedPlaceholders: Set<string>;
}

function defaultMaskReplaceOptions(): MaskReplaceOptions | undefined {
  try {
    const masking = getConfig().masking;
    const rawNonRestorable = masking.non_restorable_types ?? ["COMMON_SECRET"];
    const nonRestorable = rawNonRestorable.filter((t) => isAllowedNonRestorableType(t));
    const placeholderMode = masking.placeholder_mode ?? "sequential";
    const hasNonRestorable = nonRestorable.length > 0;
    const isStable = placeholderMode === "stable_hash";
    if (!hasNonRestorable && !isStable) return undefined;
    return {
      nonRestorableTypes: hasNonRestorable ? new Set(nonRestorable) : undefined,
      placeholderMode,
    };
  } catch {
    return {
      nonRestorableTypes: new Set(["COMMON_SECRET"]),
      placeholderMode: "sequential",
    };
  }
}

function resolveMaskReplaceOptions(options?: MaskReplaceOptions): MaskReplaceOptions | undefined {
  const defaults = defaultMaskReplaceOptions();
  if (!options) return defaults;
  if (!defaults) return options;
  return { ...defaults, ...options };
}

function generatePlaceholder(entityType: string, context: PlaceholderContext): string {
  return incrementAndGenerate(entityType, context, (type, count) =>
    generatePlaceholderFromFormat(PII_PLACEHOLDER_FORMAT, type, count),
  );
}

export function mask(
  text: string,
  entities: PIIEntity[],
  context?: PlaceholderContext,
  options?: MaskReplaceOptions,
): MaskResult {
  const spans: TextSpan[] = [{ text, path: "text", messageIndex: 0, partIndex: 0 }];
  const perSpanData = [entities];

  const result = maskSpans(
    spans,
    perSpanData,
    (e) => e.entity_type,
    generatePlaceholder,
    resolveConflicts,
    context,
    resolveMaskReplaceOptions(options),
  );

  return {
    masked: result.maskedSpans[0]?.maskedText ?? text,
    context: result.context,
    usedPlaceholders: result.usedPlaceholders,
  };
}

export interface MaskRequestResult<TRequest> {
  request: TRequest;
  context: PlaceholderContext;
}

export function maskRequest<TRequest, TResponse>(
  request: TRequest,
  detection: PIIDetectionResult,
  extractor: RequestExtractor<TRequest, TResponse>,
  existingContext?: PlaceholderContext,
  options?: MaskReplaceOptions,
): MaskRequestResult<TRequest> {
  const spans = extractor.extractTexts(request);
  const { maskedSpans, context } = maskSpansWithEntities(
    spans,
    detection.spanEntities,
    existingContext,
    resolveMaskReplaceOptions(options),
  );

  // Filter to only spans that were actually masked
  const changedSpans = maskedSpans.filter((_, i) => {
    const entities = detection.spanEntities[i] || [];
    return entities.length > 0;
  });

  const maskedRequest = extractor.applyMasked(request, changedSpans);
  return { request: maskedRequest, context };
}

function maskSpansWithEntities(
  spans: TextSpan[],
  spanEntities: PIIEntity[][],
  existingContext?: PlaceholderContext,
  options?: MaskReplaceOptions,
): MaskSpansResult {
  const hits = spanEntities.map((entities) =>
    resolveConflicts(entities).sort((a, b) => a.start - b.start),
  );
  const callerUsed = options?.usedPlaceholders;
  const maskHits = (resolved: PIIEntity[][], context?: PlaceholderContext) => {
    const passUsed = new Set<string>();
    const passOptions: MaskReplaceOptions | undefined = options
      ? { ...options, usedPlaceholders: passUsed }
      : { usedPlaceholders: passUsed };
    return maskSpans(
      spans,
      resolved,
      (e) => e.entity_type,
      generatePlaceholder,
      (entities) => entities,
      context,
      passOptions,
    );
  };

  const commitUsed = (used: Set<string>) => {
    if (!callerUsed) return;
    for (const placeholder of used) {
      callerUsed.add(placeholder);
    }
  };

  // The first pass collects the known values, because the full value can stand in a later text.
  const detected = maskHits(hits, existingContext);
  if (
    options?.irreversibleAll ||
    !hits.some((entities, i) => entities.length > 0 && spans[i].isToolInput)
  ) {
    commitUsed(detected.usedPlaceholders);
    return detected;
  }

  const knownValues = indexByCharacterPair(Object.keys(detected.context.reverseMapping));
  const pass2ReverseMapping = { ...detected.context.reverseMapping };
  const knownInJson = spans.some((span) => span.isSerializedJson)
    ? indexByCharacterPair(addEscapedValues(pass2ReverseMapping))
    : knownValues;
  const extended = hits.map((entities, i) => {
    const { text, isToolInput, isSerializedJson } = spans[i];
    if (!isToolInput) return entities;
    return extendHits(
      text,
      entities,
      isSerializedJson ? knownInJson : knownValues,
      options?.nonRestorableTypes,
      options?.existingIrreversibleRedactions,
    );
  });
  const isExtended = extended.some((entities, i) => entities.some((hit, j) => hit !== hits[i][j]));
  if (!isExtended) {
    commitUsed(detected.usedPlaceholders);
    return detected;
  }

  // Keep detected.context.reverseMapping free of JSON-escaped aliases while reusing existing placeholders.
  const pass2Context: PlaceholderContext = {
    mapping: detected.context.mapping,
    reverseMapping: pass2ReverseMapping,
    counters: { ...detected.context.counters },
    irreversiblePlaceholders: [...(detected.context.irreversiblePlaceholders ?? [])],
  };
  const second = maskHits(extended, pass2Context);
  commitUsed(second.usedPlaceholders);
  return {
    maskedSpans: second.maskedSpans,
    context: detected.context,
    usedPlaceholders: second.usedPlaceholders,
  };
}

/** Lists the known values with JSON escapes and gives each one the placeholder of its value. */
function addEscapedValues(reverseMapping: PlaceholderContext["reverseMapping"]): string[] {
  return Object.entries(reverseMapping).map(([value, placeholder]) => {
    const escaped = JSON.stringify(value).slice(1, -1);
    reverseMapping[escaped] ??= placeholder;
    return escaped;
  });
}

/** Extends each hit to the known value around it, so that no part of the value stays readable. */
function extendHits(
  text: string,
  hits: PIIEntity[],
  knownValues: KnownValueIndex,
  nonRestorableTypes?: ReadonlySet<string>,
  existingIrreversibleRedactions?: ReadonlyMap<string, string>,
): PIIEntity[] {
  const isProtectedHit = (hit: PIIEntity): boolean =>
    Boolean(
      nonRestorableTypes?.has(hit.entity_type) ||
        existingIrreversibleRedactions?.has(text.slice(hit.start, hit.end)),
    );
  const nonRestorableSpans = hits.filter(isProtectedHit);
  const extended: PIIEntity[] = [];
  for (const hit of hits) {
    const prevEnd = extended.at(-1)?.end ?? 0;
    if (hit.end <= prevEnd) continue;
    if (isProtectedHit(hit)) {
      extended.push(hit);
      continue;
    }
    const candidate = extendHit(text, hit, knownValues);
    const overlapsPrev = candidate.start < prevEnd;
    const overlapsSecret = nonRestorableSpans.some(
      (secret) => candidate.start < secret.end && secret.start < candidate.end,
    );
    extended.push(overlapsPrev || overlapsSecret ? hit : candidate);
  }
  return extended;
}

function extendHit(text: string, hit: PIIEntity, knownValues: KnownValueIndex): PIIEntity {
  let longest = hit;
  for (const edge of [hit.start, hit.end]) {
    for (const { start, end } of findValuesAcross(text, edge, knownValues)) {
      const containsHit = start <= hit.start && end >= hit.end;
      if (containsHit && end - start > longest.end - longest.start) {
        longest = { ...hit, start, end };
      }
    }
  }
  if (longest === hit) return hit;

  // A value that is cut here would no longer be found by the later search in tool calls.
  const cutsValue = [longest.start, longest.end].some(
    (edge) => findValuesAcross(text, edge, knownValues).length > 0,
  );
  return cutsValue ? hit : longest;
}

type KnownValueIndex = Map<string, { value: string; offset: number }[]>;

function indexByCharacterPair(values: string[]): KnownValueIndex {
  const index: KnownValueIndex = new Map();
  for (const value of values) {
    for (let offset = 1; offset < value.length; offset++) {
      const pair = value.slice(offset - 1, offset + 1);
      const entries = index.get(pair);
      if (entries) entries.push({ value, offset });
      else index.set(pair, [{ value, offset }]);
    }
  }
  return index;
}

/** Finds the known values that begin before the edge and end after it. */
function findValuesAcross(text: string, edge: number, knownValues: KnownValueIndex): Span[] {
  const spans: Span[] = [];
  for (const { value, offset } of knownValues.get(text.slice(edge - 1, edge + 1)) ?? []) {
    const start = edge - offset;
    if (start >= 0 && text.startsWith(value, start)) {
      spans.push({ start, end: start + value.length });
    }
  }
  return spans;
}
