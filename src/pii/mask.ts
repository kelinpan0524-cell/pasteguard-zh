import { getConfig, isAllowedNonRestorableType } from "../config";
import { resolveConflicts } from "../masking/conflict-resolver";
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
    options ?? defaultMaskReplaceOptions(),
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
    options ?? defaultMaskReplaceOptions(),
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
  return maskSpans(
    spans,
    spanEntities,
    (e) => e.entity_type,
    generatePlaceholder,
    resolveConflicts,
    existingContext,
    options,
  );
}
