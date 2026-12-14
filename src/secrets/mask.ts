/**
 * Secrets masking
 */

import { getConfig } from "../config";
import { resolveOverlaps } from "../masking/conflict-resolver";
import { incrementAndGenerate, type MaskReplaceOptions } from "../masking/context";
import { generateSecretPlaceholder } from "../masking/placeholders";
import { createMaskingContext, maskSpans, type PlaceholderContext } from "../masking/service";
import type { RequestExtractor, TextSpan } from "../masking/types";
import type { MessageSecretsResult, SecretLocation } from "./detect";

export {
  createMaskingContext as createSecretsMaskingContext,
  type PlaceholderContext,
} from "../masking/service";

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

function defaultSecretsReplaceOptions(): MaskReplaceOptions | undefined {
  try {
    const irreversible = getConfig().masking.secrets_irreversible ?? true;
    return irreversible ? { irreversibleAll: true } : undefined;
  } catch {
    return { irreversibleAll: true };
  }
}

function generatePlaceholder(secretType: string, context: PlaceholderContext): string {
  return incrementAndGenerate(secretType, context, generateSecretPlaceholder);
}

export function maskSecrets(
  text: string,
  locations: SecretLocation[],
  context?: PlaceholderContext,
  options?: MaskReplaceOptions,
): MaskResult {
  const spans: TextSpan[] = [{ text, path: "text", messageIndex: 0, partIndex: 0 }];
  const perSpanData = [locations];

  const result = maskSpans(
    spans,
    perSpanData,
    (loc) => loc.type,
    generatePlaceholder,
    resolveOverlaps,
    context,
    options ?? defaultSecretsReplaceOptions(),
  );

  return {
    masked: result.maskedSpans[0]?.maskedText ?? text,
    context: result.context,
    usedPlaceholders: result.usedPlaceholders,
  };
}

export interface MaskRequestResult<TRequest> {
  masked: TRequest;
  context: PlaceholderContext;
}

export function maskRequest<TRequest, TResponse>(
  request: TRequest,
  detection: MessageSecretsResult,
  extractor: RequestExtractor<TRequest, TResponse>,
  options?: MaskReplaceOptions,
): MaskRequestResult<TRequest> {
  const context = createMaskingContext();

  if (!detection.spanLocations) {
    return { masked: request, context };
  }

  const spans = extractor.extractTexts(request);

  const { maskedSpans } = maskSpans(
    spans,
    detection.spanLocations,
    (loc) => loc.type,
    generatePlaceholder,
    resolveOverlaps,
    context,
    options ?? defaultSecretsReplaceOptions(),
  );

  const changedSpans = maskedSpans.filter((_, i) => {
    const locations = detection.spanLocations![i] || [];
    return locations.length > 0;
  });

  const masked = extractor.applyMasked(request, changedSpans);

  return { masked, context };
}
