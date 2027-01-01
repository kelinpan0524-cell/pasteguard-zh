import { type Config, getConfig, getConfigRevision } from "../config";
import { getIrreversibleRedactions, type PlaceholderContext } from "../masking/context";
import {
  collectToolDescriptionIrreversibleRedactions,
  sanitizeOutboundToolDescriptions,
} from "../masking/tools-sanitizer";
import type { RequestExtractor } from "../masking/types";
import {
  DEFAULT_CACHE_MAX_ENTRIES,
  DEFAULT_CACHE_TTL_SECONDS,
  getPIIDetector,
  type PIIDetector,
} from "../pii/detect";
import { detectPII, maskPII, type PIIDetectResult } from "../pii/request";
import {
  processSecretsRequest,
  type SecretsProcessResult,
  secretPlaceholders,
} from "../secrets/request";

export type PrivacyPipelineConfig = Pick<Config, "mode" | "secrets_detection"> & {
  masking?: Config["masking"];
  pii_detection?: Pick<Config["pii_detection"], "enabled">;
};

export type PrivacyPipelineDetector = Pick<PIIDetector, "analyzeRequest" | "detectPII"> &
  Partial<Pick<PIIDetector, "detectPIIMany">>;

export interface PrivacyPipelineOptions {
  strictAllPrices?: boolean;
  /** Optional detector instance override (defaults to singleton `getPIIDetector()`). */
  detector?: PrivacyPipelineDetector;
}

export interface PrivacyPipelineResult<TRequest> {
  requestAfterSecrets: TRequest;
  request: TRequest;
  secretsResult: SecretsProcessResult<TRequest>;
  piiResult?: PIIDetectResult;
  piiMaskingContext?: PlaceholderContext;
}

export class PrivacyPipelineDetectionError extends Error {
  constructor(
    message: string,
    public readonly request: unknown,
    public readonly secretsResult: SecretsProcessResult<unknown>,
    options?: { cause?: unknown },
  ) {
    super(message);
    this.name = "PrivacyPipelineDetectionError";
    this.cause = options?.cause;
  }
}

function getFallbackConfig(): Config | undefined {
  try {
    return getConfig();
  } catch {
    return undefined;
  }
}

export async function processPrivacyPipeline<TRequest, TResponse>(
  request: TRequest,
  config: PrivacyPipelineConfig,
  extractor: RequestExtractor<TRequest, TResponse>,
  options?: PrivacyPipelineOptions,
): Promise<PrivacyPipelineResult<TRequest>> {
  const requestRevision = getConfigRevision();
  const fallbackConfig = getFallbackConfig();
  let secretsResult = processSecretsRequest(request, config.secrets_detection, extractor);
  let workingRequest = secretsResult.masked ? secretsResult.request : request;
  const requestAfterSecrets = workingRequest;

  if (secretsResult.blocked) {
    return { requestAfterSecrets, request: workingRequest, secretsResult };
  }

  let piiResult: PIIDetectResult;
  try {
    if (options?.detector) {
      const detection = await options.detector.analyzeRequest(
        workingRequest,
        extractor,
        secretPlaceholders(secretsResult),
        { strictAllPrices: options.strictAllPrices },
      );
      piiResult = { detection, hasPII: detection.hasPII };
    } else {
      piiResult = await detectPII(workingRequest, extractor, secretPlaceholders(secretsResult), {
        strictAllPrices: options?.strictAllPrices,
      });
    }
  } catch (error) {
    throw new PrivacyPipelineDetectionError(
      "PII detection service unavailable",
      workingRequest,
      secretsResult,
      { cause: error },
    );
  }

  let piiMaskingContext: PlaceholderContext | undefined;
  const maskToolDescriptions = config.masking?.mask_tool_descriptions ?? true;
  const rawTools =
    maskToolDescriptions &&
    workingRequest &&
    typeof workingRequest === "object" &&
    Array.isArray((workingRequest as Record<string, unknown>).tools)
      ? ((workingRequest as Record<string, unknown>).tools as unknown[])
      : [];
  const secretsIrreversible =
    config.masking?.secrets_irreversible ?? fallbackConfig?.masking.secrets_irreversible ?? true;
  const secretsMaskOptions = secretsIrreversible ? { irreversibleAll: true } : undefined;
  const existingIrreversibleRedactions = getIrreversibleRedactions([secretsResult.maskingContext]);
  if (
    rawTools.length > 0 &&
    config.secrets_detection.enabled &&
    config.secrets_detection.action === "mask"
  ) {
    for (const [original, placeholder] of collectToolDescriptionIrreversibleRedactions(
      rawTools,
      config.secrets_detection,
      secretsMaskOptions,
      requestRevision,
    )) {
      if (!existingIrreversibleRedactions.has(original)) {
        existingIrreversibleRedactions.set(original, placeholder);
      }
    }
  }

  if (config.mode === "mask") {
    const masked = maskPII(
      workingRequest,
      piiResult.detection,
      extractor,
      undefined,
      existingIrreversibleRedactions.size > 0 ? { existingIrreversibleRedactions } : undefined,
    );
    workingRequest = masked.request;
    piiMaskingContext = masked.maskingContext;
  }

  // Protocol-aware description-only tool inspection & sanitization (preserves names/enums/keys).
  // Runs in BOTH `mask` mode (masks descriptions into shared piiMaskingContext) and `route` mode
  // (detects PII/secrets in tool descriptions so sensitive tools route locally instead of leaking to cloud).
  let finalRequestAfterSecrets = requestAfterSecrets;
  if (rawTools.length > 0) {
    const fallback = fallbackConfig;
    const allowlist = config.masking?.allowlist ?? fallback?.masking.allowlist ?? [];
    const denylist = config.masking?.denylist ?? fallback?.masking.denylist ?? [];
    const piiEnabled = config.pii_detection?.enabled ?? fallback?.pii_detection.enabled ?? true;
    const detector = options?.detector ?? getPIIDetector();
    const detectToolPII = piiEnabled
      ? (text: string) => {
          const stale = getConfigRevision() !== requestRevision;
          if (options?.strictAllPrices === undefined && !stale) {
            return detector.detectPII(text);
          }
          return detector.detectPII(text, {
            ...(options?.strictAllPrices !== undefined
              ? { strictAllPrices: options.strictAllPrices }
              : {}),
            ...(stale ? { cache: false } : {}),
          });
        }
      : undefined;
    const rawDetectPIIMany =
      piiEnabled && typeof detector.detectPIIMany === "function"
        ? detector.detectPIIMany.bind(detector)
        : undefined;
    const detectToolPIIMany = rawDetectPIIMany
      ? (texts: readonly string[]) => {
          const stale = getConfigRevision() !== requestRevision;
          if (options?.strictAllPrices === undefined && !stale) {
            return rawDetectPIIMany(texts);
          }
          return rawDetectPIIMany(texts, {
            ...(options?.strictAllPrices !== undefined
              ? { strictAllPrices: options.strictAllPrices }
              : {}),
            ...(stale ? { cache: false } : {}),
          });
        }
      : undefined;
    const piiCacheMaxEntries =
      fallback?.pii_detection.cache_max_entries ?? DEFAULT_CACHE_MAX_ENTRIES;
    const piiCacheTtlSeconds =
      fallback?.pii_detection.cache_ttl_seconds ?? DEFAULT_CACHE_TTL_SECONDS;
    const cleanCacheEnabled = piiCacheMaxEntries > 0 && piiCacheTtlSeconds > 0;
    const revisionUnchanged = getConfigRevision() === requestRevision;
    // Scope clean-description cache only when backed by the real detector, unchanged config
    // revision since request start, and enabled PII cache limits.
    const cleanCacheScopeKey =
      revisionUnchanged && cleanCacheEnabled && detectToolPIIMany && fallback && config === fallback
        ? JSON.stringify([
            "clean-desc-v2",
            requestRevision,
            piiEnabled,
            fallback.pii_detection.detector_url,
            fallback.pii_detection.phone_regions,
            fallback.pii_detection.entities,
            fallback.pii_detection.score_threshold,
            Boolean(options?.strictAllPrices),
            config.secrets_detection.enabled,
            config.secrets_detection.action,
            config.secrets_detection.max_scan_chars,
            config.secrets_detection.entities,
          ])
        : undefined;
    const cleanCacheTtlMs = piiCacheTtlSeconds * 1000;

    try {
      const sanitized = await sanitizeOutboundToolDescriptions(
        workingRequest as Record<string, unknown>,
        {
          allowlist,
          denylist,
          secretsConfig: config.secrets_detection,
          piiContext: piiMaskingContext,
          secretsContext: secretsResult.maskingContext,
          secretsMaskOptions,
          piiMaskOptions:
            existingIrreversibleRedactions.size > 0
              ? { existingIrreversibleRedactions }
              : undefined,
          detectPII: detectToolPII,
          detectPIIMany: detectToolPIIMany,
          cleanCacheScopeKey,
          cleanCacheTtlMs,
          expectedRevision: requestRevision,
        },
      );

      if (sanitized.secretTypes.length > 0) {
        if (config.secrets_detection.action === "block") {
          const blockedTypes = [
            ...(secretsResult.blockedTypes ?? []),
            ...sanitized.secretTypes.filter((t) => !(secretsResult.blockedTypes ?? []).includes(t)),
          ];
          secretsResult = {
            ...secretsResult,
            blocked: true,
            blockedTypes,
            blockedReason: `Secrets detected: ${blockedTypes.join(", ")}`,
            masked: false,
          };
          return {
            requestAfterSecrets: finalRequestAfterSecrets,
            request: workingRequest,
            secretsResult,
          };
        }

        const existingMatches = secretsResult.detection?.matches ?? [];
        const existingTypes = new Set(existingMatches.map((m) => m.type));
        const extraMatches = sanitized.secretTypes
          .filter((type) => !existingTypes.has(type))
          .map((type) => ({ type, count: 1 }));
        const shouldMaskSecrets = config.secrets_detection.action === "mask";
        secretsResult = {
          ...secretsResult,
          masked: secretsResult.masked || shouldMaskSecrets,
          maskingContext: shouldMaskSecrets
            ? sanitized.secretsContext
            : secretsResult.maskingContext,
          detection: secretsResult.detection
            ? {
                ...secretsResult.detection,
                detected: true,
                matches: [...existingMatches, ...extraMatches],
              }
            : {
                detected: true,
                matches: extraMatches,
              },
        };
      }

      if (sanitized.piiEntities.length > 0) {
        const allEntities = [...piiResult.detection.allEntities, ...sanitized.piiEntities];
        piiResult = {
          hasPII: true,
          detection: {
            ...piiResult.detection,
            hasPII: true,
            allEntities,
          },
        };
      }

      if (config.mode === "mask") {
        workingRequest = sanitized.request as TRequest;
        piiMaskingContext = sanitized.piiContext;
      } else if (sanitized.piiEntities.length === 0) {
        // Route mode with no PII in tools: keep secret/profile-path sanitization on cloud-bound request
        if (config.secrets_detection.action === "mask" || sanitized.secretTypes.length === 0) {
          finalRequestAfterSecrets = sanitized.request as TRequest;
          workingRequest = sanitized.request as TRequest;
        }
      } else if (sanitized.secretTypes.length > 0 && config.secrets_detection.action === "mask") {
        // Route mode with PII in tools + mask-action secrets: keep PII clear for local LLM, mask tool secrets
        const secretsOnlyTools = await sanitizeOutboundToolDescriptions(
          finalRequestAfterSecrets as Record<string, unknown>,
          {
            allowlist: [],
            denylist: [],
            secretsConfig: config.secrets_detection,
            secretsContext: secretsResult.maskingContext,
            expectedRevision: requestRevision,
          },
        );
        finalRequestAfterSecrets = secretsOnlyTools.request as TRequest;
      }
    } catch (error) {
      throw new PrivacyPipelineDetectionError(
        "PII detection service unavailable",
        workingRequest,
        secretsResult,
        { cause: error },
      );
    }
  }

  return {
    requestAfterSecrets: finalRequestAfterSecrets,
    request: workingRequest,
    secretsResult,
    piiResult,
    piiMaskingContext,
  };
}
