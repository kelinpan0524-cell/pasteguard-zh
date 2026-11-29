import { type Config, getConfig } from "../config";
import type { PlaceholderContext } from "../masking/context";
import { sanitizeOutboundToolDescriptions } from "../masking/tools-sanitizer";
import type { RequestExtractor } from "../masking/types";
import { getPIIDetector } from "../pii/detect";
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

export interface PrivacyPipelineOptions {
  strictAllPrices?: boolean;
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
  let secretsResult = processSecretsRequest(request, config.secrets_detection, extractor);
  let workingRequest = secretsResult.masked ? secretsResult.request : request;
  const requestAfterSecrets = workingRequest;

  if (secretsResult.blocked) {
    return { requestAfterSecrets, request: workingRequest, secretsResult };
  }

  let piiResult: PIIDetectResult;
  try {
    piiResult = await detectPII(workingRequest, extractor, secretPlaceholders(secretsResult), {
      strictAllPrices: options?.strictAllPrices,
    });
  } catch (error) {
    throw new PrivacyPipelineDetectionError(
      "PII detection service unavailable",
      workingRequest,
      secretsResult,
      { cause: error },
    );
  }

  let piiMaskingContext: PlaceholderContext | undefined;

  if (config.mode === "mask") {
    const masked = maskPII(workingRequest, piiResult.detection, extractor);
    workingRequest = masked.request;
    piiMaskingContext = masked.maskingContext;
  }

  // Protocol-aware description-only tool inspection & sanitization (preserves names/enums/keys).
  // Runs in BOTH `mask` mode (masks descriptions into shared piiMaskingContext) and `route` mode
  // (detects PII/secrets in tool descriptions so sensitive tools route locally instead of leaking to cloud).
  let finalRequestAfterSecrets = requestAfterSecrets;
  const maskToolDescriptions = config.masking?.mask_tool_descriptions ?? true;
  if (
    maskToolDescriptions &&
    workingRequest &&
    typeof workingRequest === "object" &&
    Array.isArray((workingRequest as Record<string, unknown>).tools) &&
    ((workingRequest as Record<string, unknown>).tools as unknown[]).length > 0
  ) {
    const fallback = getFallbackConfig();
    const allowlist = config.masking?.allowlist ?? fallback?.masking.allowlist ?? [];
    const denylist = config.masking?.denylist ?? fallback?.masking.denylist ?? [];
    const piiEnabled = config.pii_detection?.enabled ?? fallback?.pii_detection.enabled ?? true;
    const detector = getPIIDetector();
    const detectToolPII = piiEnabled
      ? (text: string) =>
          options?.strictAllPrices !== undefined
            ? detector.detectPII(text, { strictAllPrices: options.strictAllPrices })
            : detector.detectPII(text)
      : undefined;

    try {
      const sanitized = await sanitizeOutboundToolDescriptions(
        workingRequest as Record<string, unknown>,
        {
          allowlist,
          denylist,
          secretsConfig: config.secrets_detection,
          piiContext: piiMaskingContext,
          secretsContext: secretsResult.maskingContext,
          detectPII: detectToolPII,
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
