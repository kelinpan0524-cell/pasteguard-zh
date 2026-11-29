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

    // Protocol-aware description-only tool sanitization (preserves names/enums/keys)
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
        workingRequest = sanitized.request as TRequest;
        piiMaskingContext = sanitized.piiContext;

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

        if (sanitized.secretTypes.length > 0) {
          const existingMatches = secretsResult.detection?.matches ?? [];
          const existingTypes = new Set(existingMatches.map((m) => m.type));
          const extraMatches = sanitized.secretTypes
            .filter((type) => !existingTypes.has(type))
            .map((type) => ({ type, count: 1 }));
          secretsResult = {
            ...secretsResult,
            masked: true,
            maskingContext: sanitized.secretsContext,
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
      } catch (error) {
        throw new PrivacyPipelineDetectionError(
          "PII detection service unavailable",
          workingRequest,
          secretsResult,
          { cause: error },
        );
      }
    }
  }

  return {
    requestAfterSecrets,
    request: workingRequest,
    secretsResult,
    piiResult,
    piiMaskingContext,
  };
}
