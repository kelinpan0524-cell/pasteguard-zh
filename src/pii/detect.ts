import { getConfig } from "../config";
import { HEALTH_CHECK_TIMEOUT_MS } from "../constants/timeouts";
import type { RequestExtractor } from "../masking/types";
import {
  filterAllowlistedEntities,
  findDenylistedEntities,
  findLocalProfilePathEntities,
  mergeDenylistEntities,
  type PIIEntity,
  subtractPlaceholderOverlaps,
  subtractProtectedSpans,
} from "./filters";

export {
  filterAllowlistedEntities,
  filterExactAllowlistedEntities,
  findDenylistedEntities,
  findLocalProfilePathEntities,
  LOCAL_PROFILE_PATH_ENTITY_TYPE,
  mergeDenylistEntities,
  type PIIEntity,
  subtractPlaceholderOverlaps,
  subtractProtectedSpans,
} from "./filters";

interface AnalyzeRequest {
  text: string;
  phone_regions?: string[];
  entities?: string[];
  score_threshold?: number;
  strict_all_prices?: boolean;
}

export interface DetectPIIOptions {
  strictAllPrices?: boolean;
}

export interface PIIDetectionResult {
  hasPII: boolean;
  spanEntities: PIIEntity[][];
  allEntities: PIIEntity[];
  scanTimeMs: number;
}

export class PIIDetector {
  async detectPII(text: string, options?: DetectPIIOptions): Promise<PIIEntity[]> {
    const piiConfig = getConfig().pii_detection;
    const detectorUrl = piiConfig.detector_url;
    const detectorTimeoutMs = piiConfig.detector_timeout * 1000;
    const analyzeEndpoint = `${detectorUrl}/analyze`;

    const request: AnalyzeRequest = {
      text,
      phone_regions: piiConfig.phone_regions,
      entities: piiConfig.entities,
      score_threshold: piiConfig.score_threshold,
      ...(options?.strictAllPrices !== undefined
        ? { strict_all_prices: Boolean(options.strictAllPrices) }
        : {}),
    };

    try {
      const response = await fetch(analyzeEndpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify(request),
        signal: detectorTimeoutMs > 0 ? AbortSignal.timeout(detectorTimeoutMs) : undefined,
      });

      if (!response.ok) {
        const errorText = await response.text();
        throw new Error(
          `Detector API error: ${response.status} ${response.statusText} - ${errorText}`,
        );
      }

      return (await response.json()) as PIIEntity[];
    } catch (error) {
      if (error instanceof Error) {
        if (error.message.includes("fetch")) {
          throw new Error(
            `Failed to connect to the PII detector at ${detectorUrl}: ${error.message}`,
          );
        }
        throw error;
      }
      throw new Error(`Unknown error during PII detection: ${error}`);
    }
  }

  /**
   * Analyzes a request for PII using an extractor
   */
  async analyzeRequest<TRequest, TResponse>(
    request: TRequest,
    extractor: RequestExtractor<TRequest, TResponse>,
    knownPlaceholders: readonly string[] = [],
    options?: DetectPIIOptions,
  ): Promise<PIIDetectionResult> {
    const startTime = Date.now();
    const config = getConfig();
    const spans = extractor.extractTexts(request);
    const hasProfilePath = spans.some((span) => span.text.includes("/.hermes/profiles/"));

    if (!config.pii_detection.enabled && config.masking.denylist.length === 0 && !hasProfilePath) {
      return {
        hasPII: false,
        spanEntities: [],
        allEntities: [],
        scanTimeMs: 0,
      };
    }

    // Detect PII for each span independently
    const scanRoles = new Set(config.pii_detection.scan_roles);
    const allowlist = config.masking.allowlist;
    const denylist = config.masking.denylist;

    const spanEntities: PIIEntity[][] = [];
    for (const span of spans) {
      if (!span.text) {
        spanEntities.push([]);
        continue;
      }

      if (!span.role || !scanRoles.has(span.role)) {
        spanEntities.push([]);
        continue;
      }

      const profilePathEntities = findLocalProfilePathEntities(span.text, knownPlaceholders);
      const denylistedEntities = subtractProtectedSpans(
        findDenylistedEntities(span.text, denylist, knownPlaceholders, allowlist),
        profilePathEntities,
      );
      const detectedEntities = config.pii_detection.enabled
        ? await this.detectPII(span.text, options)
        : [];
      const filteredEntities = filterAllowlistedEntities(span.text, detectedEntities, allowlist);
      const uncoveredEntities = subtractProtectedSpans(
        subtractPlaceholderOverlaps(span.text, filteredEntities, knownPlaceholders),
        profilePathEntities,
      );
      const merged = mergeDenylistEntities(uncoveredEntities, denylistedEntities);
      spanEntities.push(mergeDenylistEntities(merged, profilePathEntities));
    }

    const allEntities = spanEntities.flat();

    return {
      hasPII: allEntities.length > 0,
      spanEntities,
      allEntities,
      scanTimeMs: Date.now() - startTime,
    };
  }

  async healthCheck(): Promise<boolean> {
    try {
      const detectorUrl = getConfig().pii_detection.detector_url;
      const response = await fetch(`${detectorUrl}/health`, {
        method: "GET",
        signal: AbortSignal.timeout(HEALTH_CHECK_TIMEOUT_MS),
      });
      return response.ok;
    } catch {
      return false;
    }
  }

  /**
   * Wait for the detector to be ready (for docker-compose startup order)
   */
  async waitForReady(maxRetries = 30, delayMs = 1000): Promise<boolean> {
    for (let i = 1; i <= maxRetries; i++) {
      if (await this.healthCheck()) {
        return true;
      }
      if (i < maxRetries) {
        // Show initial message, then every 5 attempts
        if (i === 1) {
          process.stdout.write("[STARTUP] Waiting for the detector");
        } else if (i % 5 === 0) {
          process.stdout.write(".");
        }
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      }
    }
    process.stdout.write("\n");
    return false;
  }
}

let detectorInstance: PIIDetector | null = null;

export function getPIIDetector(): PIIDetector {
  if (!detectorInstance) {
    detectorInstance = new PIIDetector();
  }
  return detectorInstance;
}
