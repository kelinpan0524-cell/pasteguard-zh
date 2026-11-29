import { getConfig } from "../config";
import { HEALTH_CHECK_TIMEOUT_MS } from "../constants/timeouts";
import type { RequestExtractor } from "../masking/types";
import {
  filterAllowlistedEntities,
  findDenylistedEntities,
  mergeDenylistEntities,
  type PIIEntity,
  subtractPlaceholderOverlaps,
} from "./filters";

export {
  filterAllowlistedEntities,
  findDenylistedEntities,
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
  private detectorUrl: string;
  private detectorTimeoutMs: number;
  private scoreThreshold: number;
  private entityTypes: string[];
  private phoneRegions: string[];

  constructor() {
    const config = getConfig();
    this.detectorUrl = config.pii_detection.detector_url;
    this.detectorTimeoutMs = config.pii_detection.detector_timeout * 1000;
    this.scoreThreshold = config.pii_detection.score_threshold;
    this.entityTypes = config.pii_detection.entities;
    this.phoneRegions = config.pii_detection.phone_regions;
  }

  async detectPII(text: string, options?: DetectPIIOptions): Promise<PIIEntity[]> {
    const analyzeEndpoint = `${this.detectorUrl}/analyze`;

    const request: AnalyzeRequest = {
      text,
      phone_regions: this.phoneRegions,
      entities: this.entityTypes,
      score_threshold: this.scoreThreshold,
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
        signal:
          this.detectorTimeoutMs > 0 ? AbortSignal.timeout(this.detectorTimeoutMs) : undefined,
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
            `Failed to connect to the PII detector at ${this.detectorUrl}: ${error.message}`,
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

    if (!config.pii_detection.enabled && config.masking.denylist.length === 0) {
      return {
        hasPII: false,
        spanEntities: [],
        allEntities: [],
        scanTimeMs: 0,
      };
    }

    // Extract all text spans from request
    const spans = extractor.extractTexts(request);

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

      const denylistedEntities = findDenylistedEntities(span.text, denylist, knownPlaceholders);
      const detectedEntities = config.pii_detection.enabled
        ? await this.detectPII(span.text, options)
        : [];
      const uncoveredEntities = subtractPlaceholderOverlaps(
        span.text,
        detectedEntities,
        knownPlaceholders,
      );
      const filteredEntities = filterAllowlistedEntities(span.text, uncoveredEntities, allowlist);
      spanEntities.push(mergeDenylistEntities(filteredEntities, denylistedEntities));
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
      const response = await fetch(`${this.detectorUrl}/health`, {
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
