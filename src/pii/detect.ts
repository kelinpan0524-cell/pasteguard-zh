import { createHash } from "node:crypto";
import { type Config, getConfig, getConfigRevision } from "../config";
import { HEALTH_CHECK_TIMEOUT_MS } from "../constants/timeouts";
import type { RequestExtractor } from "../masking/types";
import {
  filterAllowlistedEntities,
  findDenylistedEntities,
  findLocalProfilePathEntities,
  isStrictCommercialEntity,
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

interface AnalyzeBatchRequest {
  texts: string[];
  phone_regions?: string[];
  entities?: string[];
  score_threshold?: number;
  strict_all_prices?: boolean;
}

export interface DetectPIIOptions {
  strictAllPrices?: boolean;
  cache?: boolean;
}

export interface PIIDetectionResult {
  hasPII: boolean;
  spanEntities: PIIEntity[][];
  allEntities: PIIEntity[];
  scanTimeMs: number;
}

interface CacheEntry {
  entities: PIIEntity[];
  expiresAt: number;
}

type PIIDetectionConfig = Config["pii_detection"];

export const MAX_BATCH_CHARS = 32_000;
export const DEFAULT_CACHE_MAX_ENTRIES = 2048;
export const DEFAULT_CACHE_TTL_SECONDS = 600;
export const DEFAULT_BATCH_SIZE = 32;
// Upper bound accepted by AbortSignal.timeout() (32-bit signed integer ms).
const MAX_ABORT_TIMEOUT_MS = 2_147_483_647;

class BatchEndpointUnsupportedError extends Error {
  constructor(status: number) {
    super(`Detector batch endpoint unsupported (HTTP ${status})`);
    this.name = "BatchEndpointUnsupportedError";
  }
}

function cloneEntities(entities: readonly PIIEntity[]): PIIEntity[] {
  return entities.map((e) => ({ ...e }));
}

function isValidEntity(value: unknown): value is PIIEntity {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.entity_type === "string" &&
    typeof candidate.start === "number" &&
    Number.isFinite(candidate.start) &&
    typeof candidate.end === "number" &&
    Number.isFinite(candidate.end) &&
    typeof candidate.score === "number" &&
    Number.isFinite(candidate.score)
  );
}

function isValidEntityList(value: unknown): value is PIIEntity[] {
  return Array.isArray(value) && value.every(isValidEntity);
}

function buildCacheKey(
  text: string,
  piiConfig: PIIDetectionConfig,
  options?: DetectPIIOptions,
): string {
  const strictKey =
    options?.strictAllPrices === undefined ? null : Boolean(options.strictAllPrices);
  const header = JSON.stringify([
    piiConfig.detector_url,
    piiConfig.phone_regions,
    piiConfig.entities,
    piiConfig.score_threshold,
    strictKey,
    text.length,
  ]);
  // Store only a SHA-256 digest as the cache key so raw user text is never retained in memory.
  return createHash("sha256").update(header).update("\0").update(text).digest("hex");
}

function chunkTextsForBatch<T extends { text: string }>(
  items: readonly T[],
  batchSize: number,
  maxChars: number = MAX_BATCH_CHARS,
): T[][] {
  const chunks: T[][] = [];
  let current: T[] = [];
  let currentChars = 0;

  for (const item of items) {
    const len = item.text.length;
    if (current.length > 0 && (current.length >= batchSize || currentChars + len > maxChars)) {
      chunks.push(current);
      current = [];
      currentChars = 0;
    }
    current.push(item);
    currentChars += len;
    if (current.length >= batchSize || currentChars >= maxChars) {
      chunks.push(current);
      current = [];
      currentChars = 0;
    }
  }

  if (current.length > 0) {
    chunks.push(current);
  }

  return chunks;
}

export class PIIDetector {
  private readonly cache = new Map<string, CacheEntry>();
  private readonly batchUnsupportedUrls = new Set<string>();
  private lastConfigRevision = getConfigRevision();

  clearCache(): void {
    this.cache.clear();
    this.batchUnsupportedUrls.clear();
  }

  private syncConfigRevision(): void {
    const rev = getConfigRevision();
    if (rev !== this.lastConfigRevision) {
      this.lastConfigRevision = rev;
      this.clearCache();
    }
  }

  private readCache(key: string, piiConfig: PIIDetectionConfig): PIIEntity[] | undefined {
    const maxEntries = piiConfig.cache_max_entries ?? DEFAULT_CACHE_MAX_ENTRIES;
    const ttlSeconds = piiConfig.cache_ttl_seconds ?? DEFAULT_CACHE_TTL_SECONDS;
    if (maxEntries <= 0 || ttlSeconds <= 0) {
      if (this.cache.size > 0) {
        this.cache.clear();
      }
      return undefined;
    }
    const entry = this.cache.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= Date.now()) {
      this.cache.delete(key);
      return undefined;
    }
    // Refresh LRU recency by reinserting at the tail of the Map.
    this.cache.delete(key);
    this.cache.set(key, entry);
    return cloneEntities(entry.entities);
  }

  private markBatchUnsupported(detectorUrl: string, requestRevision: number): void {
    this.syncConfigRevision();
    if (getConfigRevision() !== requestRevision) {
      return;
    }
    this.batchUnsupportedUrls.add(detectorUrl);
  }

  private writeCache(
    key: string,
    entities: PIIEntity[],
    piiConfig: PIIDetectionConfig,
    requestRevision: number,
  ): void {
    this.syncConfigRevision();
    // Never let an in-flight response from a previous config revision overwrite newer cache entries.
    if (getConfigRevision() !== requestRevision) return;

    const maxEntries = piiConfig.cache_max_entries ?? DEFAULT_CACHE_MAX_ENTRIES;
    const ttlSeconds = piiConfig.cache_ttl_seconds ?? DEFAULT_CACHE_TTL_SECONDS;
    if (maxEntries <= 0 || ttlSeconds <= 0) return;

    if (this.cache.has(key)) {
      this.cache.delete(key);
    }
    while (this.cache.size >= maxEntries) {
      const oldestKey = this.cache.keys().next().value;
      if (oldestKey === undefined) break;
      this.cache.delete(oldestKey);
    }
    this.cache.set(key, {
      entities: cloneEntities(entities),
      expiresAt: Date.now() + ttlSeconds * 1000,
    });
  }

  private async fetchSingleAnalyze(
    text: string,
    piiConfig: PIIDetectionConfig,
    options?: DetectPIIOptions,
  ): Promise<PIIEntity[]> {
    const detectorUrl = piiConfig.detector_url;
    const detectorTimeoutMs = piiConfig.detector_timeout * 1000;
    const analyzeEndpoint = `${detectorUrl}/analyze`;

    const request: AnalyzeRequest = {
      // The detector fails on half of an emoji; U+FFFD has the same length, so offsets still fit.
      text: text.toWellFormed(),
      phone_regions: piiConfig.phone_regions,
      entities: piiConfig.entities,
      score_threshold: piiConfig.score_threshold,
      ...(options?.strictAllPrices !== undefined
        ? { strict_all_prices: Boolean(options.strictAllPrices) }
        : {}),
    };

    try {
      const response = await fetch(analyzeEndpoint, {
        redirect: "error",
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

      const parsed: unknown = await response.json();
      if (!isValidEntityList(parsed)) {
        throw new Error("Detector API error: invalid /analyze response format");
      }
      return parsed;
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

  private async fetchBatchAnalyze(
    texts: string[],
    piiConfig: PIIDetectionConfig,
    options?: DetectPIIOptions,
  ): Promise<PIIEntity[][]> {
    const detectorUrl = piiConfig.detector_url;
    const singleTimeoutMs = piiConfig.detector_timeout * 1000;
    // Scale the batch timeout by batch length so serial processing of N texts keeps the same
    // per-text budget as sequential single /analyze calls, while still failing closed on timeout.
    const batchTimeoutMs =
      singleTimeoutMs > 0
        ? Math.min(singleTimeoutMs * Math.max(1, texts.length), MAX_ABORT_TIMEOUT_MS)
        : 0;
    const batchEndpoint = `${detectorUrl}/analyze/batch`;

    const request: AnalyzeBatchRequest = {
      // Replace unpaired UTF-16 surrogates with equal-length U+FFFD so offsets remain aligned.
      texts: texts.map((text) => text.toWellFormed()),
      phone_regions: piiConfig.phone_regions,
      entities: piiConfig.entities,
      score_threshold: piiConfig.score_threshold,
      ...(options?.strictAllPrices !== undefined
        ? { strict_all_prices: Boolean(options.strictAllPrices) }
        : {}),
    };

    try {
      const response = await fetch(batchEndpoint, {
        redirect: "error",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify(request),
        signal: batchTimeoutMs > 0 ? AbortSignal.timeout(batchTimeoutMs) : undefined,
      });

      if (response.status === 404 || response.status === 405) {
        throw new BatchEndpointUnsupportedError(response.status);
      }

      if (!response.ok) {
        const errorText = await response.text();
        throw new Error(
          `Detector API error: ${response.status} ${response.statusText} - ${errorText}`,
        );
      }

      const parsed: unknown = await response.json();
      if (
        !Array.isArray(parsed) ||
        parsed.length !== texts.length ||
        !parsed.every(isValidEntityList)
      ) {
        throw new Error("Detector API error: invalid /analyze/batch response format");
      }
      return parsed;
    } catch (error) {
      if (error instanceof BatchEndpointUnsupportedError) {
        throw error;
      }
      if (error instanceof Error) {
        if (error.message.includes("fetch")) {
          throw new Error(
            `Failed to connect to the PII detector at ${detectorUrl}: ${error.message}`,
          );
        }
        throw error;
      }
      throw new Error(`Unknown error during PII batch detection: ${error}`);
    }
  }

  async detectPII(text: string, options?: DetectPIIOptions): Promise<PIIEntity[]> {
    this.syncConfigRevision();
    const requestRevision = getConfigRevision();
    const piiConfig = getConfig().pii_detection;
    if (options?.cache === false) return this.fetchSingleAnalyze(text, piiConfig, options);
    const key = buildCacheKey(text, piiConfig, options);
    const cached = this.readCache(key, piiConfig);
    if (cached !== undefined) {
      return cached;
    }

    const detected = await this.fetchSingleAnalyze(text, piiConfig, options);
    this.writeCache(key, detected, piiConfig, requestRevision);
    return cloneEntities(detected);
  }

  /**
   * Resolves PII entities for many texts at once using the shared LRU cache and
   * `/analyze/batch` chunking, avoiding N sequential HTTP round-trips (e.g. tool descriptions).
   */
  async detectPIIMany(
    texts: readonly string[],
    options?: DetectPIIOptions,
  ): Promise<Map<string, PIIEntity[]>> {
    this.syncConfigRevision();
    const requestRevision = getConfigRevision();
    const piiConfig = getConfig().pii_detection;
    const resolved = new Map<string, PIIEntity[]>();
    if (texts.length === 0) return resolved;

    if (options?.cache === false) {
      const unique = [...new Set(texts.filter(Boolean))];
      for (const text of unique) {
        resolved.set(text, await this.fetchSingleAnalyze(text, piiConfig, options));
      }
      return resolved;
    }

    const textToKey = new Map<string, string>();
    const misses: Array<{ text: string; key: string }> = [];
    const queuedKeys = new Set<string>();

    for (const text of texts) {
      if (!text || textToKey.has(text)) continue;
      const key = buildCacheKey(text, piiConfig, options);
      textToKey.set(text, key);
      const cached = this.readCache(key, piiConfig);
      if (cached !== undefined) {
        resolved.set(text, cached);
      } else if (!queuedKeys.has(key)) {
        queuedKeys.add(key);
        misses.push({ text, key });
      }
    }

    if (misses.length > 0) {
      const fetched = await this.detectManyUnique(misses, piiConfig, requestRevision, options);
      for (const [text, key] of textToKey) {
        if (resolved.has(text)) continue;
        const entities = fetched.get(key);
        if (entities !== undefined) {
          resolved.set(text, cloneEntities(entities));
        }
      }
    }

    return resolved;
  }

  private async detectManyUnique(
    misses: ReadonlyArray<{ text: string; key: string }>,
    piiConfig: PIIDetectionConfig,
    requestRevision: number,
    options?: DetectPIIOptions,
  ): Promise<Map<string, PIIEntity[]>> {
    const resolved = new Map<string, PIIEntity[]>();
    if (misses.length === 0) return resolved;

    const detectorUrl = piiConfig.detector_url;
    const batchSize = piiConfig.batch_size ?? DEFAULT_BATCH_SIZE;
    const hasCustomDetectPII = this.detectPII !== PIIDetector.prototype.detectPII;
    let useBatch =
      !hasCustomDetectPII &&
      misses.length > 1 &&
      batchSize > 1 &&
      !this.batchUnsupportedUrls.has(detectorUrl);

    const scanOne = async (item: { text: string; key: string }) => {
      if (getConfigRevision() !== requestRevision) {
        return this.fetchSingleAnalyze(item.text, piiConfig, options);
      }
      return this.detectPII(item.text, options);
    };
    if (!useBatch) {
      for (const item of misses) {
        const entities = await scanOne(item);
        resolved.set(item.key, entities);
      }
      return resolved;
    }

    const chunks = chunkTextsForBatch(misses, batchSize, MAX_BATCH_CHARS);
    for (const chunk of chunks) {
      if (!useBatch || chunk.length === 1) {
        for (const item of chunk) {
          const entities = await scanOne(item);
          resolved.set(item.key, entities);
        }
        continue;
      }

      try {
        const batchEntities = await this.fetchBatchAnalyze(
          chunk.map((item) => item.text),
          piiConfig,
          options,
        );
        for (let i = 0; i < chunk.length; i++) {
          const item = chunk[i];
          const entities = batchEntities[i] ?? [];
          this.writeCache(item.key, entities, piiConfig, requestRevision);
          resolved.set(item.key, entities);
        }
      } catch (error) {
        if (error instanceof BatchEndpointUnsupportedError) {
          this.markBatchUnsupported(detectorUrl, requestRevision);
          useBatch = false;
          for (const item of chunk) {
            const entities = await scanOne(item);
            resolved.set(item.key, entities);
          }
          continue;
        }
        throw error;
      }
    }

    return resolved;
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
    this.syncConfigRevision();
    const requestRevision = getConfigRevision();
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

    const piiConfig = config.pii_detection;
    const scanRoles = new Set(piiConfig.scan_roles);
    // The denylist is a literal/regex pass and far cheaper than the detector, so it can
    // cover roles the detector skips. Unset or empty follows pii_detection.scan_roles.
    const denylistRoles = new Set(
      config.masking.denylist_scan_roles?.length
        ? config.masking.denylist_scan_roles
        : piiConfig.scan_roles,
    );
    const allowlist = config.masking.allowlist;
    const denylist = config.masking.denylist;

    // Resolve detector outputs per unique scannable text using cache + sequential batching.
    const spanKeys: Array<string | null> = new Array(spans.length).fill(null);
    const detectedByKey = new Map<string, PIIEntity[]>();
    const misses: Array<{ text: string; key: string }> = [];
    const queuedMissKeys = new Set<string>();

    if (piiConfig.enabled) {
      for (let i = 0; i < spans.length; i++) {
        const span = spans[i];
        if (
          !span.text ||
          (!options?.strictAllPrices && (!span.role || !scanRoles.has(span.role)))
        ) {
          continue;
        }
        if (options?.strictAllPrices && (!span.role || !scanRoles.has(span.role))) {
          const host = new URL(piiConfig.detector_url).hostname;
          if (!["localhost", "127.0.0.1", "[::1]"].includes(host)) {
            throw new Error("Strict scanning of excluded roles requires a local detector");
          }
        }
        const key = buildCacheKey(span.text, piiConfig, options);
        spanKeys[i] = key;

        if (detectedByKey.has(key) || queuedMissKeys.has(key)) continue;
        const cached = this.readCache(key, piiConfig);
        if (cached !== undefined) {
          detectedByKey.set(key, cached);
        } else {
          queuedMissKeys.add(key);
          misses.push({ text: span.text, key });
        }
      }

      if (misses.length > 0) {
        const fetched = await this.detectManyUnique(misses, piiConfig, requestRevision, options);
        for (const [key, entities] of fetched) {
          detectedByKey.set(key, entities);
        }
      }
    }

    const spanEntities: PIIEntity[][] = [];
    for (let i = 0; i < spans.length; i++) {
      const span = spans[i];
      if (!span.text) {
        spanEntities.push([]);
        continue;
      }

      const inScanRoles = Boolean(span.role && scanRoles.has(span.role));
      const inDenylistRoles = Boolean(span.role && denylistRoles.has(span.role));

      if (!inScanRoles) {
        const key = spanKeys[i];
        const strictEntities = key
          ? (detectedByKey.get(key) ?? []).filter(isStrictCommercialEntity)
          : [];
        const nonScannedStrict = subtractPlaceholderOverlaps(
          span.text,
          strictEntities,
          knownPlaceholders,
        );
        const denylistedEntities = inDenylistRoles
          ? findDenylistedEntities(span.text, denylist, knownPlaceholders, allowlist)
          : [];
        spanEntities.push(mergeDenylistEntities(nonScannedStrict, denylistedEntities));
        continue;
      }

      const profilePathEntities = findLocalProfilePathEntities(span.text, knownPlaceholders);
      const denylistedEntities = inDenylistRoles
        ? subtractProtectedSpans(
            findDenylistedEntities(span.text, denylist, knownPlaceholders, allowlist),
            profilePathEntities,
          )
        : [];
      const spanKey = spanKeys[i];
      const rawDetected = spanKey ? (detectedByKey.get(spanKey) ?? []) : [];
      const detectedEntities = cloneEntities(rawDetected);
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
