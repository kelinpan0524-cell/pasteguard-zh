import { createHash } from "node:crypto";
import { type Config, getConfig, getConfigRevision } from "../config";
import { HEALTH_CHECK_TIMEOUT_MS } from "../constants/timeouts";
import type { RequestExtractor } from "../masking/types";
import {
  computeUtf16TextHash,
  filterAllowlistedEntities,
  findDenylistedEntitiesWithTextHash,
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
  bytes: number;
}

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (error: unknown) => void;
  settled: boolean;
}

interface InFlightEntry {
  promise: Promise<PIIEntity[]>;
  waiters: number;
}

type PIIDetectionConfig = Config["pii_detection"];

export const MAX_BATCH_CHARS = 32_000;
export const DEFAULT_CACHE_MAX_ENTRIES = 2048;
export const DEFAULT_CACHE_TTL_SECONDS = 600;
export const DEFAULT_CACHE_MAX_BYTES = 16 * 1024 * 1024;
export const MAX_CACHE_ENTITIES_PER_ENTRY = 4096;
export const DEFAULT_BATCH_SIZE = 32;
// Upper bound accepted by AbortSignal.timeout() (32-bit signed integer ms).
const MAX_ABORT_TIMEOUT_MS = 2_147_483_647;

class BatchEndpointUnsupportedError extends Error {
  constructor(status: number) {
    super(`Detector batch endpoint unsupported (HTTP ${status})`);
    this.name = "BatchEndpointUnsupportedError";
  }
}

function createDeferred<T>(): Deferred<T> {
  let resolveFn!: (value: T) => void;
  let rejectFn!: (error: unknown) => void;
  const promise = new Promise<T>((resolve, reject) => {
    resolveFn = resolve;
    rejectFn = reject;
  });
  // Prevent unhandled rejection noise when no secondary waiter attached to an in-flight entry;
  // callers awaiting `deferred.promise` still observe the original rejection.
  promise.catch(() => {});
  const deferred: Deferred<T> = {
    promise,
    settled: false,
    resolve(value: T) {
      if (deferred.settled) return;
      deferred.settled = true;
      resolveFn(value);
    },
    reject(error: unknown) {
      if (deferred.settled) return;
      deferred.settled = true;
      rejectFn(error);
    },
  };
  return deferred;
}

/**
 * Strictly project ONLY non-raw-text offset fields so raw detector text/explanations
 * or extra object references can NEVER enter the cache or leak across requests.
 */
function cloneEntities(entities: readonly PIIEntity[]): PIIEntity[] {
  return entities.map((e) => ({
    entity_type: e.entity_type,
    start: e.start,
    end: e.end,
    score: e.score,
  }));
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

function awaitWithTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  if (!(timeoutMs > 0)) {
    return promise;
  }
  const boundedMs = Math.min(timeoutMs, MAX_ABORT_TIMEOUT_MS);
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new DOMException("The operation was aborted due to timeout", "TimeoutError"));
    }, boundedMs);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

function estimateCacheEntryBytes(key: string, entities: readonly PIIEntity[]): number {
  let bytes = key.length * 2 + 64;
  for (let i = 0; i < entities.length; i++) {
    bytes += 96 + entities[i].entity_type.length * 2;
  }
  return bytes;
}

function computeTextHash(text: string): string {
  return computeUtf16TextHash(text);
}

function buildCacheKeyFromTextHash(
  textHash: string,
  textLength: number,
  piiConfig: PIIDetectionConfig,
  requestRevision: number,
  options?: DetectPIIOptions,
): string {
  const strictKey =
    options?.strictAllPrices === undefined ? null : Boolean(options.strictAllPrices);
  const header = JSON.stringify([
    "pii-raw-v2",
    requestRevision,
    piiConfig.detector_url,
    piiConfig.phone_regions,
    piiConfig.entities,
    piiConfig.score_threshold,
    strictKey,
    textLength,
  ]);
  // Store only a SHA-256 digest as the cache key so raw user text is never retained in memory.
  return createHash("sha256").update(header).update("\0").update(textHash).digest("hex");
}

function buildCacheKey(
  text: string,
  piiConfig: PIIDetectionConfig,
  requestRevision: number,
  options?: DetectPIIOptions,
): string {
  return buildCacheKeyFromTextHash(
    computeTextHash(text),
    text.length,
    piiConfig,
    requestRevision,
    options,
  );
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
  private readonly inFlight = new Map<string, InFlightEntry>();
  private readonly batchUnsupportedUrls = new Set<string>();
  private cacheBytes = 0;
  private lastConfigRevision = getConfigRevision();

  clearCache(): void {
    this.cache.clear();
    this.cacheBytes = 0;
    this.inFlight.clear();
    this.batchUnsupportedUrls.clear();
  }

  getCacheStats(): {
    entries: number;
    bytes: number;
    maxEntries: number;
    maxBytes: number;
    inFlight: number;
  } {
    this.syncConfigRevision();
    const piiConfig = getConfig().pii_detection;
    return {
      entries: this.cache.size,
      bytes: this.cacheBytes,
      maxEntries: piiConfig.cache_max_entries ?? DEFAULT_CACHE_MAX_ENTRIES,
      maxBytes: DEFAULT_CACHE_MAX_BYTES,
      inFlight: this.inFlight.size,
    };
  }

  /** @internal Test-only inspection helper to verify zero raw sensitive text is stored in cache. */
  getCacheSnapshotForTest(): {
    keys: string[];
    values: PIIEntity[][];
  } {
    const keys: string[] = [];
    const values: PIIEntity[][] = [];
    for (const [key, entry] of this.cache) {
      keys.push(key);
      // Shallow-copy the stored objects directly (without re-projecting fields) so tests
      // independently verify the underlying cache stores ONLY whitelisted offset keys.
      values.push(entry.entities.map((e) => ({ ...e })));
    }
    return { keys, values };
  }

  private isCacheEnabled(piiConfig: PIIDetectionConfig, options?: DetectPIIOptions): boolean {
    if (options?.cache === false) return false;
    const maxEntries = piiConfig.cache_max_entries ?? DEFAULT_CACHE_MAX_ENTRIES;
    const ttlSeconds = piiConfig.cache_ttl_seconds ?? DEFAULT_CACHE_TTL_SECONDS;
    return maxEntries > 0 && ttlSeconds > 0;
  }

  private deleteCacheEntry(key: string): void {
    const existing = this.cache.get(key);
    if (!existing) return;
    this.cache.delete(key);
    this.cacheBytes = Math.max(0, this.cacheBytes - existing.bytes);
  }

  private syncConfigRevision(): void {
    const rev = getConfigRevision();
    if (rev !== this.lastConfigRevision) {
      this.lastConfigRevision = rev;
      this.clearCache();
    }
  }

  private readCache(
    key: string,
    piiConfig: PIIDetectionConfig,
    options?: DetectPIIOptions,
  ): PIIEntity[] | undefined {
    if (options?.cache === false) return undefined;
    const maxEntries = piiConfig.cache_max_entries ?? DEFAULT_CACHE_MAX_ENTRIES;
    const ttlSeconds = piiConfig.cache_ttl_seconds ?? DEFAULT_CACHE_TTL_SECONDS;
    if (maxEntries <= 0 || ttlSeconds <= 0) {
      if (this.cache.size > 0) {
        this.cache.clear();
        this.cacheBytes = 0;
      }
      return undefined;
    }
    try {
      const entry = this.cache.get(key);
      if (!entry) return undefined;
      if (entry.expiresAt <= Date.now()) {
        this.deleteCacheEntry(key);
        return undefined;
      }
      if (!isValidEntityList(entry.entities)) {
        this.deleteCacheEntry(key);
        return undefined;
      }
      // Refresh LRU recency by reinserting at the tail of the Map.
      this.cache.delete(key);
      this.cache.set(key, entry);
      return cloneEntities(entry.entities);
    } catch {
      this.deleteCacheEntry(key);
      return undefined;
    }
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
    options?: DetectPIIOptions,
  ): void {
    this.syncConfigRevision();
    if (options?.cache === false) return;
    // Never let an in-flight response from a previous config revision overwrite newer cache entries.
    if (getConfigRevision() !== requestRevision) return;

    const maxEntries = piiConfig.cache_max_entries ?? DEFAULT_CACHE_MAX_ENTRIES;
    const ttlSeconds = piiConfig.cache_ttl_seconds ?? DEFAULT_CACHE_TTL_SECONDS;
    if (maxEntries <= 0 || ttlSeconds <= 0) return;
    if (entities.length > MAX_CACHE_ENTITIES_PER_ENTRY) return;

    const sanitized = cloneEntities(entities);
    const bytes = estimateCacheEntryBytes(key, sanitized);
    if (bytes > DEFAULT_CACHE_MAX_BYTES) return;

    this.deleteCacheEntry(key);
    while (this.cache.size >= maxEntries || this.cacheBytes + bytes > DEFAULT_CACHE_MAX_BYTES) {
      const oldestKey = this.cache.keys().next().value;
      if (oldestKey === undefined) break;
      this.deleteCacheEntry(oldestKey);
    }
    this.cache.set(key, {
      entities: sanitized,
      expiresAt: Date.now() + ttlSeconds * 1000,
      bytes,
    });
    this.cacheBytes += bytes;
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
      return cloneEntities(parsed);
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
      return parsed.map(cloneEntities);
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

  private async awaitInFlight(entry: InFlightEntry, timeoutMs: number): Promise<PIIEntity[]> {
    entry.waiters += 1;
    try {
      return cloneEntities(await awaitWithTimeout(entry.promise, timeoutMs));
    } finally {
      entry.waiters = Math.max(0, entry.waiters - 1);
    }
  }

  async detectPII(text: string, options?: DetectPIIOptions): Promise<PIIEntity[]> {
    this.syncConfigRevision();
    const requestRevision = getConfigRevision();
    const piiConfig = getConfig().pii_detection;
    if (options?.cache === false) return this.fetchSingleAnalyze(text, piiConfig, options);

    const key = buildCacheKey(text, piiConfig, requestRevision, options);
    const cached = this.readCache(key, piiConfig, options);
    if (cached !== undefined) {
      return cached;
    }

    const canCoalesce = this.isCacheEnabled(piiConfig, options);
    if (canCoalesce) {
      const existing = this.inFlight.get(key);
      if (existing) {
        return this.awaitInFlight(existing, piiConfig.detector_timeout * 1000);
      }
    }

    const pending = (async () => {
      const detected = await this.fetchSingleAnalyze(text, piiConfig, options);
      this.writeCache(key, detected, piiConfig, requestRevision, options);
      return detected;
    })();
    const inFlightEntry: InFlightEntry = { promise: pending, waiters: 0 };

    if (canCoalesce) {
      pending.catch(() => {});
      this.inFlight.set(key, inFlightEntry);
    }

    try {
      return cloneEntities(await pending);
    } finally {
      if (canCoalesce && this.inFlight.get(key) === inFlightEntry) {
        this.inFlight.delete(key);
      }
    }
  }

  /**
   * Resolves PII entities for many texts at once using the shared LRU cache,
   * revision-scoped in-flight coalescing, and `/analyze/batch` chunking.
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

    const hasCustomDetectPII = this.detectPII !== PIIDetector.prototype.detectPII;
    const canCoalesce = !hasCustomDetectPII && this.isCacheEnabled(piiConfig, options);

    const textToKey = new Map<string, string>();
    const misses: Array<{ text: string; key: string }> = [];
    const queuedKeys = new Set<string>();
    const awaitedInFlight = new Map<string, InFlightEntry>();

    for (const text of texts) {
      if (!text || textToKey.has(text)) continue;
      const key = buildCacheKey(text, piiConfig, requestRevision, options);
      textToKey.set(text, key);
      const cached = this.readCache(key, piiConfig, options);
      if (cached !== undefined) {
        resolved.set(text, cached);
      } else if (canCoalesce && this.inFlight.has(key)) {
        const pending = this.inFlight.get(key);
        if (pending) awaitedInFlight.set(key, pending);
      } else if (!queuedKeys.has(key)) {
        queuedKeys.add(key);
        misses.push({ text, key });
      }
    }

    if (misses.length > 0 || awaitedInFlight.size > 0) {
      const fetchedByKey = new Map<string, PIIEntity[]>();
      const tasks: Promise<void>[] = [];
      const singleTimeoutMs = piiConfig.detector_timeout * 1000;
      const waitTimeoutMs =
        singleTimeoutMs > 0
          ? Math.min(
              singleTimeoutMs * Math.max(1, misses.length + awaitedInFlight.size),
              MAX_ABORT_TIMEOUT_MS,
            )
          : 0;

      if (misses.length > 0) {
        tasks.push(
          this.detectManyUnique(misses, piiConfig, requestRevision, options).then((fetched) => {
            for (const [key, entities] of fetched) {
              fetchedByKey.set(key, entities);
            }
          }),
        );
      }

      if (awaitedInFlight.size > 0) {
        tasks.push(
          Promise.all(
            [...awaitedInFlight.entries()].map(async ([key, entry]) => {
              fetchedByKey.set(key, await this.awaitInFlight(entry, waitTimeoutMs));
            }),
          ).then(() => {}),
        );
      }

      await Promise.all(tasks);

      for (const [text, key] of textToKey) {
        if (resolved.has(text)) continue;
        const entities = fetchedByKey.get(key);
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
    const singleTimeoutMs = piiConfig.detector_timeout * 1000;
    const hasCustomDetectPII = this.detectPII !== PIIDetector.prototype.detectPII;
    const cacheEnabled = this.isCacheEnabled(piiConfig, options);
    const canCoalesce = !hasCustomDetectPII && cacheEnabled;

    let useBatch =
      !hasCustomDetectPII &&
      misses.length > 1 &&
      batchSize > 1 &&
      !this.batchUnsupportedUrls.has(detectorUrl);

    const scanOneDirect = async (item: { text: string; key: string }): Promise<PIIEntity[]> => {
      if (hasCustomDetectPII) {
        if (getConfigRevision() !== requestRevision) {
          return this.fetchSingleAnalyze(item.text, piiConfig, options);
        }
        return this.detectPII(item.text, options);
      }
      const entities = await this.fetchSingleAnalyze(item.text, piiConfig, options);
      this.writeCache(item.key, entities, piiConfig, requestRevision, options);
      return entities;
    };

    // Register singleflight ONLY for the item actively being fetched so an error on item i
    // never rejects an independent concurrent waiter for a later unstarted item j.
    const resolveSingleItem = async (item: { text: string; key: string }): Promise<void> => {
      if (resolved.has(item.key)) return;
      if (!hasCustomDetectPII && cacheEnabled) {
        const cached = this.readCache(item.key, piiConfig, options);
        if (cached !== undefined) {
          resolved.set(item.key, cached);
          return;
        }
      }
      if (canCoalesce) {
        const existing = this.inFlight.get(item.key);
        if (existing) {
          resolved.set(item.key, await this.awaitInFlight(existing, singleTimeoutMs));
          return;
        }
      }
      const deferred = canCoalesce ? createDeferred<PIIEntity[]>() : undefined;
      const entry = deferred ? { promise: deferred.promise, waiters: 0 } : undefined;
      if (entry) {
        this.inFlight.set(item.key, entry);
      }
      try {
        const entities = await scanOneDirect(item);
        const sanitized = cloneEntities(entities);
        resolved.set(item.key, sanitized);
        deferred?.resolve(sanitized);
      } catch (error) {
        deferred?.reject(error);
        throw error;
      } finally {
        if (entry && this.inFlight.get(item.key) === entry) {
          this.inFlight.delete(item.key);
        }
      }
    };

    if (!useBatch) {
      for (const item of misses) {
        await resolveSingleItem(item);
      }
      return resolved;
    }

    const chunks = chunkTextsForBatch(misses, batchSize, MAX_BATCH_CHARS);
    for (const chunk of chunks) {
      if (!useBatch || chunk.length === 1) {
        for (const item of chunk) {
          await resolveSingleItem(item);
        }
        continue;
      }

      const toDispatch: Array<{ text: string; key: string }> = [];
      const chunkAwaited = new Map<string, InFlightEntry>();
      for (const item of chunk) {
        if (resolved.has(item.key)) continue;
        if (cacheEnabled) {
          const cached = this.readCache(item.key, piiConfig, options);
          if (cached !== undefined) {
            resolved.set(item.key, cached);
            continue;
          }
        }
        if (canCoalesce) {
          const existing = this.inFlight.get(item.key);
          if (existing) {
            chunkAwaited.set(item.key, existing);
            continue;
          }
        }
        toDispatch.push(item);
      }

      const chunkTasks: Promise<void>[] = [];
      if (toDispatch.length === 1) {
        chunkTasks.push(resolveSingleItem(toDispatch[0]));
      } else if (toDispatch.length > 1) {
        chunkTasks.push(
          (async () => {
            // Register singleflight strictly for THIS dispatched batch chunk.
            const chunkRecords = new Map<
              string,
              { deferred: Deferred<PIIEntity[]>; entry: InFlightEntry }
            >();
            if (canCoalesce) {
              for (const item of toDispatch) {
                if (!this.inFlight.has(item.key)) {
                  const deferred = createDeferred<PIIEntity[]>();
                  const entry: InFlightEntry = { promise: deferred.promise, waiters: 0 };
                  this.inFlight.set(item.key, entry);
                  chunkRecords.set(item.key, { deferred, entry });
                }
              }
            }
            const clearChunkInFlight = () => {
              for (const [key, rec] of chunkRecords) {
                if (this.inFlight.get(key) === rec.entry) {
                  this.inFlight.delete(key);
                }
              }
            };
            const settleChunkKey = (key: string, entities: PIIEntity[]) => {
              const sanitized = cloneEntities(entities);
              resolved.set(key, sanitized);
              chunkRecords.get(key)?.deferred.resolve(sanitized);
            };
            try {
              try {
                const batchEntities = await this.fetchBatchAnalyze(
                  toDispatch.map((item) => item.text),
                  piiConfig,
                  options,
                );
                for (let i = 0; i < toDispatch.length; i++) {
                  const item = toDispatch[i];
                  const entities = batchEntities[i] ?? [];
                  this.writeCache(item.key, entities, piiConfig, requestRevision, options);
                  settleChunkKey(item.key, entities);
                }
              } catch (error) {
                if (error instanceof BatchEndpointUnsupportedError) {
                  this.markBatchUnsupported(detectorUrl, requestRevision);
                  useBatch = false;
                  // Unregister whole-chunk in-flight entries immediately so concurrent callers
                  // arriving during sequential fallback run independently per item.
                  clearChunkInFlight();
                  let firstError: unknown;
                  let hasFirstError = false;
                  for (const item of toDispatch) {
                    const rec = chunkRecords.get(item.key);
                    if (hasFirstError && (!rec || rec.entry.waiters === 0)) {
                      continue;
                    }
                    try {
                      await resolveSingleItem(item);
                      rec?.deferred.resolve(resolved.get(item.key) ?? []);
                    } catch (itemError) {
                      rec?.deferred.reject(itemError);
                      if (!hasFirstError) {
                        hasFirstError = true;
                        firstError = itemError;
                      }
                    }
                  }
                  if (hasFirstError) {
                    throw firstError;
                  }
                } else {
                  throw error;
                }
              }
            } catch (error) {
              for (const { deferred } of chunkRecords.values()) {
                if (!deferred.settled) {
                  deferred.reject(error);
                }
              }
              throw error;
            } finally {
              clearChunkInFlight();
            }
          })(),
        );
      }

      if (chunkAwaited.size > 0) {
        const chunkWaitTimeoutMs =
          singleTimeoutMs > 0
            ? Math.min(singleTimeoutMs * Math.max(1, chunk.length), MAX_ABORT_TIMEOUT_MS)
            : 0;
        chunkTasks.push(
          Promise.all(
            [...chunkAwaited.entries()].map(async ([key, entry]) => {
              resolved.set(key, await this.awaitInFlight(entry, chunkWaitTimeoutMs));
            }),
          ).then(() => {}),
        );
      }

      await Promise.all(chunkTasks);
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

    // Precompute per-span UTF-16LE SHA-256 once so both detector cache and raw denylist cache reuse it.
    const spanTextHashes: Array<string | undefined> = new Array(spans.length).fill(undefined);
    const spanKeys: Array<string | null> = new Array(spans.length).fill(null);
    const detectedByKey = new Map<string, PIIEntity[]>();
    const misses: Array<{ text: string; key: string }> = [];
    const queuedMissKeys = new Set<string>();
    const awaitedInFlight = new Map<string, InFlightEntry>();

    const hasCustomDetectPII = this.detectPII !== PIIDetector.prototype.detectPII;
    const cacheEnabled = this.isCacheEnabled(piiConfig, options);
    const canCoalesce = !hasCustomDetectPII && cacheEnabled;
    const denylistCacheOptions = {
      cache: cacheEnabled,
      expectedRevision: requestRevision,
    };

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
        const textHash = computeTextHash(span.text);
        spanTextHashes[i] = textHash;
        const key = buildCacheKeyFromTextHash(
          textHash,
          span.text.length,
          piiConfig,
          requestRevision,
          options,
        );
        spanKeys[i] = key;

        if (detectedByKey.has(key) || queuedMissKeys.has(key) || awaitedInFlight.has(key)) continue;
        const cached = this.readCache(key, piiConfig, options);
        if (cached !== undefined) {
          detectedByKey.set(key, cached);
        } else if (canCoalesce && this.inFlight.has(key)) {
          const pending = this.inFlight.get(key);
          if (pending) awaitedInFlight.set(key, pending);
        } else {
          queuedMissKeys.add(key);
          misses.push({ text: span.text, key });
        }
      }

      if (misses.length > 0 || awaitedInFlight.size > 0) {
        const tasks: Promise<void>[] = [];
        const singleTimeoutMs = piiConfig.detector_timeout * 1000;
        const waitTimeoutMs =
          singleTimeoutMs > 0
            ? Math.min(
                singleTimeoutMs * Math.max(1, misses.length + awaitedInFlight.size),
                MAX_ABORT_TIMEOUT_MS,
              )
            : 0;
        if (misses.length > 0) {
          tasks.push(
            this.detectManyUnique(misses, piiConfig, requestRevision, options).then((fetched) => {
              for (const [key, entities] of fetched) {
                detectedByKey.set(key, entities);
              }
            }),
          );
        }
        if (awaitedInFlight.size > 0) {
          tasks.push(
            Promise.all(
              [...awaitedInFlight.entries()].map(async ([key, entry]) => {
                detectedByKey.set(key, await this.awaitInFlight(entry, waitTimeoutMs));
              }),
            ).then(() => {}),
          );
        }
        await Promise.all(tasks);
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
          ? findDenylistedEntitiesWithTextHash(
              span.text,
              denylist,
              knownPlaceholders,
              allowlist,
              spanTextHashes[i],
              denylistCacheOptions,
            )
          : [];
        spanEntities.push(mergeDenylistEntities(nonScannedStrict, denylistedEntities));
        continue;
      }

      const profilePathEntities = findLocalProfilePathEntities(span.text, knownPlaceholders);
      const denylistedEntities = inDenylistRoles
        ? subtractProtectedSpans(
            findDenylistedEntitiesWithTextHash(
              span.text,
              denylist,
              knownPlaceholders,
              allowlist,
              spanTextHashes[i],
              denylistCacheOptions,
            ),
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
