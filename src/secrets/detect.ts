import { createHmac, randomBytes } from "node:crypto";
import { getConfigRevision, type SecretsDetectionConfig } from "../config";
import type { RequestExtractor, TextSpan } from "../masking/types";
import { patternDetectors } from "./patterns";
import type {
  MessageSecretsResult,
  SecretLocation,
  SecretsDetectionResult,
  SecretsMatch,
} from "./patterns/types";

export type {
  MessageSecretsResult,
  SecretLocation,
} from "./patterns/types";

export const MAX_SECRETS_CACHE_ENTRIES = 4096;
export const MAX_SECRETS_CACHE_BYTES = 4 * 1024 * 1024;
export const MAX_SECRETS_LOCATIONS_PER_ENTRY = 4096;
export const SECRETS_CACHE_TTL_MS = 600_000;

interface SecretsCacheEntry {
  matches: SecretsMatch[];
  locations?: SecretLocation[];
  expiresAt: number;
  bytes: number;
}

// Ephemeral per-process 256-bit HMAC key for keying pure-offset secrets cache entries.
const EPHEMERAL_SECRETS_CACHE_KEY = randomBytes(32);
const KNOWN_SECRET_TYPES: readonly string[] = patternDetectors.flatMap((d) => d.patterns);

// Pure-offset, zero-raw-text LRU cache keyed solely by HMAC-SHA256 digest of
// (schemaVersion, configRevision, enabledTypeBits, textToScan.length, textToScan).
const secretsCache = new Map<string, SecretsCacheEntry>();
let secretsCacheBytes = 0;
let lastSecretsConfigRevision = getConfigRevision();

export function clearSecretsDetectionCache(): void {
  secretsCache.clear();
  secretsCacheBytes = 0;
}

function syncSecretsConfigRevision(): number {
  const rev = getConfigRevision();
  if (rev !== lastSecretsConfigRevision) {
    lastSecretsConfigRevision = rev;
    clearSecretsDetectionCache();
  }
  return rev;
}

function cloneMatches(matches: readonly SecretsMatch[]): SecretsMatch[] {
  return matches.map((m) => ({ type: m.type, count: m.count }));
}

function cloneLocations(locations: readonly SecretLocation[]): SecretLocation[] {
  return locations.map((l) => ({ start: l.start, end: l.end, type: l.type }));
}

function isValidSecretLocation(value: unknown): value is SecretLocation {
  if (typeof value !== "object" || value === null) return false;
  const loc = value as Record<string, unknown>;
  return (
    typeof loc.start === "number" &&
    Number.isFinite(loc.start) &&
    typeof loc.end === "number" &&
    Number.isFinite(loc.end) &&
    typeof loc.type === "string"
  );
}

function isValidSecretsMatch(value: unknown): value is SecretsMatch {
  if (typeof value !== "object" || value === null) return false;
  const m = value as Record<string, unknown>;
  return typeof m.type === "string" && typeof m.count === "number" && Number.isFinite(m.count);
}

function estimateSecretsEntryBytes(
  key: string,
  matches: readonly SecretsMatch[],
  locations?: readonly SecretLocation[],
): number {
  return key.length * 2 + 64 + matches.length * 48 + (locations?.length ?? 0) * 64;
}

function deleteSecretsCacheEntry(key: string): void {
  const existing = secretsCache.get(key);
  if (!existing) return;
  secretsCache.delete(key);
  secretsCacheBytes = Math.max(0, secretsCacheBytes - existing.bytes);
}

function readSecretsCache(key: string): SecretsDetectionResult | undefined {
  try {
    const entry = secretsCache.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= Date.now()) {
      deleteSecretsCacheEntry(key);
      return undefined;
    }
    if (
      !Array.isArray(entry.matches) ||
      !entry.matches.every(isValidSecretsMatch) ||
      (entry.locations !== undefined &&
        (!Array.isArray(entry.locations) || !entry.locations.every(isValidSecretLocation)))
    ) {
      deleteSecretsCacheEntry(key);
      return undefined;
    }
    // Refresh LRU order
    secretsCache.delete(key);
    secretsCache.set(key, entry);
    return {
      detected: entry.matches.length > 0,
      matches: cloneMatches(entry.matches),
      locations: entry.locations ? cloneLocations(entry.locations) : undefined,
    };
  } catch {
    deleteSecretsCacheEntry(key);
    return undefined;
  }
}

function writeSecretsCache(
  key: string,
  matches: readonly SecretsMatch[],
  locations: readonly SecretLocation[] | undefined,
  requestRevision: number,
): void {
  syncSecretsConfigRevision();
  if (getConfigRevision() !== requestRevision) return;
  if (locations && locations.length > MAX_SECRETS_LOCATIONS_PER_ENTRY) return;

  const sanitizedMatches = cloneMatches(matches);
  const sanitizedLocations =
    locations && locations.length > 0 ? cloneLocations(locations) : undefined;
  const bytes = estimateSecretsEntryBytes(key, sanitizedMatches, sanitizedLocations);
  if (bytes > MAX_SECRETS_CACHE_BYTES) return;

  deleteSecretsCacheEntry(key);
  while (
    secretsCache.size >= MAX_SECRETS_CACHE_ENTRIES ||
    secretsCacheBytes + bytes > MAX_SECRETS_CACHE_BYTES
  ) {
    const oldest = secretsCache.keys().next().value;
    if (oldest === undefined) break;
    deleteSecretsCacheEntry(oldest);
  }
  secretsCache.set(key, {
    matches: sanitizedMatches,
    locations: sanitizedLocations,
    expiresAt: Date.now() + SECRETS_CACHE_TTL_MS,
    bytes,
  });
  secretsCacheBytes += bytes;
}

function buildEnabledTypeBits(enabledTypes: ReadonlySet<string>): string {
  let bits = "";
  for (let i = 0; i < KNOWN_SECRET_TYPES.length; i++) {
    bits += enabledTypes.has(KNOWN_SECRET_TYPES[i]) ? "1" : "0";
  }
  return bits;
}

function buildSecretsConfigHeader(revision: number, enabledTypes: ReadonlySet<string>): string {
  return `secrets-raw-v1\0${revision}\0${buildEnabledTypeBits(enabledTypes)}`;
}

function buildSecretsCacheKey(header: string, textToScan: string): string {
  // Hash raw UTF-16LE code units so unpaired surrogates never collide with U+FFFD.
  return createHmac("sha256", EPHEMERAL_SECRETS_CACHE_KEY)
    .update(header)
    .update(`\0${textToScan.length}\0`)
    .update(Buffer.from(textToScan, "utf16le"))
    .digest("hex");
}

function runRawSecretsScan(
  textToScan: string,
  enabledTypes: Set<string>,
): { matches: SecretsMatch[]; locations?: SecretLocation[] } {
  const allMatches: SecretsMatch[] = [];
  const allLocations: SecretLocation[] = [];

  for (const detector of patternDetectors) {
    const hasEnabledPattern = detector.patterns.some((p) => enabledTypes.has(p));
    if (!hasEnabledPattern) continue;

    const result = detector.detect(textToScan, enabledTypes);
    allMatches.push(...result.matches);
    if (result.locations) {
      allLocations.push(...result.locations);
    }
  }

  // Sort locations by start position (descending) for safe replacement
  allLocations.sort((a, b) => b.start - a.start);

  return {
    matches: allMatches,
    locations: allLocations.length > 0 ? allLocations : undefined,
  };
}

export function getSecretsCacheStats(): {
  entries: number;
  bytes: number;
  maxEntries: number;
  maxBytes: number;
} {
  syncSecretsConfigRevision();
  return {
    entries: secretsCache.size,
    bytes: secretsCacheBytes,
    maxEntries: MAX_SECRETS_CACHE_ENTRIES,
    maxBytes: MAX_SECRETS_CACHE_BYTES,
  };
}

/** @internal Test-only inspection helper to verify zero raw sensitive text is stored in cache. */
export function getSecretsCacheSnapshotForTest(): {
  keys: string[];
  values: Array<{ matches: SecretsMatch[]; locations?: SecretLocation[] }>;
} {
  const keys: string[] = [];
  const values: Array<{ matches: SecretsMatch[]; locations?: SecretLocation[] }> = [];
  for (const [key, entry] of secretsCache) {
    keys.push(key);
    // Shallow-copy the stored objects directly (without re-projecting fields) so tests
    // independently verify the underlying cache stores ONLY whitelisted keys.
    values.push({
      matches: entry.matches.map((m) => ({ ...m })),
      locations: entry.locations ? entry.locations.map((l) => ({ ...l })) : undefined,
    });
  }
  return { keys, values };
}

export interface DetectSecretsOptions {
  cache?: boolean;
  expectedRevision?: number;
}

// Scans private keys, API keys, tokens, env secrets, and connection strings.
// Respects max_scan_chars to cap regex work on large prompts.
export function detectSecrets(
  text: string,
  config: SecretsDetectionConfig,
  options?: DetectSecretsOptions,
): SecretsDetectionResult {
  if (!config.enabled || !text) {
    return { detected: false, matches: [] };
  }

  const currentRevision = syncSecretsConfigRevision();
  const enabledTypes = new Set(config.entities);
  if (enabledTypes.size === 0) {
    return { detected: false, matches: [] };
  }

  const textToScan = config.max_scan_chars > 0 ? text.slice(0, config.max_scan_chars) : text;
  const useCache =
    options?.cache !== false &&
    (options?.expectedRevision === undefined || options.expectedRevision === currentRevision);

  if (!useCache) {
    const scanned = runRawSecretsScan(textToScan, enabledTypes);
    return {
      detected: scanned.matches.length > 0,
      matches: cloneMatches(scanned.matches),
      locations: scanned.locations ? cloneLocations(scanned.locations) : undefined,
    };
  }

  const header = buildSecretsConfigHeader(currentRevision, enabledTypes);
  const key = buildSecretsCacheKey(header, textToScan);
  const cached = readSecretsCache(key);
  if (cached !== undefined) {
    return cached;
  }

  const scanned = runRawSecretsScan(textToScan, enabledTypes);
  writeSecretsCache(
    key,
    scanned.matches,
    scanned.locations,
    options?.expectedRevision ?? currentRevision,
  );

  return {
    detected: scanned.matches.length > 0,
    matches: cloneMatches(scanned.matches),
    locations: scanned.locations ? cloneLocations(scanned.locations) : undefined,
  };
}

export function detectSecretsInRequest<TRequest, TResponse>(
  request: TRequest,
  config: SecretsDetectionConfig,
  extractor: RequestExtractor<TRequest, TResponse>,
): MessageSecretsResult {
  const spans = extractor.extractTexts(request);
  return detectSecretsInSpans(spans, config);
}

export function detectSecretsInSpans(
  spans: TextSpan[],
  config: SecretsDetectionConfig,
): MessageSecretsResult {
  if (!config.enabled) {
    return {
      detected: false,
      matches: [],
      spanLocations: spans.map(() => []),
    };
  }

  const revision = syncSecretsConfigRevision();
  const scanRoles = new Set(config.scan_roles);
  const enabledTypes = new Set(config.entities);
  const header = buildSecretsConfigHeader(revision, enabledTypes);

  const matchCounts = new Map<string, number>();
  const spanLocations: SecretLocation[][] = spans.map((span) => {
    if (!span.role || !scanRoles.has(span.role) || !span.text || enabledTypes.size === 0) {
      return [];
    }
    const textToScan =
      config.max_scan_chars > 0 ? span.text.slice(0, config.max_scan_chars) : span.text;
    const key = buildSecretsCacheKey(header, textToScan);
    let result = readSecretsCache(key);
    if (result === undefined) {
      const scanned = runRawSecretsScan(textToScan, enabledTypes);
      writeSecretsCache(key, scanned.matches, scanned.locations, revision);
      result = {
        detected: scanned.matches.length > 0,
        matches: cloneMatches(scanned.matches),
        locations: scanned.locations ? cloneLocations(scanned.locations) : undefined,
      };
    }
    for (const match of result.matches) {
      matchCounts.set(match.type, (matchCounts.get(match.type) || 0) + match.count);
    }
    return result.locations || [];
  });

  // Build matches array
  const allMatches: SecretsMatch[] = [];
  for (const [type, count] of matchCounts) {
    allMatches.push({ type: type as SecretLocation["type"], count });
  }

  const hasLocations = spanLocations.some((locs) => locs.length > 0);

  return {
    detected: hasLocations,
    matches: allMatches,
    spanLocations,
  };
}
