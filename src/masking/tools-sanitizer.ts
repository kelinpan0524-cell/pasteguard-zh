/**
 * Protocol-aware description-only sanitizer for outbound `tools` definitions.
 *
 * Walks ONLY protocol-defined tool description locations (`tool.description`,
 * `tool.function.description`, and JSON Schema `parameters`/`input_schema`
 * keywords: `description`, `properties.*`, object `additionalProperties`,
 * `items`, `prefixItems`, `anyOf`/`oneOf`/`allOf`, `$defs`/`definitions`).
 * Never descends into `enum`, `const`, `default`, or `examples`.
 *
 * Runs every description string through the regular secrets + PII/CN-enterprise
 * + allowlist/denylist masking pipeline sharing the request's `piiMaskingContext`:
 * - Secrets -> `[REDACTED_<TYPE>]` (irreversible, never in restore map)
 * - PII, CN enterprise entities, and denylist terms -> masked into the SAME
 *   `piiMaskingContext` (restorable on response)
 * - Exact registered tool names (`tools[].name` / `tools[].function.name`) are
 *   protected from false masking; arbitrary `snake_case` tokens in prose are NOT.
 */

import { createHash } from "node:crypto";
import {
  type AllowlistPattern,
  type DenylistPattern,
  getConfigRevision,
  type SecretsDetectionConfig,
} from "../config";
import {
  filterAllowlistedEntities,
  filterExactAllowlistedEntities,
  findDenylistedEntitiesWithTextHash,
  getAllowlistFingerprint,
  getDenylistFingerprint,
  mergeDenylistEntities,
  type PIIEntity,
  subtractPlaceholderOverlaps,
  subtractProtectedSpans,
} from "../pii/filters";
import { mask as maskPII } from "../pii/mask";
import { detectSecrets } from "../secrets/detect";
import { maskSecrets } from "../secrets/mask";
import type { SecretEntityType } from "../secrets/patterns/types";
import {
  createPlaceholderContext,
  getIrreversibleRedactions,
  type MaskReplaceOptions,
  type PlaceholderContext,
} from "./context";

const HERMES_PROFILE_PATH_RE =
  /(?:~|(?:\.\.)|(?:\/[A-Za-z0-9._-]+){1,16})?\/\.hermes\/profiles\/[A-Za-z0-9_-](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9_-])?(\/)?/g;

const MAX_SCHEMA_DEPTH = 64;
const MAX_CLEAN_TOOL_DESC_CACHE = 4096;
const MAX_CLEAN_TOOL_DESC_CACHE_BYTES = 1 * 1024 * 1024;
const DEFAULT_CLEAN_TOOL_DESC_TTL_MS = 600_000;
const CLEAN_DESC_ENTRY_BYTES = 192;

// Bounded LRU cache of unconditionally clean tool description SHA-256 digests:
// ONLY descriptions with zero profile paths, zero raw secrets, zero raw pre-allowlist PII hits,
// and zero raw pre-allowlist denylist hits (BEFORE allowlist, `knownPlaceholders`, and
// `protectedToolNames`) are cached. Any description with any raw hit NEVER enters this cache
// so allowlist, `protectedToolNames`, `knownPlaceholders`, `maskSecrets`, and `maskPII` are
// always recomputed per request with zero cross-request context pollution.
const cleanToolDescCache = new Map<string, number>();
let cleanToolDescCacheBytes = 0;
let lastCleanDescConfigRevision = getConfigRevision();

export function clearCleanToolDescriptionCache(): void {
  cleanToolDescCache.clear();
  cleanToolDescCacheBytes = 0;
}

function syncCleanDescConfigRevision(): number {
  const rev = getConfigRevision();
  if (rev !== lastCleanDescConfigRevision) {
    lastCleanDescConfigRevision = rev;
    clearCleanToolDescriptionCache();
  }
  return rev;
}

function deleteCleanDescCacheEntry(key: string): void {
  if (cleanToolDescCache.delete(key)) {
    cleanToolDescCacheBytes = Math.max(0, cleanToolDescCacheBytes - CLEAN_DESC_ENTRY_BYTES);
  }
}

function buildCleanDescCacheKey(scopeKey: string, text: string): string {
  // Hash raw UTF-16LE code units so unpaired surrogates never collide with U+FFFD.
  return createHash("sha256")
    .update("clean-tool-desc-v2\0")
    .update(scopeKey)
    .update(`\0${text.length}\0`)
    .update(Buffer.from(text, "utf16le"))
    .digest("hex");
}

function isCleanDescCached(key: string): boolean {
  try {
    const expiresAt = cleanToolDescCache.get(key);
    if (expiresAt === undefined) return false;
    if (typeof expiresAt !== "number" || !Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
      deleteCleanDescCacheEntry(key);
      return false;
    }
    cleanToolDescCache.delete(key);
    cleanToolDescCache.set(key, expiresAt);
    return true;
  } catch {
    deleteCleanDescCacheEntry(key);
    return false;
  }
}

function markCleanDescCached(key: string, ttlMs: number, requestRevision: number): void {
  syncCleanDescConfigRevision();
  if (getConfigRevision() !== requestRevision) return;
  if (ttlMs <= 0) return;

  deleteCleanDescCacheEntry(key);
  while (
    cleanToolDescCache.size >= MAX_CLEAN_TOOL_DESC_CACHE ||
    cleanToolDescCacheBytes + CLEAN_DESC_ENTRY_BYTES > MAX_CLEAN_TOOL_DESC_CACHE_BYTES
  ) {
    const oldest = cleanToolDescCache.keys().next().value;
    if (oldest === undefined) break;
    deleteCleanDescCacheEntry(oldest);
  }
  cleanToolDescCache.set(key, Date.now() + ttlMs);
  cleanToolDescCacheBytes += CLEAN_DESC_ENTRY_BYTES;
}

export function getCleanToolDescriptionCacheStats(): {
  entries: number;
  bytes: number;
  maxEntries: number;
  maxBytes: number;
} {
  syncCleanDescConfigRevision();
  return {
    entries: cleanToolDescCache.size,
    bytes: cleanToolDescCacheBytes,
    maxEntries: MAX_CLEAN_TOOL_DESC_CACHE,
    maxBytes: MAX_CLEAN_TOOL_DESC_CACHE_BYTES,
  };
}

/** @internal Test-only inspection helper to verify zero raw sensitive text is stored in cache. */
export function getCleanToolDescriptionCacheSnapshotForTest(): {
  keys: string[];
  values: number[];
} {
  return {
    keys: [...cleanToolDescCache.keys()],
    values: [...cleanToolDescCache.values()],
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function maskHermesProfilePaths(text: string): string {
  if (!text.includes("/.hermes/profiles/")) return text;
  return text.replace(
    HERMES_PROFILE_PATH_RE,
    (_match, slash: string | undefined) => `~/.hermes/profiles/[PROFILE]${slash ?? ""}`,
  );
}

function collectToolNames(tools: unknown[]): string[] {
  const names = new Set<string>();
  for (const item of tools) {
    if (!isRecord(item)) continue;
    if (typeof item.name === "string" && item.name) {
      names.add(item.name);
    }
    if (isRecord(item.function) && typeof item.function.name === "string" && item.function.name) {
      names.add(item.function.name);
    }
  }
  return [...names];
}

function isToolNameBoundaryChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 95 || // _
    code === 45 // -
  );
}

function findProtectedToolNameSpans(
  text: string,
  toolNames: readonly string[],
): Array<{ start: number; end: number }> {
  if (!text || toolNames.length === 0) return [];

  const spans: Array<{ start: number; end: number }> = [];
  for (const name of toolNames) {
    if (!name) continue;
    let index = text.indexOf(name);
    while (index !== -1) {
      const end = index + name.length;
      const leftOk = index === 0 || !isToolNameBoundaryChar(text.charCodeAt(index - 1));
      const rightOk = end === text.length || !isToolNameBoundaryChar(text.charCodeAt(end));
      if (leftOk && rightOk) {
        spans.push({ start: index, end });
        index = text.indexOf(name, end);
      } else {
        index = text.indexOf(name, index + 1);
      }
    }
  }

  return spans.sort((a, b) => a.start - b.start || a.end - b.end);
}

export interface ToolSanitizerOptions {
  allowlist?: AllowlistPattern[];
  denylist: DenylistPattern[];
  secretsConfig: SecretsDetectionConfig;
  piiContext?: PlaceholderContext;
  secretsContext?: PlaceholderContext;
  detectPII?: (text: string) => Promise<PIIEntity[]>;
  detectPIIMany?: (texts: readonly string[]) => Promise<Map<string, PIIEntity[]>>;
  piiMaskOptions?: MaskReplaceOptions;
  secretsMaskOptions?: MaskReplaceOptions;
  /**
   * Optional cache scope key (incorporating config revision, strictness, and
   * secrets/PII flags). When provided, unconditionally clean tool descriptions skip
   * redundant denylist/secrets/detector work on warm requests.
   */
  cleanCacheScopeKey?: string;
  cleanCacheTtlMs?: number;
  /**
   * Config revision captured when the caller started processing the request.
   * Prevents a request spanning a hot reload from reading or writing stale-revision
   * entries in `cleanToolDescCache`, `rawDenylistCache`, or `secretsCache`.
   */
  expectedRevision?: number;
  /** Set to `false` to bypass reading and writing all description/filter/secrets caches. */
  cache?: boolean;
}

export interface ToolSanitizeResult<T> {
  request: T;
  changed: boolean;
  piiContext: PlaceholderContext;
  secretsContext: PlaceholderContext;
  piiEntities: PIIEntity[];
  secretTypes: SecretEntityType[];
}

interface PreparedDescription {
  raw: string;
  postSecret: string;
  hadSecretOrProfile: boolean;
  cleanKey?: string;
  cachedClean: boolean;
}

interface SanitizeState {
  allowlist: AllowlistPattern[];
  denylist: DenylistPattern[];
  secretsConfig: SecretsDetectionConfig;
  piiContext: PlaceholderContext;
  secretsContext: PlaceholderContext;
  piiMaskOptions?: MaskReplaceOptions;
  secretsMaskOptions?: MaskReplaceOptions;
  protectedToolNames: string[];
  piiEntities: PIIEntity[];
  secretTypes: Set<SecretEntityType>;
  cleanScopeKey?: string;
  cleanCacheTtlMs: number;
  requestRevision: number;
  cacheAllowed: boolean;
  prepared: PreparedDescription[];
  preparedCursor: number;
  detectedByText: Map<string, PIIEntity[]>;
}

function prepareDescription(text: string, state: SanitizeState): void {
  if (!text) {
    state.prepared.push({
      raw: text,
      postSecret: text,
      hadSecretOrProfile: false,
      cachedClean: true,
    });
    return;
  }

  const cleanKey =
    state.cacheAllowed && state.cleanScopeKey && getConfigRevision() === state.requestRevision
      ? buildCleanDescCacheKey(state.cleanScopeKey, text)
      : undefined;
  if (cleanKey && isCleanDescCached(cleanKey)) {
    state.prepared.push({
      raw: text,
      postSecret: text,
      hadSecretOrProfile: false,
      cleanKey,
      cachedClean: true,
    });
    return;
  }

  // 1. Mask local Hermes profile paths (with or without trailing slash)
  let out = maskHermesProfilePaths(text);
  let hadSecretOrProfile = out !== text;

  // 2. Run regular secrets detection (hits pure-offset raw secrets cache) & ALWAYS mask per request
  if (state.secretsConfig.enabled) {
    const sec = detectSecrets(
      out,
      { ...state.secretsConfig, action: "mask" },
      { cache: state.cacheAllowed, expectedRevision: state.requestRevision },
    );
    if (sec.locations && sec.locations.length > 0) {
      hadSecretOrProfile = true;
      const maskedSec = maskSecrets(
        out,
        sec.locations,
        state.secretsContext,
        state.secretsMaskOptions,
      );
      out = maskedSec.masked;
      for (const match of sec.matches) {
        state.secretTypes.add(match.type);
      }
    }
  }

  state.prepared.push({
    raw: text,
    postSecret: out,
    hadSecretOrProfile,
    cleanKey,
    cachedClean: false,
  });
}

function finalizeNextDescription(state: SanitizeState): string {
  const entry = state.prepared[state.preparedCursor++];
  if (!entry || entry.cachedClean) {
    return entry?.raw ?? "";
  }

  let out = entry.postSecret;

  // 3. Recompute request-scoped `knownPlaceholders` and `protectedToolNames` on every call.
  const knownPlaceholders = [
    ...Object.keys(state.secretsContext.mapping),
    ...(state.secretsContext.irreversiblePlaceholders ?? []),
    ...Object.keys(state.piiContext.mapping),
    ...(state.piiContext.irreversiblePlaceholders ?? []),
    "~/.hermes/profiles/[PROFILE]",
    "[PROFILE]",
  ];
  const toolNameSpans = findProtectedToolNameSpans(out, state.protectedToolNames);

  const detectedPII = state.detectedByText.get(out) ?? [];
  const allowlistedPII = filterAllowlistedEntities(out, detectedPII, state.allowlist);
  const filteredPII = subtractProtectedSpans(
    subtractPlaceholderOverlaps(out, allowlistedPII, knownPlaceholders),
    toolNameSpans,
  );

  // Track pre-allowlist raw denylist hits (backed by pure-offset raw denylist cache) BEFORE
  // applying exact allowlist, placeholder, and tool-name exemptions so cleanToolDescCache
  // strictly caches descriptions with zero raw hits.
  const rawUnfilteredDenylisted = findDenylistedEntitiesWithTextHash(
    out,
    state.denylist,
    [],
    [],
    undefined,
    { cache: state.cacheAllowed, expectedRevision: state.requestRevision },
  );
  const rawDenylisted =
    rawUnfilteredDenylisted.length > 0
      ? filterExactAllowlistedEntities(out, rawUnfilteredDenylisted, state.allowlist)
      : [];
  const denylisted = subtractProtectedSpans(
    subtractPlaceholderOverlaps(out, rawDenylisted, knownPlaceholders),
    toolNameSpans,
  );

  const hadRawHit =
    entry.hadSecretOrProfile || detectedPII.length > 0 || rawUnfilteredDenylisted.length > 0;
  const entitiesToMask = mergeDenylistEntities(filteredPII, denylisted);
  if (entitiesToMask.length > 0) {
    const maskedPII = maskPII(out, entitiesToMask, state.piiContext, state.piiMaskOptions);
    out = maskedPII.masked;
    state.piiEntities.push(...entitiesToMask);
  } else if (state.cacheAllowed && !hadRawHit && entry.cleanKey) {
    // Cache ONLY unconditionally clean descriptions (zero raw matches before allowlist,
    // `knownPlaceholders`, or `protectedToolNames` exemptions).
    markCleanDescCached(entry.cleanKey, state.cleanCacheTtlMs, state.requestRevision);
  }

  return out;
}

function collectSchemaArray(items: unknown[], state: SanitizeState, depth: number): void {
  for (const item of items) {
    if (isRecord(item)) collectJsonSchema(item, state, depth + 1);
  }
}

function collectSchemaMap(
  record: Record<string, unknown>,
  state: SanitizeState,
  depth: number,
): void {
  for (const val of Object.values(record)) {
    if (isRecord(val)) collectJsonSchema(val, state, depth + 1);
  }
}

function collectJsonSchema(schema: Record<string, unknown>, state: SanitizeState, depth = 0): void {
  if (depth > MAX_SCHEMA_DEPTH) return;

  if (typeof schema.description === "string") {
    prepareDescription(schema.description, state);
  }
  if (isRecord(schema.properties)) {
    collectSchemaMap(schema.properties, state, depth);
  }
  if (isRecord(schema.additionalProperties)) {
    collectJsonSchema(schema.additionalProperties, state, depth + 1);
  }
  if (isRecord(schema.items)) {
    collectJsonSchema(schema.items, state, depth + 1);
  } else if (Array.isArray(schema.items)) {
    collectSchemaArray(schema.items, state, depth);
  }
  if (Array.isArray(schema.prefixItems)) {
    collectSchemaArray(schema.prefixItems, state, depth);
  }
  for (const combiner of ["anyOf", "oneOf", "allOf"] as const) {
    const branches = schema[combiner];
    if (Array.isArray(branches)) {
      collectSchemaArray(branches, state, depth);
    }
  }
  for (const defsKey of ["$defs", "definitions"] as const) {
    const defs = schema[defsKey];
    if (isRecord(defs)) {
      collectSchemaMap(defs, state, depth);
    }
  }
}

function collectToolEntry(tool: unknown, state: SanitizeState): void {
  if (!isRecord(tool)) return;

  if (typeof tool.description === "string") {
    prepareDescription(tool.description, state);
  }
  for (const schemaKey of ["parameters", "input_schema"] as const) {
    const schema = tool[schemaKey];
    if (isRecord(schema)) collectJsonSchema(schema, state, 0);
  }
  if (isRecord(tool.function)) {
    const fn = tool.function;
    if (typeof fn.description === "string") {
      prepareDescription(fn.description, state);
    }
    for (const schemaKey of ["parameters", "input_schema"] as const) {
      const schema = fn[schemaKey];
      if (isRecord(schema)) collectJsonSchema(schema, state, 0);
    }
  }
}

function applySchemaArray(
  items: unknown[],
  state: SanitizeState,
  depth: number,
): { value: unknown[]; changed: boolean } {
  let changed = false;
  const next = items.map((item) => {
    if (!isRecord(item)) return item;
    const res = applyJsonSchema(item, state, depth + 1);
    if (res.changed) changed = true;
    return res.value;
  });
  return { value: changed ? next : items, changed };
}

function applySchemaMap(
  record: Record<string, unknown>,
  state: SanitizeState,
  depth: number,
): { value: Record<string, unknown>; changed: boolean } {
  let changed = false;
  const next: Record<string, unknown> = { ...record };
  for (const [key, val] of Object.entries(record)) {
    if (!isRecord(val)) continue;
    const res = applyJsonSchema(val, state, depth + 1);
    if (res.changed) {
      changed = true;
      next[key] = res.value;
    }
  }
  return { value: changed ? next : record, changed };
}

/**
 * Walks ONLY protocol-defined JSON Schema locations where natural-language
 * `description` strings live. Never descends into `enum`, `const`, `default`,
 * or `examples`.
 */
function applyJsonSchema(
  schema: Record<string, unknown>,
  state: SanitizeState,
  depth = 0,
): { value: Record<string, unknown>; changed: boolean } {
  if (depth > MAX_SCHEMA_DEPTH) {
    return { value: schema, changed: false };
  }

  let changed = false;
  const next: Record<string, unknown> = { ...schema };

  if (typeof schema.description === "string") {
    const cleaned = finalizeNextDescription(state);
    if (cleaned !== schema.description) {
      next.description = cleaned;
      changed = true;
    }
  }

  if (isRecord(schema.properties)) {
    const res = applySchemaMap(schema.properties, state, depth);
    if (res.changed) {
      next.properties = res.value;
      changed = true;
    }
  }

  if (isRecord(schema.additionalProperties)) {
    const res = applyJsonSchema(schema.additionalProperties, state, depth + 1);
    if (res.changed) {
      next.additionalProperties = res.value;
      changed = true;
    }
  }

  if (isRecord(schema.items)) {
    const res = applyJsonSchema(schema.items, state, depth + 1);
    if (res.changed) {
      next.items = res.value;
      changed = true;
    }
  } else if (Array.isArray(schema.items)) {
    const res = applySchemaArray(schema.items, state, depth);
    if (res.changed) {
      next.items = res.value;
      changed = true;
    }
  }

  if (Array.isArray(schema.prefixItems)) {
    const res = applySchemaArray(schema.prefixItems, state, depth);
    if (res.changed) {
      next.prefixItems = res.value;
      changed = true;
    }
  }

  for (const combiner of ["anyOf", "oneOf", "allOf"] as const) {
    const branches = schema[combiner];
    if (Array.isArray(branches)) {
      const res = applySchemaArray(branches, state, depth);
      if (res.changed) {
        next[combiner] = res.value;
        changed = true;
      }
    }
  }

  for (const defsKey of ["$defs", "definitions"] as const) {
    const defs = schema[defsKey];
    if (isRecord(defs)) {
      const res = applySchemaMap(defs, state, depth);
      if (res.changed) {
        next[defsKey] = res.value;
        changed = true;
      }
    }
  }

  return { value: changed ? next : schema, changed };
}

function applyToolEntry(tool: unknown, state: SanitizeState): { value: unknown; changed: boolean } {
  if (!isRecord(tool)) return { value: tool, changed: false };

  let changed = false;
  const next: Record<string, unknown> = { ...tool };

  if (typeof tool.description === "string") {
    const cleaned = finalizeNextDescription(state);
    if (cleaned !== tool.description) {
      next.description = cleaned;
      changed = true;
    }
  }

  for (const schemaKey of ["parameters", "input_schema"] as const) {
    const schema = tool[schemaKey];
    if (isRecord(schema)) {
      const res = applyJsonSchema(schema, state, 0);
      if (res.changed) {
        next[schemaKey] = res.value;
        changed = true;
      }
    }
  }

  if (isRecord(tool.function)) {
    const fn = tool.function;
    let fnChanged = false;
    const nextFn: Record<string, unknown> = { ...fn };

    if (typeof fn.description === "string") {
      const cleaned = finalizeNextDescription(state);
      if (cleaned !== fn.description) {
        nextFn.description = cleaned;
        fnChanged = true;
      }
    }

    for (const schemaKey of ["parameters", "input_schema"] as const) {
      const schema = fn[schemaKey];
      if (isRecord(schema)) {
        const res = applyJsonSchema(schema, state, 0);
        if (res.changed) {
          nextFn[schemaKey] = res.value;
          fnChanged = true;
        }
      }
    }

    if (fnChanged) {
      next.function = nextFn;
      changed = true;
    }
  }

  return { value: changed ? next : tool, changed };
}

/**
 * Pre-scans outbound tool descriptions for irreversible secrets (pure regex,
 * backed by pure-offset raw secrets cache, no detector HTTP calls) so PII/denylist
 * masking on messages and replayed tool calls already knows about secrets
 * introduced only in tool descriptions.
 */
export function collectToolDescriptionIrreversibleRedactions(
  tools: readonly unknown[],
  secretsConfig: SecretsDetectionConfig,
  secretsMaskOptions?: MaskReplaceOptions,
  expectedRevision?: number,
): Map<string, string> {
  if (!secretsConfig.enabled || tools.length === 0) {
    return new Map();
  }

  const currentRevision = getConfigRevision();
  const requestRevision = expectedRevision ?? currentRevision;
  const state: SanitizeState = {
    allowlist: [],
    denylist: [],
    secretsConfig,
    piiContext: createPlaceholderContext(),
    secretsContext: createPlaceholderContext(),
    secretsMaskOptions,
    protectedToolNames: [],
    piiEntities: [],
    secretTypes: new Set<SecretEntityType>(),
    cleanCacheTtlMs: 0,
    requestRevision,
    cacheAllowed: requestRevision === currentRevision,
    prepared: [],
    preparedCursor: 0,
    detectedByText: new Map<string, PIIEntity[]>(),
  };

  for (const tool of tools) {
    collectToolEntry(tool, state);
  }

  return getIrreversibleRedactions([state.secretsContext]);
}

export async function sanitizeOutboundToolDescriptions<T extends Record<string, unknown>>(
  request: T,
  options: ToolSanitizerOptions,
): Promise<ToolSanitizeResult<T>> {
  const currentRevision = syncCleanDescConfigRevision();
  const requestRevision = options.expectedRevision ?? currentRevision;
  const cacheAllowed = options.cache !== false && requestRevision === currentRevision;
  const piiContext = options.piiContext ?? createPlaceholderContext();
  const secretsContext = options.secretsContext ?? createPlaceholderContext();

  const rawTools = request.tools;
  if (!Array.isArray(rawTools) || rawTools.length === 0) {
    return {
      request,
      changed: false,
      piiContext,
      secretsContext,
      piiEntities: [],
      secretTypes: [],
    };
  }

  const allowlist = options.allowlist ?? [];
  const denylist = options.denylist;
  const protectedToolNames = collectToolNames(rawTools);
  // Scope unconditional-clean cache by caller scopeKey + configRevision + secrets config +
  // denylist/allowlist digests. Deliberately excludes `protectedToolNames` because ONLY
  // unconditionally clean descriptions (zero raw matches before allowlist/tool-name/placeholder
  // exemptions) are ever cached.
  const secretsScope = JSON.stringify([
    options.secretsConfig.enabled,
    options.secretsConfig.max_scan_chars,
    [...options.secretsConfig.entities].sort(),
  ]);
  const cleanScopeKey =
    cacheAllowed && options.cleanCacheScopeKey
      ? JSON.stringify([
          requestRevision,
          options.cleanCacheScopeKey,
          secretsScope,
          getDenylistFingerprint(denylist),
          getAllowlistFingerprint(allowlist),
        ])
      : undefined;

  const state: SanitizeState = {
    allowlist,
    denylist,
    secretsConfig: options.secretsConfig,
    piiContext,
    secretsContext,
    piiMaskOptions: options.piiMaskOptions,
    secretsMaskOptions: options.secretsMaskOptions,
    protectedToolNames,
    piiEntities: [],
    secretTypes: new Set<SecretEntityType>(),
    cleanScopeKey,
    cleanCacheTtlMs: options.cleanCacheTtlMs ?? DEFAULT_CLEAN_TOOL_DESC_TTL_MS,
    requestRevision,
    cacheAllowed,
    prepared: [],
    preparedCursor: 0,
    detectedByText: new Map<string, PIIEntity[]>(),
  };

  // Pass 1: Walk tool descriptions, skip cached unconditionally-clean entries, apply profile-path + secrets masking.
  for (const tool of rawTools) {
    collectToolEntry(tool, state);
  }

  // Batch-resolve PII detection for all unique non-cached description strings in one step.
  const uniqueTextsToDetect: string[] = [];
  const seenTexts = new Set<string>();
  for (const entry of state.prepared) {
    if (entry.cachedClean || !entry.postSecret || seenTexts.has(entry.postSecret)) continue;
    seenTexts.add(entry.postSecret);
    uniqueTextsToDetect.push(entry.postSecret);
  }

  if (uniqueTextsToDetect.length > 0) {
    if (options.detectPIIMany) {
      state.detectedByText = await options.detectPIIMany(uniqueTextsToDetect);
    } else if (options.detectPII) {
      for (const text of uniqueTextsToDetect) {
        state.detectedByText.set(text, await options.detectPII(text));
      }
    }
  }

  // Pass 2: Apply PII + denylist masking in deterministic traversal order.
  let anyChanged = false;
  const nextTools: unknown[] = [];
  for (const tool of rawTools) {
    const res = applyToolEntry(tool, state);
    if (res.changed) anyChanged = true;
    nextTools.push(res.value);
  }

  return {
    request: anyChanged ? { ...request, tools: nextTools } : request,
    changed: anyChanged,
    piiContext,
    secretsContext,
    piiEntities: state.piiEntities,
    secretTypes: [...state.secretTypes],
  };
}
