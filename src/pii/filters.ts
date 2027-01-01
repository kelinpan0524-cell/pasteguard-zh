import { createHash } from "node:crypto";
import { type AllowlistPattern, type DenylistPattern, getConfigRevision } from "../config";
import { overlaps, resolveConflicts } from "../masking/conflict-resolver";

export interface PIIEntity {
  entity_type: string;
  start: number;
  end: number;
  score: number;
}

export function isStrictCommercialEntity(entity: PIIEntity): boolean {
  return entity.entity_type === "STRICT_PRICE" || entity.entity_type === "STRICT_PROFIT";
}

// Denylist matches are exact (operator-configured), so they carry full confidence.
const DENYLIST_MATCH_SCORE = 1;
export const LOCAL_PROFILE_PATH_ENTITY_TYPE = "LOCAL_PROFILE_PATH";
const LOCAL_PROFILE_PATH_RE =
  /(?:~|(?:\/[A-Za-z0-9._-]+){1,16})\/\.hermes\/profiles\/[A-Za-z0-9_-](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9_-])?(?=\/)/g;

/**
 * Detect local agent profile path prefixes up to `<home>/.hermes/profiles/<profile>`
 * as single atomic reversible spans so denylist/detector entities cannot split or
 * overwrite the local profile directory segment.
 */
export function findLocalProfilePathEntities(
  text: string,
  knownPlaceholders: readonly string[] = [],
): PIIEntity[] {
  if (!text?.includes("/.hermes/profiles/")) return [];

  const matches: PIIEntity[] = [];
  for (const match of text.matchAll(LOCAL_PROFILE_PATH_RE)) {
    if (match.index === undefined || match[0].length === 0) continue;
    if (match[0].includes("..")) continue;
    matches.push({
      entity_type: LOCAL_PROFILE_PATH_ENTITY_TYPE,
      start: match.index,
      end: match.index + match[0].length,
      score: DENYLIST_MATCH_SCORE,
    });
  }
  return subtractPlaceholderOverlaps(text, matches, knownPlaceholders);
}

const MAX_COMPILED_REGEX_CACHE = 4096;
const ASCII_PRINTABLE_RE = /^[\x20-\x7e]+$/;
const ZERO_MIN_QUANTIFIER_RE = /^\{0+(?:,\d*)?\}/;
const VALID_QUANTIFIER_RE = /^\{\d+(?:,\d*)?\}/;
const SAFE_PUNCTUATION_ESCAPE_RE = /^[^A-Za-z0-9]$/;

export const MIN_DENYLIST_AUTOMATON_SIZE = 16;
const MAX_DENSE_ASCII_AC_NODES = 8192;

export const MAX_RAW_DENYLIST_CACHE_ENTRIES = 4096;
export const MAX_RAW_DENYLIST_CACHE_BYTES = 8 * 1024 * 1024;
export const MAX_RAW_DENYLIST_ENTITIES_PER_ENTRY = 4096;
export const RAW_DENYLIST_CACHE_TTL_MS = 600_000;

interface CompiledDenylistRegex {
  regex: RegExp;
  caseInsensitive: boolean;
  anchor: string | null;
}

interface DenseAsciiAC {
  kind: "dense";
  numNodes: number;
  trans: Int32Array;
  outStart: Int32Array;
  outLen: Int32Array;
  flatOut: Int32Array;
}

interface SparseUnicodeAC {
  kind: "sparse";
  numNodes: number;
  rootTrans: Int32Array;
  fail: Int32Array;
  edgeStart: Int32Array;
  edgeLen: Int32Array;
  edgeChars: Uint16Array;
  edgeTargets: Int32Array;
  outStart: Int32Array;
  outLen: Int32Array;
  flatOut: Int32Array;
}

type AsciiAC = DenseAsciiAC | SparseUnicodeAC;

interface CompiledDenylistRule {
  pattern: string;
  type: string;
  regex: boolean;
  caseInsensitive: boolean;
  compiledRegex: CompiledDenylistRegex | null;
}

interface CompiledDenylistIndex {
  length: number;
  snapPatterns: string[];
  snapTypes: string[];
  snapRegex: boolean[];
  snapCi: boolean[];
  digest: string;
  rules: CompiledDenylistRule[];
  useAutomaton: boolean;
  asciiAC: AsciiAC | null;
  unicodeAC: SparseUnicodeAC | null;
  unanchoredIndices: number[];
  stamp: Uint32Array;
  gen: number;
}

interface AllowlistFingerprintEntry {
  length: number;
  snapPatterns: string[];
  snapRegex: boolean[];
  digest: string;
}

interface RawDenylistCacheEntry {
  entities: PIIEntity[];
  expiresAt: number;
  bytes: number;
}

const compiledDenylistRegexCache = new Map<string, CompiledDenylistRegex>();
const compiledAnchoredAllowlistRegexCache = new Map<string, RegExp>();
const compiledDenylistIndexCache = new WeakMap<readonly DenylistPattern[], CompiledDenylistIndex>();
const allowlistFingerprintCache = new WeakMap<
  readonly AllowlistPattern[],
  AllowlistFingerprintEntry
>();

// Pure-offset, zero-raw-text LRU cache: sha256(JSON([version, denylistDigest, textLen, utf16Hash])) -> PIIEntity[]
// Stores ONLY pre-allowlist, pre-placeholder `{ entity_type, start, end, score }` offsets.
const rawDenylistCache = new Map<string, RawDenylistCacheEntry>();
let rawDenylistCacheBytes = 0;
let lastFilterConfigRevision = getConfigRevision();

export interface FindDenylistOptions {
  cache?: boolean;
  expectedRevision?: number;
}

/**
 * Computes a lossless SHA-256 hex digest over raw UTF-16LE code units so unpaired
 * surrogates (e.g. `\uD83D`) NEVER collide with `U+FFFD` (as UTF-8 encoding does).
 */
export function computeUtf16TextHash(text: string): string {
  return createHash("sha256").update(Buffer.from(text, "utf16le")).digest("hex");
}

function setBoundedCache<K, V>(cache: Map<K, V>, key: K, value: V): void {
  if (cache.size >= MAX_COMPILED_REGEX_CACHE) {
    const oldestKey = cache.keys().next().value;
    if (oldestKey !== undefined) {
      cache.delete(oldestKey);
    }
  }
  cache.set(key, value);
}

function sanitizeEntity(entity: PIIEntity): PIIEntity {
  return {
    entity_type: entity.entity_type,
    start: entity.start,
    end: entity.end,
    score: entity.score,
  };
}

function cloneSanitizedEntities(entities: readonly PIIEntity[]): PIIEntity[] {
  return entities.map(sanitizeEntity);
}

function isValidCachedEntity(value: unknown): value is PIIEntity {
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

function estimateRawDenylistBytes(key: string, entities: readonly PIIEntity[]): number {
  let bytes = key.length * 2 + 64;
  for (let i = 0; i < entities.length; i++) {
    bytes += 96 + entities[i].entity_type.length * 2;
  }
  return bytes;
}

function deleteRawDenylistCacheEntry(key: string): void {
  const existing = rawDenylistCache.get(key);
  if (!existing) return;
  rawDenylistCache.delete(key);
  rawDenylistCacheBytes = Math.max(0, rawDenylistCacheBytes - existing.bytes);
}

function syncFilterConfigRevision(): number {
  const rev = getConfigRevision();
  if (rev !== lastFilterConfigRevision) {
    lastFilterConfigRevision = rev;
    rawDenylistCache.clear();
    rawDenylistCacheBytes = 0;
  }
  return rev;
}

function readRawDenylistCache(key: string): PIIEntity[] | undefined {
  try {
    const entry = rawDenylistCache.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= Date.now()) {
      deleteRawDenylistCacheEntry(key);
      return undefined;
    }
    if (!Array.isArray(entry.entities) || !entry.entities.every(isValidCachedEntity)) {
      deleteRawDenylistCacheEntry(key);
      return undefined;
    }
    rawDenylistCache.delete(key);
    rawDenylistCache.set(key, entry);
    return cloneSanitizedEntities(entry.entities);
  } catch {
    deleteRawDenylistCacheEntry(key);
    return undefined;
  }
}

function writeRawDenylistCache(
  key: string,
  entities: readonly PIIEntity[],
  requestRevision: number,
): void {
  syncFilterConfigRevision();
  if (getConfigRevision() !== requestRevision) return;
  if (entities.length > MAX_RAW_DENYLIST_ENTITIES_PER_ENTRY) return;

  const sanitized = cloneSanitizedEntities(entities);
  const bytes = estimateRawDenylistBytes(key, sanitized);
  if (bytes > MAX_RAW_DENYLIST_CACHE_BYTES) return;

  deleteRawDenylistCacheEntry(key);
  while (
    rawDenylistCache.size >= MAX_RAW_DENYLIST_CACHE_ENTRIES ||
    rawDenylistCacheBytes + bytes > MAX_RAW_DENYLIST_CACHE_BYTES
  ) {
    const oldest = rawDenylistCache.keys().next().value;
    if (oldest === undefined) break;
    deleteRawDenylistCacheEntry(oldest);
  }

  rawDenylistCache.set(key, {
    entities: sanitized,
    expiresAt: Date.now() + RAW_DENYLIST_CACHE_TTL_MS,
    bytes,
  });
  rawDenylistCacheBytes += bytes;
}

/**
 * Extract a provably required literal substring from a JS regex pattern (non-`/u` mode).
 *
 * Soundness guarantee: whenever this returns a non-null `anchor`, every string matched by
 * `pattern` must contain `anchor` (case-sensitively for `/g`, or ASCII case-insensitively
 * for `/gi` when `anchor` is pure ASCII). Any complex or ambiguous construct (top-level `|`,
 * hex/unicode/backreference escapes, unbalanced groups/classes) bails out to `null` so the
 * caller falls back directly to the precompiled `RegExp`.
 *
 * This lets lookbehind-prefixed patterns such as `(?<![A-Za-z0-9])CODE(?![A-Za-z0-9])`
 * skip non-matching spans via SIMD `indexOf` or Aho-Corasick instead of running
 * character-by-character lookbehind evaluation in JavaScriptCore/YARR.
 */
export function extractRequiredLiteralAnchor(pattern: string): string | null {
  let best = "";
  let cur = "";
  let depth = 0;
  let inClass = false;
  let lastAtomWasLiteral = false;

  const flush = () => {
    if (cur.length > best.length) {
      best = cur;
    }
    cur = "";
    lastAtomWasLiteral = false;
  };

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];

    if (inClass) {
      if (ch === "\\") {
        i++;
        continue;
      }
      if (ch === "]") {
        inClass = false;
      }
      continue;
    }

    if (ch === "[") {
      if (depth === 0) flush();
      inClass = true;
      continue;
    }

    if (ch === "(") {
      if (depth === 0) flush();
      depth++;
      continue;
    }

    if (ch === ")") {
      depth--;
      if (depth < 0) return null;
      if (depth === 0) {
        lastAtomWasLiteral = false;
      }
      continue;
    }

    if (depth > 0) {
      if (ch === "\\") i++;
      continue;
    }

    if (ch === "|") {
      return null;
    }

    if (ch === "^" || ch === "$" || ch === ".") {
      flush();
      continue;
    }

    if (ch === "?" || ch === "*") {
      if (lastAtomWasLiteral && cur.length > 0) {
        cur = cur.slice(0, -1);
      }
      flush();
      continue;
    }

    if (ch === "+") {
      flush();
      continue;
    }

    if (ch === "{") {
      const rest = pattern.slice(i);
      const validQuant = VALID_QUANTIFIER_RE.exec(rest);
      if (validQuant) {
        if (ZERO_MIN_QUANTIFIER_RE.test(validQuant[0]) && lastAtomWasLiteral && cur.length > 0) {
          cur = cur.slice(0, -1);
        }
        flush();
        i += validQuant[0].length - 1;
      } else {
        flush();
      }
      continue;
    }

    if (ch === "\\") {
      const next = pattern[i + 1];
      if (next === undefined) return null;
      i++;
      if (next === "t") {
        cur += "\t";
        lastAtomWasLiteral = true;
      } else if (next === "n") {
        cur += "\n";
        lastAtomWasLiteral = true;
      } else if (next === "r") {
        cur += "\r";
        lastAtomWasLiteral = true;
      } else if ("dDwWsSbB".includes(next)) {
        flush();
      } else if (SAFE_PUNCTUATION_ESCAPE_RE.test(next)) {
        cur += next;
        lastAtomWasLiteral = true;
      } else {
        // Bail out conservatively on \x, \u, \c, \k, \p, \P, backreferences \0-\9, etc.
        return null;
      }
      continue;
    }

    const code = ch.charCodeAt(0);
    if (code >= 0xd800 && code <= 0xdfff) {
      flush();
      continue;
    }

    cur += ch;
    lastAtomWasLiteral = true;
  }

  if (depth !== 0 || inClass) return null;
  flush();
  return best.length >= 2 ? best : null;
}

function getCompiledDenylistRegex(
  pattern: string,
  caseInsensitive: boolean,
): CompiledDenylistRegex {
  const key = `${caseInsensitive ? "1" : "0"}\0${pattern}`;
  const cached = compiledDenylistRegexCache.get(key);
  if (cached) return cached;

  const regex = new RegExp(pattern, caseInsensitive ? "gi" : "g");
  const rawAnchor = extractRequiredLiteralAnchor(pattern);
  // Under JS non-`/u` `/gi`, pure ASCII characters only fold within ASCII, so
  // ASCII-folded matching on `anchor.toLowerCase()` has zero false negatives.
  const anchor =
    rawAnchor && (!caseInsensitive || ASCII_PRINTABLE_RE.test(rawAnchor))
      ? caseInsensitive
        ? rawAnchor.toLowerCase()
        : rawAnchor
      : null;

  const compiled: CompiledDenylistRegex = { regex, caseInsensitive, anchor };
  setBoundedCache(compiledDenylistRegexCache, key, compiled);
  return compiled;
}

function getCompiledAnchoredAllowlistRegex(pattern: string): RegExp {
  const cached = compiledAnchoredAllowlistRegexCache.get(pattern);
  if (cached) return cached;

  // Anchor to the whole entity so a partial match can't un-mask a larger detected span.
  const compiled = new RegExp(`^(?:${pattern})$`);
  setBoundedCache(compiledAnchoredAllowlistRegexCache, pattern, compiled);
  return compiled;
}

function buildSparseUnicodeAC(
  patterns: ReadonlyArray<{ pat: string; ruleIdx: number }>,
  foldAscii: boolean,
): SparseUnicodeAC | null {
  if (patterns.length === 0) return null;

  const maps: Array<Map<number, number>> = [new Map()];
  const fail: number[] = [0];
  const outputs: number[][] = [[]];

  for (const { pat, ruleIdx } of patterns) {
    let u = 0;
    for (let i = 0; i < pat.length; i++) {
      let c = pat.charCodeAt(i);
      if (foldAscii && c >= 65 && c <= 90) c += 32;
      let nxt = maps[u].get(c);
      if (nxt === undefined) {
        nxt = maps.length;
        maps[u].set(c, nxt);
        maps.push(new Map());
        fail.push(0);
        outputs.push([]);
      }
      u = nxt;
    }
    outputs[u].push(ruleIdx);
  }

  const rootTrans = new Int32Array(65536);
  const queue: number[] = [];
  for (const [c, v] of maps[0]) {
    rootTrans[c] = v;
    fail[v] = 0;
    queue.push(v);
  }

  let head = 0;
  while (head < queue.length) {
    const u = queue[head++];
    for (const [c, v] of maps[u]) {
      let f = fail[u];
      while (f !== 0 && !maps[f].has(c)) {
        f = fail[f];
      }
      const fv = f === 0 ? rootTrans[c] : (maps[f].get(c) ?? 0);
      fail[v] = fv;
      const fvOut = outputs[fv];
      if (fvOut.length > 0) {
        for (let k = 0; k < fvOut.length; k++) {
          outputs[v].push(fvOut[k]);
        }
      }
      queue.push(v);
    }
  }

  const numNodes = maps.length;
  const edgeStart = new Int32Array(numNodes);
  const edgeLen = new Int32Array(numNodes);
  const edgeChars: number[] = [];
  const edgeTargets: number[] = [];
  const outStart = new Int32Array(numNodes);
  const outLen = new Int32Array(numNodes);
  const flatOutList: number[] = [];

  for (let u = 0; u < numNodes; u++) {
    edgeStart[u] = edgeChars.length;
    if (u > 0) {
      const entries = [...maps[u].entries()].sort((a, b) => a[0] - b[0]);
      edgeLen[u] = entries.length;
      for (const [ch, tgt] of entries) {
        edgeChars.push(ch);
        edgeTargets.push(tgt);
      }
    }
    outStart[u] = flatOutList.length;
    const uniq = outputs[u].length > 1 ? [...new Set(outputs[u])] : outputs[u];
    outLen[u] = uniq.length;
    for (let k = 0; k < uniq.length; k++) {
      flatOutList.push(uniq[k]);
    }
  }

  return {
    kind: "sparse",
    numNodes,
    rootTrans,
    fail: new Int32Array(fail),
    edgeStart,
    edgeLen,
    edgeChars: new Uint16Array(edgeChars),
    edgeTargets: new Int32Array(edgeTargets),
    outStart,
    outLen,
    flatOut: new Int32Array(flatOutList),
  };
}

function buildAsciiAC(patterns: ReadonlyArray<{ pat: string; ruleIdx: number }>): AsciiAC | null {
  if (patterns.length === 0) return null;

  // Build trie first via sparse maps so we can check node count before allocating dense DFA.
  const maps: Array<Map<number, number>> = [new Map()];
  const outputs: number[][] = [[]];
  for (const { pat, ruleIdx } of patterns) {
    let u = 0;
    for (let i = 0; i < pat.length; i++) {
      let c = pat.charCodeAt(i);
      if (c >= 65 && c <= 90) c += 32;
      let nxt = maps[u].get(c);
      if (nxt === undefined) {
        nxt = maps.length;
        maps[u].set(c, nxt);
        maps.push(new Map());
        outputs.push([]);
      }
      u = nxt;
    }
    outputs[u].push(ruleIdx);
  }

  const numNodes = maps.length;
  if (numNodes > MAX_DENSE_ASCII_AC_NODES) {
    return buildSparseUnicodeAC(patterns, true);
  }

  const trans = new Int32Array(numNodes * 128);
  const fail = new Int32Array(numNodes);
  for (let u = 0; u < numNodes; u++) {
    const base = u << 7;
    for (const [c, v] of maps[u]) {
      trans[base | c] = v;
    }
  }

  const queue: number[] = [];
  for (let c = 0; c < 128; c++) {
    const v = trans[c];
    if (v !== 0) {
      fail[v] = 0;
      queue.push(v);
    }
  }

  let head = 0;
  while (head < queue.length) {
    const u = queue[head++];
    const f = fail[u];
    const uBase = u << 7;
    const fBase = f << 7;
    for (let c = 0; c < 128; c++) {
      const v = trans[uBase | c];
      if (v !== 0) {
        const fv = trans[fBase | c];
        fail[v] = fv;
        const fvOut = outputs[fv];
        if (fvOut.length > 0) {
          for (let k = 0; k < fvOut.length; k++) {
            outputs[v].push(fvOut[k]);
          }
        }
        queue.push(v);
      } else {
        trans[uBase | c] = trans[fBase | c];
      }
    }
  }

  const outStart = new Int32Array(numNodes);
  const outLen = new Int32Array(numNodes);
  const flatOutList: number[] = [];
  for (let u = 0; u < numNodes; u++) {
    outStart[u] = flatOutList.length;
    const uniq = outputs[u].length > 1 ? [...new Set(outputs[u])] : outputs[u];
    outLen[u] = uniq.length;
    for (let k = 0; k < uniq.length; k++) {
      flatOutList.push(uniq[k]);
    }
  }

  return {
    kind: "dense",
    numNodes,
    trans,
    outStart,
    outLen,
    flatOut: new Int32Array(flatOutList),
  };
}

function isCompiledDenylistIndexValid(
  denylist: readonly DenylistPattern[],
  index: CompiledDenylistIndex,
): boolean {
  const n = denylist.length;
  if (n !== index.length) return false;
  for (let i = 0; i < n; i++) {
    const d = denylist[i];
    if (
      d.pattern !== index.snapPatterns[i] ||
      d.type !== index.snapTypes[i] ||
      Boolean(d.regex) !== index.snapRegex[i] ||
      Boolean(d.case_insensitive) !== index.snapCi[i]
    ) {
      return false;
    }
  }
  return true;
}

function getCompiledDenylistIndex(denylist: readonly DenylistPattern[]): CompiledDenylistIndex {
  const cached = compiledDenylistIndexCache.get(denylist);
  if (cached && isCompiledDenylistIndexValid(denylist, cached)) {
    return cached;
  }

  const n = denylist.length;
  const snapPatterns = new Array<string>(n);
  const snapTypes = new Array<string>(n);
  const snapRegex = new Array<boolean>(n);
  const snapCi = new Array<boolean>(n);
  const rules = new Array<CompiledDenylistRule>(n);
  const csPatterns: Array<{ pat: string; ruleIdx: number }> = [];
  const ciPatterns: Array<{ pat: string; ruleIdx: number }> = [];
  const unanchoredIndices: number[] = [];

  // Use line-delimited JSON tuples (JSON escapes `\n`, `\0`, quotes, and unpaired surrogates)
  // so embedded NUL/control characters in `pattern` or `type` can NEVER collide across rule lists.
  const hasher = createHash("sha256").update(`${JSON.stringify(["denylist-idx-v2", n])}\n`);
  const useAutomaton = n >= MIN_DENYLIST_AUTOMATON_SIZE;

  for (let i = 0; i < n; i++) {
    const { pattern, type, regex, case_insensitive } = denylist[i];
    const isRegex = Boolean(regex);
    const isCi = Boolean(case_insensitive);
    snapPatterns[i] = pattern;
    snapTypes[i] = type;
    snapRegex[i] = isRegex;
    snapCi[i] = isCi;

    hasher.update(`${JSON.stringify([isRegex, isCi, type, pattern])}\n`);

    if (!isRegex) {
      rules[i] = { pattern, type, regex: false, caseInsensitive: false, compiledRegex: null };
      if (useAutomaton && pattern.length > 0) {
        csPatterns.push({ pat: pattern, ruleIdx: i });
      }
      continue;
    }

    const compiledRegex = getCompiledDenylistRegex(pattern, isCi);
    rules[i] = { pattern, type, regex: true, caseInsensitive: isCi, compiledRegex };
    if (useAutomaton) {
      if (compiledRegex.anchor !== null) {
        if (compiledRegex.caseInsensitive) {
          ciPatterns.push({ pat: compiledRegex.anchor, ruleIdx: i });
        } else {
          csPatterns.push({ pat: compiledRegex.anchor, ruleIdx: i });
        }
      } else {
        unanchoredIndices.push(i);
      }
    }
  }

  const index: CompiledDenylistIndex = {
    length: n,
    snapPatterns,
    snapTypes,
    snapRegex,
    snapCi,
    digest: hasher.digest("hex"),
    rules,
    useAutomaton,
    asciiAC: useAutomaton ? buildAsciiAC(ciPatterns) : null,
    unicodeAC: useAutomaton ? buildSparseUnicodeAC(csPatterns, false) : null,
    unanchoredIndices,
    stamp: new Uint32Array(n),
    gen: 0,
  };

  compiledDenylistIndexCache.set(denylist, index);
  return index;
}

/**
 * Returns a SHA-256 digest uniquely identifying the current contents of `denylist`
 * (zero raw terms exposed). Validates in-place mutations before reusing cached digest.
 */
export function getDenylistFingerprint(denylist: readonly DenylistPattern[]): string {
  if (denylist.length === 0) return "empty";
  return getCompiledDenylistIndex(denylist).digest;
}

/**
 * Returns a SHA-256 digest uniquely identifying the current contents of `allowlist`
 * (zero raw terms exposed). Validates in-place mutations before reusing cached digest.
 */
export function getAllowlistFingerprint(allowlist: readonly AllowlistPattern[]): string {
  const n = allowlist.length;
  if (n === 0) return "empty";

  const cached = allowlistFingerprintCache.get(allowlist);
  if (cached && cached.length === n) {
    let valid = true;
    for (let i = 0; i < n; i++) {
      const a = allowlist[i];
      if (a.pattern !== cached.snapPatterns[i] || Boolean(a.regex) !== cached.snapRegex[i]) {
        valid = false;
        break;
      }
    }
    if (valid) return cached.digest;
  }

  const snapPatterns = new Array<string>(n);
  const snapRegex = new Array<boolean>(n);
  const hasher = createHash("sha256").update(`${JSON.stringify(["allowlist-idx-v2", n])}\n`);
  for (let i = 0; i < n; i++) {
    const { pattern, regex } = allowlist[i];
    const isRegex = Boolean(regex);
    snapPatterns[i] = pattern;
    snapRegex[i] = isRegex;
    hasher.update(`${JSON.stringify([isRegex, pattern])}\n`);
  }
  const digest = hasher.digest("hex");
  allowlistFingerprintCache.set(allowlist, { length: n, snapPatterns, snapRegex, digest });
  return digest;
}

function advanceSparseState(ac: SparseUnicodeAC, state: number, code: number): number {
  if (state === 0) {
    return ac.rootTrans[code];
  }
  let cur = state;
  const edgeStart = ac.edgeStart;
  const edgeLen = ac.edgeLen;
  const edgeChars = ac.edgeChars;
  const edgeTargets = ac.edgeTargets;
  const fail = ac.fail;
  while (cur !== 0) {
    const es = edgeStart[cur];
    const el = edgeLen[cur];
    let found = 0;
    for (let k = 0; k < el; k++) {
      const ec = edgeChars[es + k];
      if (ec === code) {
        found = edgeTargets[es + k];
        break;
      }
      if (ec > code) break;
    }
    if (found !== 0) {
      return found;
    }
    cur = fail[cur];
  }
  return ac.rootTrans[code];
}

function collectAutomatonCandidates(text: string, index: CompiledDenylistIndex): number[] {
  if (index.gen === 0xffffffff) {
    index.stamp.fill(0);
    index.gen = 1;
  } else {
    index.gen += 1;
  }
  const gen = index.gen;
  const stamp = index.stamp;
  const candidates: number[] = [];

  for (let i = 0; i < index.unanchoredIndices.length; i++) {
    const r = index.unanchoredIndices[i];
    stamp[r] = gen;
    candidates.push(r);
  }

  const asciiAC = index.asciiAC;
  const unicodeAC = index.unicodeAC;
  const len = text.length;

  // Fast single-pass scan when ASCII CI uses dense DFA (the 99.99% production case).
  if (asciiAC?.kind === "dense" && unicodeAC) {
    const aTrans = asciiAC.trans;
    const aOutStart = asciiAC.outStart;
    const aOutLen = asciiAC.outLen;
    const aFlatOut = asciiAC.flatOut;

    const uRoot = unicodeAC.rootTrans;
    const uFail = unicodeAC.fail;
    const uEdgeStart = unicodeAC.edgeStart;
    const uEdgeLen = unicodeAC.edgeLen;
    const uEdgeChars = unicodeAC.edgeChars;
    const uEdgeTargets = unicodeAC.edgeTargets;
    const uOutStart = unicodeAC.outStart;
    const uOutLen = unicodeAC.outLen;
    const uFlatOut = unicodeAC.flatOut;

    let aState = 0;
    let uState = 0;

    for (let i = 0; i < len; i++) {
      const c = text.charCodeAt(i);
      if (c < 128) {
        const lc = c >= 65 && c <= 90 ? c + 32 : c;
        aState = aTrans[(aState << 7) | lc];
        const aol = aOutLen[aState];
        if (aol !== 0) {
          const aos = aOutStart[aState];
          for (let k = 0; k < aol; k++) {
            const r = aFlatOut[aos + k];
            if (stamp[r] !== gen) {
              stamp[r] = gen;
              candidates.push(r);
            }
          }
        }
      } else {
        aState = 0;
      }

      if (uState === 0) {
        uState = uRoot[c];
      } else {
        while (uState !== 0) {
          const es = uEdgeStart[uState];
          const el = uEdgeLen[uState];
          let found = 0;
          for (let k = 0; k < el; k++) {
            const ec = uEdgeChars[es + k];
            if (ec === c) {
              found = uEdgeTargets[es + k];
              break;
            }
            if (ec > c) break;
          }
          if (found !== 0) {
            uState = found;
            break;
          }
          uState = uFail[uState];
        }
        if (uState === 0) uState = uRoot[c];
      }

      if (uState !== 0) {
        const uol = uOutLen[uState];
        if (uol !== 0) {
          const uos = uOutStart[uState];
          for (let k = 0; k < uol; k++) {
            const r = uFlatOut[uos + k];
            if (stamp[r] !== gen) {
              stamp[r] = gen;
              candidates.push(r);
            }
          }
        }
      }
    }
  } else {
    if (asciiAC) {
      let state = 0;
      for (let i = 0; i < len; i++) {
        const c = text.charCodeAt(i);
        if (c < 128) {
          const lc = c >= 65 && c <= 90 ? c + 32 : c;
          state =
            asciiAC.kind === "dense"
              ? asciiAC.trans[(state << 7) | lc]
              : advanceSparseState(asciiAC, state, lc);
          const ol: number = asciiAC.outLen[state];
          if (ol !== 0) {
            const outOffset: number = asciiAC.outStart[state];
            for (let k = 0; k < ol; k++) {
              const r = asciiAC.flatOut[outOffset + k];
              if (stamp[r] !== gen) {
                stamp[r] = gen;
                candidates.push(r);
              }
            }
          }
        } else {
          state = 0;
        }
      }
    }
    if (unicodeAC) {
      let state = 0;
      for (let i = 0; i < len; i++) {
        state = advanceSparseState(unicodeAC, state, text.charCodeAt(i));
        if (state !== 0) {
          const ol: number = unicodeAC.outLen[state];
          if (ol !== 0) {
            const outOffset: number = unicodeAC.outStart[state];
            for (let k = 0; k < ol; k++) {
              const r = unicodeAC.flatOut[outOffset + k];
              if (stamp[r] !== gen) {
                stamp[r] = gen;
                candidates.push(r);
              }
            }
          }
        }
      }
    }
  }

  if (candidates.length > 1) {
    candidates.sort((a, b) => a - b);
  }
  return candidates;
}

/** @internal Exposed for unit tests to verify compilation/caching behavior. */
export function clearCompiledFilterCaches(): void {
  compiledDenylistRegexCache.clear();
  compiledAnchoredAllowlistRegexCache.clear();
  rawDenylistCache.clear();
  rawDenylistCacheBytes = 0;
}

export function getRawDenylistCacheStats(): {
  entries: number;
  bytes: number;
  maxEntries: number;
  maxBytes: number;
} {
  syncFilterConfigRevision();
  return {
    entries: rawDenylistCache.size,
    bytes: rawDenylistCacheBytes,
    maxEntries: MAX_RAW_DENYLIST_CACHE_ENTRIES,
    maxBytes: MAX_RAW_DENYLIST_CACHE_BYTES,
  };
}

/** @internal Test-only inspection helper to verify zero raw sensitive text is stored in cache. */
export function getRawDenylistCacheSnapshotForTest(): {
  keys: string[];
  values: PIIEntity[][];
} {
  const keys: string[] = [];
  const values: PIIEntity[][] = [];
  for (const [key, entry] of rawDenylistCache) {
    keys.push(key);
    // Shallow-copy the stored objects directly (without re-projecting fields) so tests
    // independently verify the underlying cache stores ONLY whitelisted offset keys.
    values.push(entry.entities.map((e) => ({ ...e })));
  }
  return { keys, values };
}

function findLiteralMatches(text: string, pattern: string, type: string, out: PIIEntity[]): void {
  if (!pattern) return;
  let index = text.indexOf(pattern);

  while (index !== -1) {
    out.push({
      entity_type: type,
      start: index,
      end: index + pattern.length,
      score: DENYLIST_MATCH_SCORE,
    });
    index = text.indexOf(pattern, index + pattern.length);
  }
}

function findRegexMatches(
  text: string,
  compiled: CompiledDenylistRegex,
  type: string,
  out: PIIEntity[],
): void {
  const { regex } = compiled;
  regex.lastIndex = 0;

  let match = regex.exec(text);
  while (match !== null) {
    if (match[0].length === 0) {
      regex.lastIndex = match.index + 1;
    } else {
      out.push({
        entity_type: type,
        start: match.index,
        end: match.index + match[0].length,
        score: DENYLIST_MATCH_SCORE,
      });
    }
    match = regex.exec(text);
  }
}

function scanRawDenylist(text: string, index: CompiledDenylistIndex): PIIEntity[] {
  const matches: PIIEntity[] = [];

  if (index.useAutomaton) {
    const candidates = collectAutomatonCandidates(text, index);
    for (let i = 0; i < candidates.length; i++) {
      const rule = index.rules[candidates[i]];
      if (!rule.regex) {
        findLiteralMatches(text, rule.pattern, rule.type, matches);
      } else if (rule.compiledRegex) {
        findRegexMatches(text, rule.compiledRegex, rule.type, matches);
      }
    }
    return matches;
  }

  let lowerText: string | undefined;
  for (let i = 0; i < index.rules.length; i++) {
    const rule = index.rules[i];
    if (!rule.regex) {
      findLiteralMatches(text, rule.pattern, rule.type, matches);
      continue;
    }
    const compiled = rule.compiledRegex;
    if (!compiled) continue;
    if (compiled.anchor !== null) {
      if (compiled.caseInsensitive) {
        if (lowerText === undefined) lowerText = text.toLowerCase();
        if (lowerText.indexOf(compiled.anchor) === -1) continue;
      } else if (text.indexOf(compiled.anchor) === -1) {
        continue;
      }
    }
    findRegexMatches(text, compiled, rule.type, matches);
  }

  return matches;
}

function placeholderSpans(
  text: string,
  placeholders: readonly string[],
): Array<{ start: number; end: number }> {
  const spans: Array<{ start: number; end: number }> = [];
  for (const placeholder of placeholders) {
    if (!placeholder) continue;
    let index = text.indexOf(placeholder);
    while (index !== -1) {
      spans.push({ start: index, end: index + placeholder.length });
      index = text.indexOf(placeholder, index + placeholder.length);
    }
  }
  return spans.sort((a, b) => a.start - b.start || a.end - b.end);
}

/**
 * Remove explicit protected intervals from entity spans.
 */
export function subtractProtectedSpans(
  entities: PIIEntity[],
  protectedSpans: ReadonlyArray<{ start: number; end: number }>,
): PIIEntity[] {
  if (entities.length === 0 || protectedSpans.length === 0) return entities;

  return entities.flatMap((entity) => {
    let fragments = [entity];

    for (const span of protectedSpans) {
      fragments = fragments.flatMap((fragment) => {
        if (!overlaps(fragment, span)) return [fragment];

        const uncovered: PIIEntity[] = [];
        if (fragment.start < span.start) {
          uncovered.push({ ...fragment, end: span.start });
        }
        if (span.end < fragment.end) {
          uncovered.push({ ...fragment, start: span.end });
        }
        return uncovered;
      });

      if (fragments.length === 0) break;
    }

    return fragments;
  });
}

/**
 * Remove placeholder-covered intervals from detector entities.
 *
 * Entity offsets stay relative to the original text. A partial overlap can
 * therefore produce both a left and a right fragment with the original type
 * and score.
 */
export function subtractPlaceholderOverlaps(
  text: string,
  entities: PIIEntity[],
  knownPlaceholders: readonly string[],
): PIIEntity[] {
  if (entities.length === 0 || knownPlaceholders.length === 0) return entities;

  const placeholders = placeholderSpans(text, knownPlaceholders);
  if (placeholders.length === 0) return entities;

  return subtractProtectedSpans(entities, placeholders);
}

/**
 * Internal helper accepting a precomputed UTF-16LE SHA-256 hex digest of `text` so callers
 * that already hashed `text` (e.g. `PIIDetector.analyzeRequest`) avoid hashing large
 * spans twice. Always recomputes allowlist and request-scoped `knownPlaceholders`.
 */
export function findDenylistedEntitiesWithTextHash(
  text: string,
  denylist: DenylistPattern[],
  knownPlaceholders: readonly string[] = [],
  allowlist: AllowlistPattern[] = [],
  textHash?: string,
  options?: FindDenylistOptions,
): PIIEntity[] {
  if (denylist.length === 0 || !text) return [];

  const currentRevision = syncFilterConfigRevision();
  const index = getCompiledDenylistIndex(denylist);
  const useCache =
    index.useAutomaton &&
    options?.cache !== false &&
    (options?.expectedRevision === undefined || options.expectedRevision === currentRevision);

  let rawMatches: PIIEntity[] | undefined;
  if (useCache) {
    const resolvedTextHash = textHash ?? computeUtf16TextHash(text);
    const cacheKey = createHash("sha256")
      .update(JSON.stringify(["denylist-raw-v2", index.digest, text.length, resolvedTextHash]))
      .digest("hex");
    rawMatches = readRawDenylistCache(cacheKey);
    if (rawMatches === undefined) {
      rawMatches = scanRawDenylist(text, index);
      writeRawDenylistCache(cacheKey, rawMatches, options?.expectedRevision ?? currentRevision);
    }
  } else {
    rawMatches = scanRawDenylist(text, index);
  }

  if (rawMatches.length === 0) return [];
  const filtered = filterExactAllowlistedEntities(text, rawMatches, allowlist);
  return subtractPlaceholderOverlaps(text, filtered, knownPlaceholders);
}

export function findDenylistedEntities(
  text: string,
  denylist: DenylistPattern[],
  knownPlaceholders: readonly string[] = [],
  allowlist: AllowlistPattern[] = [],
  options?: FindDenylistOptions,
): PIIEntity[] {
  return findDenylistedEntitiesWithTextHash(
    text,
    denylist,
    knownPlaceholders,
    allowlist,
    undefined,
    options,
  );
}

// Additive merge: a denylist match extends coverage but never shrinks an overlapping detector span; overlaps become their union and the detector type wins.
export function mergeDenylistEntities(detected: PIIEntity[], denylisted: PIIEntity[]): PIIEntity[] {
  if (denylisted.length === 0) return detected;

  const resolvedDetector = resolveConflicts(detected);
  const tagged = [
    ...resolvedDetector.map((e) => ({ e, forced: false })),
    ...denylisted.map((e) => ({ e, forced: true })),
  ].sort((a, b) => a.e.start - b.e.start);

  const result: { e: PIIEntity; forced: boolean }[] = [];
  for (const item of tagged) {
    const last = result[result.length - 1];
    if (last && overlaps(item.e, last.e)) {
      last.e = {
        entity_type: last.forced && !item.forced ? item.e.entity_type : last.e.entity_type,
        start: last.e.start,
        end: Math.max(last.e.end, item.e.end),
        score: Math.max(last.e.score, item.e.score),
      };
      last.forced = last.forced && item.forced;
    } else {
      result.push({ e: { ...item.e }, forced: item.forced });
    }
  }

  return result.map((r) => r.e);
}

const ASCII_WORD_RE = /^[A-Za-z0-9_]$/;

function isAsciiWordChar(char: string | undefined): boolean {
  return char !== undefined && ASCII_WORD_RE.test(char);
}

function hasAsciiTokenBoundaries(text: string, start: number, end: number): boolean {
  if (start >= end) return false;
  const leftOk = !isAsciiWordChar(text[start]) || start === 0 || !isAsciiWordChar(text[start - 1]);
  const rightOk =
    !isAsciiWordChar(text[end - 1]) || end === text.length || !isAsciiWordChar(text[end]);
  return leftOk && rightOk;
}

function containsBoundedLiteral(haystack: string, needle: string): boolean {
  if (!needle) return false;
  if (haystack === needle) return true;
  if (needle.length >= haystack.length) return false;

  const checkLeftBoundary = isAsciiWordChar(needle[0]);
  const checkRightBoundary = isAsciiWordChar(needle[needle.length - 1]);

  let index = haystack.indexOf(needle);
  while (index !== -1) {
    const leftOk = !checkLeftBoundary || index === 0 || !isAsciiWordChar(haystack[index - 1]);
    const end = index + needle.length;
    const rightOk =
      !checkRightBoundary || end === haystack.length || !isAsciiWordChar(haystack[end]);
    if (leftOk && rightOk) {
      return true;
    }
    index = haystack.indexOf(needle, index + 1);
  }

  return false;
}

// Benign pure-lowercase code identifiers and relative source paths that NER models
// occasionally misclassify as COMMON_SECRET near words like `secret` or `token`
// (e.g. `config.secrets_detection.scan_roles`, `kanban_task_status_transition`,
// `src/pii/filters.ts`). Anything containing uppercase letters, known secret prefixes,
// overly long unbroken identifier segments, or high-digit token runs is NEVER exempted.
const BENIGN_COMMON_SECRET_DOTTED_RE = /^[a-z][a-z_]{0,31}(?:\.[a-z][a-z_]{0,31})+$/;
const BENIGN_COMMON_SECRET_SNAKE_RE = /^[a-z]{1,16}(?:_[a-z]{1,16}){2,}$/;
const BENIGN_COMMON_SECRET_SOURCE_PATH_RE =
  /^(?:[a-z][a-z0-9._-]{0,31}\/){1,8}[a-z][a-z0-9._-]{0,48}\.(?:ts|tsx|js|jsx|mjs|cjs|py|go|rs|java|kt|swift|rb|php|sh|bash|zsh|md|mdx|json|ya?ml|toml|sql|css|scss|html|xml|vue|svelte|c|cc|cpp|h|hpp)$/;
const KNOWN_SECRET_PREFIX_RE =
  /^(?:sk|pk|rk|gh[pousr]|github_pat|glpat|whsec|xox[baprs]|npm|pypi|hf)[-_]/i;
const LONG_UNBROKEN_ALPHA_RUN_RE = /[a-z]{25,}/;
const HIGH_DIGIT_TOKEN_RUN_RE = /(?=(?:[a-z]*\d){4})[a-z0-9]{12,}/;

export function isBenignCommonSecretCodeIdentifier(detectedText: string): boolean {
  if (KNOWN_SECRET_PREFIX_RE.test(detectedText)) return false;
  if (BENIGN_COMMON_SECRET_DOTTED_RE.test(detectedText)) {
    const segments = detectedText.split(".");
    return !segments.some(
      (segment) => KNOWN_SECRET_PREFIX_RE.test(segment) || LONG_UNBROKEN_ALPHA_RUN_RE.test(segment),
    );
  }
  if (BENIGN_COMMON_SECRET_SNAKE_RE.test(detectedText)) return true;
  if (
    !detectedText.includes("..") &&
    !detectedText.includes("//") &&
    BENIGN_COMMON_SECRET_SOURCE_PATH_RE.test(detectedText)
  ) {
    const segments = detectedText.split("/");
    return !segments.some(
      (segment) => KNOWN_SECRET_PREFIX_RE.test(segment) || HIGH_DIGIT_TOKEN_RUN_RE.test(segment),
    );
  }
  return false;
}

export function filterAllowlistedEntities(
  text: string,
  entities: PIIEntity[],
  allowlist: AllowlistPattern[],
): PIIEntity[] {
  return entities.filter((entity) => {
    if (isStrictCommercialEntity(entity)) return true;
    if (!hasAsciiTokenBoundaries(text, entity.start, entity.end)) return true;
    const detectedText = text.slice(entity.start, entity.end);
    if (
      entity.entity_type === "COMMON_SECRET" &&
      isBenignCommonSecretCodeIdentifier(detectedText)
    ) {
      return false;
    }
    if (allowlist.length === 0) return true;
    return !allowlist.some(({ pattern, regex }) => {
      if (regex) {
        return getCompiledAnchoredAllowlistRegex(pattern).test(detectedText);
      }
      return detectedText === pattern || containsBoundedLiteral(pattern, detectedText);
    });
  });
}

export function filterExactAllowlistedEntities(
  text: string,
  entities: PIIEntity[],
  allowlist: AllowlistPattern[],
): PIIEntity[] {
  if (allowlist.length === 0) return entities;

  return entities.filter((entity) => {
    if (!hasAsciiTokenBoundaries(text, entity.start, entity.end)) return true;
    const detectedText = text.slice(entity.start, entity.end);
    return !allowlist.some(({ pattern, regex }) => {
      if (regex) {
        return getCompiledAnchoredAllowlistRegex(pattern).test(detectedText);
      }
      return detectedText === pattern;
    });
  });
}
