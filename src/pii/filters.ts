import type { AllowlistPattern, DenylistPattern } from "../config";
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

interface CompiledDenylistRegex {
  regex: RegExp;
  caseInsensitive: boolean;
  anchor: string | null;
}

const compiledDenylistRegexCache = new Map<string, CompiledDenylistRegex>();
const compiledAnchoredAllowlistRegexCache = new Map<string, RegExp>();

function setBoundedCache<K, V>(cache: Map<K, V>, key: K, value: V): void {
  if (cache.size >= MAX_COMPILED_REGEX_CACHE) {
    const oldestKey = cache.keys().next().value;
    if (oldestKey !== undefined) {
      cache.delete(oldestKey);
    }
  }
  cache.set(key, value);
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
 * skip non-matching spans via SIMD `indexOf` instead of running character-by-character
 * lookbehind evaluation in JavaScriptCore/YARR.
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
  // `text.toLowerCase().indexOf(anchor.toLowerCase()) === -1` has zero false negatives.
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

/** @internal Exposed for unit tests to verify compilation/caching behavior. */
export function clearCompiledFilterCaches(): void {
  compiledDenylistRegexCache.clear();
  compiledAnchoredAllowlistRegexCache.clear();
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

export function findDenylistedEntities(
  text: string,
  denylist: DenylistPattern[],
  knownPlaceholders: readonly string[] = [],
  allowlist: AllowlistPattern[] = [],
): PIIEntity[] {
  if (denylist.length === 0 || !text) return [];

  const matches: PIIEntity[] = [];
  let lowerText: string | undefined;

  for (const { pattern, type, regex, case_insensitive } of denylist) {
    if (!regex) {
      findLiteralMatches(text, pattern, type, matches);
      continue;
    }

    const compiled = getCompiledDenylistRegex(pattern, Boolean(case_insensitive));
    if (compiled.anchor !== null) {
      if (compiled.caseInsensitive) {
        if (lowerText === undefined) lowerText = text.toLowerCase();
        if (lowerText.indexOf(compiled.anchor) === -1) continue;
      } else if (text.indexOf(compiled.anchor) === -1) {
        continue;
      }
    }

    findRegexMatches(text, compiled, type, matches);
  }

  const filtered = filterExactAllowlistedEntities(text, matches, allowlist);
  return subtractPlaceholderOverlaps(text, filtered, knownPlaceholders);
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
