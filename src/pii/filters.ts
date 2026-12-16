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

function findLiteralMatches(text: string, pattern: string, type: string): PIIEntity[] {
  const matches: PIIEntity[] = [];
  let index = text.indexOf(pattern);

  while (index !== -1) {
    matches.push({
      entity_type: type,
      start: index,
      end: index + pattern.length,
      score: DENYLIST_MATCH_SCORE,
    });
    index = text.indexOf(pattern, index + pattern.length);
  }

  return matches;
}

function findRegexMatches(
  text: string,
  pattern: string,
  type: string,
  caseInsensitive = false,
): PIIEntity[] {
  const regex = new RegExp(pattern, caseInsensitive ? "gi" : "g");
  const matches: PIIEntity[] = [];

  for (const match of text.matchAll(regex)) {
    if (match.index === undefined || match[0].length === 0) continue;
    matches.push({
      entity_type: type,
      start: match.index,
      end: match.index + match[0].length,
      score: DENYLIST_MATCH_SCORE,
    });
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

export function findDenylistedEntities(
  text: string,
  denylist: DenylistPattern[],
  knownPlaceholders: readonly string[] = [],
  allowlist: AllowlistPattern[] = [],
): PIIEntity[] {
  if (denylist.length === 0 || !text) return [];

  const matches = denylist.flatMap(({ pattern, type, regex, case_insensitive }) =>
    regex
      ? findRegexMatches(text, pattern, type, Boolean(case_insensitive))
      : findLiteralMatches(text, pattern, type),
  );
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

export function filterAllowlistedEntities(
  text: string,
  entities: PIIEntity[],
  allowlist: AllowlistPattern[],
): PIIEntity[] {
  if (allowlist.length === 0) return entities;

  return entities.filter((entity) => {
    if (isStrictCommercialEntity(entity)) return true;
    if (!hasAsciiTokenBoundaries(text, entity.start, entity.end)) return true;
    const detectedText = text.slice(entity.start, entity.end);
    return !allowlist.some(({ pattern, regex }) => {
      if (regex) {
        // Anchor to the whole entity so a partial match can't un-mask a larger detected span.
        return new RegExp(`^(?:${pattern})$`).test(detectedText);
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
        return new RegExp(`^(?:${pattern})$`).test(detectedText);
      }
      return detectedText === pattern;
    });
  });
}
