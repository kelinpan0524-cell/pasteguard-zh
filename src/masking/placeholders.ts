import { createHmac, randomBytes } from "node:crypto";

/**
 * Placeholder constants and utilities
 */

export const PLACEHOLDER_DELIMITERS = {
  start: "[[",
  end: "]]",
} as const;

/** PII placeholder format: [[TYPE_N]] e.g. [[PERSON_1]], [[EMAIL_ADDRESS_2]] */
export const PII_PLACEHOLDER_FORMAT = "[[{TYPE}_{N}]]";

/** Secrets placeholder format: [[TYPE_N]] e.g. [[API_KEY_SK_1]] */
export const SECRET_PLACEHOLDER_FORMAT = "[[{N}]]";

let processHashSalt: Buffer | null = null;

export function isHashSaltConfigured(): boolean {
  return Boolean((process.env.PASTEGUARD_HASH_SALT || "").trim());
}

function getHashSalt(): Buffer {
  if (processHashSalt) return processHashSalt;
  const envSalt = (process.env.PASTEGUARD_HASH_SALT || "").trim();
  processHashSalt = envSalt ? Buffer.from(envSalt, "utf-8") : randomBytes(32);
  return processHashSalt;
}

/**
 * Generates a deterministic keyed-hash placeholder (Magpie-inspired) so the
 * same sensitive value maps to the same placeholder across turns, preserving
 * upstream Prompt Caching while never revealing the raw value.
 */
export function generateStablePlaceholder(type: string, originalValue: string, hexLen = 6): string {
  const digest = createHmac("sha256", getHashSalt())
    .update(`${type}\0${originalValue}`)
    .digest("hex")
    .slice(0, hexLen);
  return `[[${type}_${digest}]]`;
}

/**
 * Generates a single-bracket irreversible placeholder for secret entities
 * (`COMMON_SECRET` and `SecretEntityTypes`).
 * Never added to restore maps and never unmasked on responses.
 */
export function generateIrreversiblePlaceholder(type: string): string {
  return `[REDACTED_${type}]`;
}

/**
 * Generates a placeholder string from the format
 */
export function generatePlaceholder(format: string, type: string, count: number): string {
  return format.replace("{TYPE}", type).replace("{N}", String(count));
}

/**
 * Generates a secret placeholder string
 * {N} is replaced with TYPE_COUNT e.g. API_KEY_SK_1
 */
export function generateSecretPlaceholder(type: string, count: number): string {
  return SECRET_PLACEHOLDER_FORMAT.replace("{N}", `${type}_${count}`);
}

// Maximum body length between "[[" and "]]" (including an optional first "]"
// when closing "]]" is split across streaming chunks).
const PARTIAL_PLACEHOLDER_BODY_RE = /^[A-Za-z0-9_-]{0,96}\]?$/;

/**
 * Streaming buffer helper - finds safe position to process text
 * that may contain partial placeholders
 *
 * Returns the position where it's safe to split, or -1 if entire string is safe
 */
export function findPartialPlaceholderStart(text: string): number {
  const { start, end } = PLACEHOLDER_DELIMITERS;
  const placeholderStart = text.lastIndexOf(start);

  // An opened "[[" with no closing "]]" after it is only a partial placeholder
  // while the trailing characters can still form a valid placeholder body.
  if (placeholderStart !== -1 && !text.slice(placeholderStart).includes(end)) {
    const suffix = text.slice(placeholderStart + start.length);
    if (PARTIAL_PLACEHOLDER_BODY_RE.test(suffix)) {
      return placeholderStart;
    }
  }

  // A trailing "[" may be the first half of a "[[" that completes in the next chunk.
  if (text.endsWith(start.slice(0, 1))) {
    return text.length - 1;
  }

  return -1; // Entire string is safe to emit
}
