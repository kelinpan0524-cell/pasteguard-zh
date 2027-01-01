import type { PatternDetector, SecretLocation, SecretsMatch } from "./types";
import { detectPattern } from "./utils";

// Pure lowercase multi-segment snake_case OR kebab-case identifiers starting with `sk_` or `sk-`
// (e.g. `sk_check_kanban_task_status_flag`, `sk-deploy-verification-checklist`) are not API keys.
// Known vendor prefixes (`sk-proj-`, `sk-ant-`, `sk-svcacct-`, `sk-admin-`, `sk-or-`,
// `sk_live_`, `sk_test_`, `sk-live-`, `sk-test-`) and any candidate containing digits,
// uppercase letters, mixed separators, or a long unbroken segment
// (e.g. RevenueCat `sk_abcdefghijklmnopqrstuvwx`) are NEVER exempted.
const BENIGN_SK_IDENTIFIER_RE = /^(?:sk(?:_[a-z]{1,14}){3,}|sk(?:-[a-z]{1,14}){3,})$/;
const KNOWN_SK_VENDOR_PREFIX_RE = /^sk[-_](?:live|test|proj|ant|svcacct|admin|or)[-_]/;

// Precompiled global regexes (matchAll clones RegExp state per call, so module-scope is safe).
const SK_PATTERN = /(?<![a-z0-9_-])sk[-_][a-zA-Z0-9_-]{20,}/g;
const AWS_PATTERN = /(?<![A-Za-z0-9_-])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])/g;
const GITHUB_PATTERN = /(?<![A-Za-z0-9_-])gh[pousr]_[a-zA-Z0-9]{36,}/g;

export function isBenignSkIdentifier(candidate: string): boolean {
  if (!BENIGN_SK_IDENTIFIER_RE.test(candidate)) return false;
  return !KNOWN_SK_VENDOR_PREFIX_RE.test(candidate);
}

function mayContainGithubToken(text: string): boolean {
  return (
    text.includes("ghp_") ||
    text.includes("gho_") ||
    text.includes("ghu_") ||
    text.includes("ghs_") ||
    text.includes("ghr_")
  );
}

/**
 * API keys detector
 *
 * Detects:
 * - API_KEY_SK: Secret keys with sk- or sk_ prefix (OpenAI, Anthropic, Stripe, RevenueCat)
 * - API_KEY_AWS: AWS Access Keys (AKIA...)
 * - API_KEY_GITHUB: GitHub tokens (ghp_, gho_, ghu_, ghs_, ghr_)
 */
export const apiKeysDetector: PatternDetector = {
  patterns: ["API_KEY_SK", "API_KEY_AWS", "API_KEY_GITHUB"],

  detect(text: string, enabledTypes: Set<string>) {
    const matches: SecretsMatch[] = [];
    const locations: SecretLocation[] = [];

    // Secret keys with sk- or sk_ prefix (requiring a non-lowercase-identifier left boundary so
    // identifiers like `task_...`, `mask_...`, `disk_...`, `subtask-...` cannot match, while
    // uppercase-prefixed pasted tokens like `CTRsk-...` still match and benign `Ask_...`
    // snake_case identifiers remain filtered by `isBenignSkIdentifier`):
    // - OpenAI: sk-proj-... (48+ chars)
    // - Anthropic: sk-ant-api03-... (~100 chars)
    // - Stripe: sk_test_..., sk_live_... (24-32 chars after prefix)
    // - RevenueCat, Moyasar: sk_... (various lengths)
    // Provably exact pre-check: SK_PATTERN is case-sensitive and requires literal `sk-` or `sk_`.
    if (enabledTypes.has("API_KEY_SK") && (text.includes("sk-") || text.includes("sk_"))) {
      let count = 0;
      for (const match of text.matchAll(SK_PATTERN)) {
        if (match.index === undefined) continue;
        if (isBenignSkIdentifier(match[0])) continue;
        count++;
        locations.push({
          start: match.index,
          end: match.index + match[0].length,
          type: "API_KEY_SK",
        });
      }
      if (count > 0) {
        matches.push({ type: "API_KEY_SK", count });
      }
    }

    // AWS access keys: AKIA followed by 16 uppercase alphanumeric chars.
    // Provably exact pre-check: AWS_PATTERN is case-sensitive and requires literal `AKIA`.
    if (enabledTypes.has("API_KEY_AWS") && text.includes("AKIA")) {
      detectPattern(text, AWS_PATTERN, "API_KEY_AWS", matches, locations);
    }

    // GitHub tokens: ghp_, gho_, ghu_, ghs_, ghr_ followed by 36+ alphanumeric chars.
    // Provably exact pre-check: GITHUB_PATTERN is case-sensitive and requires one of the 5 prefixes.
    if (enabledTypes.has("API_KEY_GITHUB") && mayContainGithubToken(text)) {
      detectPattern(text, GITHUB_PATTERN, "API_KEY_GITHUB", matches, locations);
    }

    return {
      detected: matches.length > 0,
      matches,
      locations: locations.length > 0 ? locations : undefined,
    };
  },
};
