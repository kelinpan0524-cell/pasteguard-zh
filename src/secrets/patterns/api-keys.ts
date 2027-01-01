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

export function isBenignSkIdentifier(candidate: string): boolean {
  if (!BENIGN_SK_IDENTIFIER_RE.test(candidate)) return false;
  return !KNOWN_SK_VENDOR_PREFIX_RE.test(candidate);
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
    if (enabledTypes.has("API_KEY_SK")) {
      const skPattern = /(?<![a-z0-9_-])sk[-_][a-zA-Z0-9_-]{20,}/g;
      let count = 0;
      for (const match of text.matchAll(skPattern)) {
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

    // AWS access keys: AKIA followed by 16 uppercase alphanumeric chars
    if (enabledTypes.has("API_KEY_AWS")) {
      const awsPattern = /(?<![A-Za-z0-9_-])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])/g;
      detectPattern(text, awsPattern, "API_KEY_AWS", matches, locations);
    }

    // GitHub tokens: ghp_, gho_, ghu_, ghs_, ghr_ followed by 36+ alphanumeric chars
    if (enabledTypes.has("API_KEY_GITHUB")) {
      const githubPattern = /(?<![A-Za-z0-9_-])gh[pousr]_[a-zA-Z0-9]{36,}/g;
      detectPattern(text, githubPattern, "API_KEY_GITHUB", matches, locations);
    }

    return {
      detected: matches.length > 0,
      matches,
      locations: locations.length > 0 ? locations : undefined,
    };
  },
};
