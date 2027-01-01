import type { PatternDetector, SecretLocation, SecretsMatch } from "./types";
import { detectPattern } from "./utils";

const JWT_PATTERN = /eyJ[a-zA-Z0-9_-]{20,}\.eyJ[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{20,}/g;
const BEARER_PRECHECK_RE = /bearer\s/i;
const BEARER_PATTERN = /Bearer\s+([a-zA-Z0-9._-]{40,})/gi;

/**
 * Tokens detector
 *
 * Detects:
 * - JWT_TOKEN: JSON Web Tokens (eyJ...)
 * - BEARER_TOKEN: Bearer tokens in Authorization-style contexts
 */
export const tokensDetector: PatternDetector = {
  patterns: ["JWT_TOKEN", "BEARER_TOKEN"],

  detect(text: string, enabledTypes: Set<string>) {
    const matches: SecretsMatch[] = [];
    const locations: SecretLocation[] = [];

    // JWT tokens: three base64url segments separated by dots
    // Header starts with eyJ (base64 for {"...), minimum 20 chars per segment
    if (enabledTypes.has("JWT_TOKEN") && text.includes("eyJ")) {
      detectPattern(text, JWT_PATTERN, "JWT_TOKEN", matches, locations);
    }

    // Bearer tokens in Authorization-style contexts
    // Matches "Bearer " followed by a token (at least 40 chars to reduce placeholder matches)
    if (enabledTypes.has("BEARER_TOKEN") && BEARER_PRECHECK_RE.test(text)) {
      detectPattern(text, BEARER_PATTERN, "BEARER_TOKEN", matches, locations);
    }

    return {
      detected: matches.length > 0,
      matches,
      locations: locations.length > 0 ? locations : undefined,
    };
  },
};
