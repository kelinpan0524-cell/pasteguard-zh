import type { PatternDetector, SecretLocation, SecretsMatch } from "./types";
import { detectPattern } from "./utils";

// Precompiled global regexes and provably sound ASCII pre-checks (avoid scanning every
// identifier run with `{0,128}` when the required suffix or URL marker is absent).
const ENV_PASSWORD_PRECHECK_RE = /password|_pwd/i;
const ENV_PASSWORD_PATTERN =
  /[A-Za-z_][A-Za-z0-9_]{0,128}(?:PASSWORD|_PWD)\s*[=:]\s*['"]?[^\s'"]{8,}['"]?/gi;

const ENV_SECRET_PRECHECK_RE = /_secret/i;
const ENV_SECRET_PATTERN = /[A-Za-z_][A-Za-z0-9_]{0,128}_SECRET\s*[=:]\s*['"]?[^\s'"]{8,}['"]?/gi;

const CONNECTION_STRING_PATTERN =
  /(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqps?):\/\/[^:@\s]*:[^@\s]+@[^\s'"]+/gi;

/**
 * Environment variables detector
 *
 * Detects:
 * - ENV_PASSWORD: Password variables (_PASSWORD, _PWD suffix with 8+ char values)
 * - ENV_SECRET: Secret variables (_SECRET suffix with 8+ char values)
 * - CONNECTION_STRING: Database URLs with embedded passwords (user:pass@host)
 */
export const envVarsDetector: PatternDetector = {
  patterns: ["ENV_PASSWORD", "ENV_SECRET", "CONNECTION_STRING"],

  detect(text: string, enabledTypes: Set<string>) {
    const matches: SecretsMatch[] = [];
    const locations: SecretLocation[] = [];

    // Environment variable password patterns: _PASSWORD or _PWD suffix with value (8+ chars)
    // Case-insensitive for variable name, supports = and : assignment, quoted/unquoted values
    // The variable-name run is length-bounded ({0,128}) so a long, non-matching
    // run of word characters cannot force quadratic backtracking (ReDoS); real
    // env var names are far shorter than this bound.
    if (enabledTypes.has("ENV_PASSWORD") && ENV_PASSWORD_PRECHECK_RE.test(text)) {
      detectPattern(text, ENV_PASSWORD_PATTERN, "ENV_PASSWORD", matches, locations);
    }

    // Environment variable secret patterns: _SECRET suffix with value (8+ chars)
    // Case-insensitive for variable name, supports = and : assignment, quoted/unquoted values
    // The variable-name run is length-bounded ({0,128}) to prevent quadratic
    // backtracking (ReDoS) on long non-matching word-character runs.
    if (enabledTypes.has("ENV_SECRET") && ENV_SECRET_PRECHECK_RE.test(text)) {
      detectPattern(text, ENV_SECRET_PATTERN, "ENV_SECRET", matches, locations);
    }

    // Database connection strings with embedded passwords (user:password@host format)
    // Supports: postgres, postgresql, mysql, mariadb, mongodb, mongodb+srv, redis, amqp, amqps
    if (enabledTypes.has("CONNECTION_STRING") && text.includes("://") && text.includes("@")) {
      detectPattern(text, CONNECTION_STRING_PATTERN, "CONNECTION_STRING", matches, locations);
    }

    return {
      detected: matches.length > 0,
      matches,
      locations: locations.length > 0 ? locations : undefined,
    };
  },
};
