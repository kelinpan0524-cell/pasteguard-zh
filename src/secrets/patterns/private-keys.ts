import type {
  PatternDetector,
  SecretLocation,
  SecretsDetectionResult,
  SecretsMatch,
} from "./types";
import { detectPattern } from "./utils";

const OPENSSH_KEY_HEADER = "-----BEGIN OPENSSH PRIVATE KEY-----";
const RSA_KEY_HEADER = "-----BEGIN RSA PRIVATE KEY-----";
const PRIVATE_KEY_HEADER = "-----BEGIN PRIVATE KEY-----";
const ENCRYPTED_KEY_HEADER = "-----BEGIN ENCRYPTED PRIVATE KEY-----";

const OPENSSH_PATTERN =
  /-----BEGIN OPENSSH PRIVATE KEY-----[\s\S]*?-----END OPENSSH PRIVATE KEY-----/g;
const RSA_PATTERN = /-----BEGIN RSA PRIVATE KEY-----[\s\S]*?-----END RSA PRIVATE KEY-----/g;
const PRIVATE_KEY_PATTERN = /-----BEGIN PRIVATE KEY-----[\s\S]*?-----END PRIVATE KEY-----/g;
const ENCRYPTED_PATTERN =
  /-----BEGIN ENCRYPTED PRIVATE KEY-----[\s\S]*?-----END ENCRYPTED PRIVATE KEY-----/g;

/**
 * Private keys detector
 *
 * Detects:
 * - OPENSSH_PRIVATE_KEY: OpenSSH format (-----BEGIN OPENSSH PRIVATE KEY-----)
 * - PEM_PRIVATE_KEY: PEM formats (RSA, PRIVATE KEY, ENCRYPTED PRIVATE KEY)
 */
export const privateKeysDetector: PatternDetector = {
  patterns: ["OPENSSH_PRIVATE_KEY", "PEM_PRIVATE_KEY"],

  detect(text: string, enabledTypes: Set<string>): SecretsDetectionResult {
    // Provably exact pre-check: all private-key patterns are case-sensitive and begin with `-----BEGIN `.
    if (!text.includes("-----BEGIN ")) {
      return { detected: false, matches: [] };
    }

    const matches: SecretsMatch[] = [];
    const locations: SecretLocation[] = [];

    // OpenSSH private key pattern
    if (enabledTypes.has("OPENSSH_PRIVATE_KEY") && text.includes(OPENSSH_KEY_HEADER)) {
      detectPattern(text, OPENSSH_PATTERN, "OPENSSH_PRIVATE_KEY", matches, locations);
    }

    // PEM private key patterns
    if (enabledTypes.has("PEM_PRIVATE_KEY")) {
      // Track all matched positions to avoid double counting
      const matchedPositions = new Set<number>();

      // RSA PRIVATE KEY
      if (text.includes(RSA_KEY_HEADER)) {
        detectPattern(text, RSA_PATTERN, "PEM_PRIVATE_KEY", matches, locations, matchedPositions);
      }

      // Remove PEM_PRIVATE_KEY from matches to accumulate all PEM types together
      const pemMatch = matches.find((m) => m.type === "PEM_PRIVATE_KEY");
      if (pemMatch) {
        matches.splice(matches.indexOf(pemMatch), 1);
      }
      let totalPemCount = pemMatch?.count || 0;

      // PRIVATE KEY (generic) - exclude RSA matches
      if (text.includes(PRIVATE_KEY_HEADER)) {
        const tempMatches: SecretsMatch[] = [];
        detectPattern(
          text,
          PRIVATE_KEY_PATTERN,
          "PEM_PRIVATE_KEY",
          tempMatches,
          locations,
          matchedPositions,
        );
        totalPemCount += tempMatches[0]?.count || 0;
      }

      // ENCRYPTED PRIVATE KEY
      if (text.includes(ENCRYPTED_KEY_HEADER)) {
        const tempMatches2: SecretsMatch[] = [];
        detectPattern(
          text,
          ENCRYPTED_PATTERN,
          "PEM_PRIVATE_KEY",
          tempMatches2,
          locations,
          matchedPositions,
        );
        totalPemCount += tempMatches2[0]?.count || 0;
      }

      if (totalPemCount > 0) {
        matches.push({ type: "PEM_PRIVATE_KEY", count: totalPemCount });
      }
    }

    return {
      detected: matches.length > 0,
      matches,
      locations: locations.length > 0 ? locations : undefined,
    };
  },
};
