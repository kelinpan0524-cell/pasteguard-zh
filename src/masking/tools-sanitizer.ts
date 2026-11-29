/**
 * Magpie-inspired description-only sanitizer for outbound `tools` definitions.
 *
 * Masks secrets, local Hermes profile directory paths, and denylist terms ONLY
 * inside `"description"` string fields of `request.tools`, leaving tool names,
 * parameter keys, types, enums, and protocol structure completely intact so
 * agent tool-calling never breaks with HTTP 400.
 */

import type { DenylistPattern, SecretsDetectionConfig } from "../config";
import { findDenylistedEntities } from "../pii/detect";
import { detectSecrets } from "../secrets/detect";
import { resolveConflicts } from "./conflict-resolver";
import { generateIrreversiblePlaceholder } from "./placeholders";

const HERMES_PROFILE_PATH_RE =
  /(?:~|(?:\.\.)|(?:\/[A-Za-z0-9._-]+){1,4})?\/\.hermes\/profiles\/[A-Za-z0-9._-]{1,64}\//g;

const TOOL_IDENT_RE = /[a-z][a-z0-9]*(?:__?[a-z0-9]+)+/g;

function collectToolNames(tools: unknown[]): string[] {
  const names = new Set<string>();
  for (const item of tools) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    if (typeof rec.name === "string" && rec.name) {
      names.add(rec.name);
    }
    const fn = rec.function;
    if (fn && typeof fn === "object" && typeof (fn as Record<string, unknown>).name === "string") {
      names.add((fn as Record<string, unknown>).name as string);
    }
  }
  return [...names];
}

function sanitizeDescription(
  text: string,
  denylist: DenylistPattern[],
  secretsConfig: SecretsDetectionConfig,
  protectedTokens: readonly string[],
): string {
  if (!text) return text;

  // 1. Mask local Hermes profile paths (~/.hermes/profiles/<name>/ -> ~/.hermes/profiles/[PROFILE]/)
  let out = text.includes("/.hermes/profiles/")
    ? text.replace(HERMES_PROFILE_PATH_RE, "~/.hermes/profiles/[PROFILE]/")
    : text;

  // 2. Mask secrets irreversibly inside tool descriptions
  if (secretsConfig.enabled) {
    const sec = detectSecrets(out, { ...secretsConfig, action: "mask" });
    if (sec.locations && sec.locations.length > 0) {
      const sorted = [...sec.locations].sort((a, b) => b.start - a.start);
      for (const loc of sorted) {
        out =
          out.slice(0, loc.start) + generateIrreversiblePlaceholder(loc.type) + out.slice(loc.end);
      }
    }
  }

  // 3. Mask denylist matches inside descriptions while preserving snake_case tool identifiers
  if (denylist.length > 0) {
    const toolIdents = new Set<string>(protectedTokens);
    for (const m of out.matchAll(TOOL_IDENT_RE)) {
      if (m[0]) toolIdents.add(m[0]);
    }
    const hits = findDenylistedEntities(out, denylist, [...toolIdents]);
    if (hits.length > 0) {
      const resolved = resolveConflicts(hits).sort((a, b) => b.start - a.start);
      for (const hit of resolved) {
        out =
          out.slice(0, hit.start) +
          generateIrreversiblePlaceholder(hit.entity_type) +
          out.slice(hit.end);
      }
    }
  }

  return out;
}

export function sanitizeOutboundToolDescriptions<T extends Record<string, unknown>>(
  request: T,
  options: {
    denylist: DenylistPattern[];
    secretsConfig: SecretsDetectionConfig;
  },
): T {
  const rawTools = request.tools;
  if (!Array.isArray(rawTools) || rawTools.length === 0) {
    return request;
  }

  const protectedNames = collectToolNames(rawTools);
  let changed = false;

  const walk = (node: unknown): unknown => {
    if (Array.isArray(node)) {
      let arrChanged = false;
      const next = node.map((item) => {
        const w = walk(item);
        if (w !== item) arrChanged = true;
        return w;
      });
      if (arrChanged) changed = true;
      return arrChanged ? next : node;
    }

    if (node && typeof node === "object") {
      const rec = node as Record<string, unknown>;
      let objChanged = false;
      const next: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(rec)) {
        if (k === "description" && typeof v === "string") {
          const cleaned = sanitizeDescription(
            v,
            options.denylist,
            options.secretsConfig,
            protectedNames,
          );
          if (cleaned !== v) objChanged = true;
          next[k] = cleaned;
        } else {
          const w = walk(v);
          if (w !== v) objChanged = true;
          next[k] = w;
        }
      }
      if (objChanged) changed = true;
      return objChanged ? next : node;
    }

    return node;
  };

  const nextTools = walk(rawTools);
  if (!changed) return request;
  return { ...request, tools: nextTools };
}
