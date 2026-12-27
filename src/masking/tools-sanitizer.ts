/**
 * Protocol-aware description-only sanitizer for outbound `tools` definitions.
 *
 * Walks ONLY protocol-defined tool description locations (`tool.description`,
 * `tool.function.description`, and JSON Schema `parameters`/`input_schema`
 * keywords: `description`, `properties.*`, object `additionalProperties`,
 * `items`, `prefixItems`, `anyOf`/`oneOf`/`allOf`, `$defs`/`definitions`).
 * Never descends into `enum`, `const`, `default`, or `examples`.
 *
 * Runs every description string through the regular secrets + PII/CN-enterprise
 * + allowlist/denylist masking pipeline sharing the request's `piiMaskingContext`:
 * - Secrets -> `[REDACTED_<TYPE>]` (irreversible, never in restore map)
 * - PII, CN enterprise entities, and denylist terms -> masked into the SAME
 *   `piiMaskingContext` (restorable on response)
 * - Exact registered tool names (`tools[].name` / `tools[].function.name`) are
 *   protected from false masking; arbitrary `snake_case` tokens in prose are NOT.
 */

import type { AllowlistPattern, DenylistPattern, SecretsDetectionConfig } from "../config";
import {
  filterAllowlistedEntities,
  findDenylistedEntities,
  mergeDenylistEntities,
  type PIIEntity,
  subtractPlaceholderOverlaps,
  subtractProtectedSpans,
} from "../pii/filters";
import { mask as maskPII } from "../pii/mask";
import { detectSecrets } from "../secrets/detect";
import { maskSecrets } from "../secrets/mask";
import type { SecretEntityType } from "../secrets/patterns/types";
import {
  createPlaceholderContext,
  type MaskReplaceOptions,
  type PlaceholderContext,
} from "./context";

const HERMES_PROFILE_PATH_RE =
  /(?:~|(?:\.\.)|(?:\/[A-Za-z0-9._-]+){1,16})?\/\.hermes\/profiles\/[A-Za-z0-9_-](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9_-])?(\/)?/g;

const MAX_SCHEMA_DEPTH = 64;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function maskHermesProfilePaths(text: string): string {
  if (!text.includes("/.hermes/profiles/")) return text;
  return text.replace(
    HERMES_PROFILE_PATH_RE,
    (_match, slash: string | undefined) => `~/.hermes/profiles/[PROFILE]${slash ?? ""}`,
  );
}

function collectToolNames(tools: unknown[]): string[] {
  const names = new Set<string>();
  for (const item of tools) {
    if (!isRecord(item)) continue;
    if (typeof item.name === "string" && item.name) {
      names.add(item.name);
    }
    if (isRecord(item.function) && typeof item.function.name === "string" && item.function.name) {
      names.add(item.function.name);
    }
  }
  return [...names];
}

function isToolNameBoundaryChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 95 || // _
    code === 45 // -
  );
}

function findProtectedToolNameSpans(
  text: string,
  toolNames: readonly string[],
): Array<{ start: number; end: number }> {
  if (!text || toolNames.length === 0) return [];

  const spans: Array<{ start: number; end: number }> = [];
  for (const name of toolNames) {
    if (!name) continue;
    let index = text.indexOf(name);
    while (index !== -1) {
      const end = index + name.length;
      const leftOk = index === 0 || !isToolNameBoundaryChar(text.charCodeAt(index - 1));
      const rightOk = end === text.length || !isToolNameBoundaryChar(text.charCodeAt(end));
      if (leftOk && rightOk) {
        spans.push({ start: index, end });
        index = text.indexOf(name, end);
      } else {
        index = text.indexOf(name, index + 1);
      }
    }
  }

  return spans.sort((a, b) => a.start - b.start || a.end - b.end);
}

export interface ToolSanitizerOptions {
  allowlist?: AllowlistPattern[];
  denylist: DenylistPattern[];
  secretsConfig: SecretsDetectionConfig;
  piiContext?: PlaceholderContext;
  secretsContext?: PlaceholderContext;
  detectPII?: (text: string) => Promise<PIIEntity[]>;
  piiMaskOptions?: MaskReplaceOptions;
  secretsMaskOptions?: MaskReplaceOptions;
}

export interface ToolSanitizeResult<T> {
  request: T;
  changed: boolean;
  piiContext: PlaceholderContext;
  secretsContext: PlaceholderContext;
  piiEntities: PIIEntity[];
  secretTypes: SecretEntityType[];
}

interface SanitizeState {
  allowlist: AllowlistPattern[];
  denylist: DenylistPattern[];
  secretsConfig: SecretsDetectionConfig;
  piiContext: PlaceholderContext;
  secretsContext: PlaceholderContext;
  detectPII?: (text: string) => Promise<PIIEntity[]>;
  piiMaskOptions?: MaskReplaceOptions;
  secretsMaskOptions?: MaskReplaceOptions;
  protectedToolNames: string[];
  piiEntities: PIIEntity[];
  secretTypes: Set<SecretEntityType>;
}

async function sanitizeDescription(text: string, state: SanitizeState): Promise<string> {
  if (!text) return text;

  // 1. Mask local Hermes profile paths (with or without trailing slash)
  let out = maskHermesProfilePaths(text);

  // 2. Run regular secrets detection & masking (irreversible by default -> [REDACTED_<TYPE>])
  if (state.secretsConfig.enabled) {
    const sec = detectSecrets(out, { ...state.secretsConfig, action: "mask" });
    if (sec.locations && sec.locations.length > 0) {
      const maskedSec = maskSecrets(
        out,
        sec.locations,
        state.secretsContext,
        state.secretsMaskOptions,
      );
      out = maskedSec.masked;
      for (const match of sec.matches) {
        state.secretTypes.add(match.type);
      }
    }
  }

  // 3. Run regular PII / CN-enterprise / denylist detection & masking using the SAME piiContext
  const knownPlaceholders = [
    ...Object.keys(state.secretsContext.mapping),
    ...(state.secretsContext.irreversiblePlaceholders ?? []),
    ...Object.keys(state.piiContext.mapping),
    ...(state.piiContext.irreversiblePlaceholders ?? []),
    "~/.hermes/profiles/[PROFILE]",
    "[PROFILE]",
  ];
  const toolNameSpans = findProtectedToolNameSpans(out, state.protectedToolNames);

  const detectedPII = state.detectPII ? await state.detectPII(out) : [];
  const filteredPII = subtractProtectedSpans(
    subtractPlaceholderOverlaps(
      out,
      filterAllowlistedEntities(out, detectedPII, state.allowlist),
      knownPlaceholders,
    ),
    toolNameSpans,
  );

  const denylisted = subtractProtectedSpans(
    findDenylistedEntities(out, state.denylist, knownPlaceholders, state.allowlist),
    toolNameSpans,
  );

  const entitiesToMask = mergeDenylistEntities(filteredPII, denylisted);
  if (entitiesToMask.length > 0) {
    const maskedPII = maskPII(out, entitiesToMask, state.piiContext, state.piiMaskOptions);
    out = maskedPII.masked;
    state.piiEntities.push(...entitiesToMask);
  }

  return out;
}

async function sanitizeSchemaArray(
  items: unknown[],
  state: SanitizeState,
  depth: number,
): Promise<{ value: unknown[]; changed: boolean }> {
  let changed = false;
  const next = await Promise.all(
    items.map(async (item) => {
      if (!isRecord(item)) return item;
      const res = await sanitizeJsonSchema(item, state, depth + 1);
      if (res.changed) changed = true;
      return res.value;
    }),
  );
  return { value: changed ? next : items, changed };
}

async function sanitizeSchemaMap(
  record: Record<string, unknown>,
  state: SanitizeState,
  depth: number,
): Promise<{ value: Record<string, unknown>; changed: boolean }> {
  let changed = false;
  const next: Record<string, unknown> = { ...record };
  for (const [key, val] of Object.entries(record)) {
    if (!isRecord(val)) continue;
    const res = await sanitizeJsonSchema(val, state, depth + 1);
    if (res.changed) {
      changed = true;
      next[key] = res.value;
    }
  }
  return { value: changed ? next : record, changed };
}

/**
 * Walks ONLY protocol-defined JSON Schema locations where natural-language
 * `description` strings live. Never descends into `enum`, `const`, `default`,
 * or `examples`.
 */
async function sanitizeJsonSchema(
  schema: Record<string, unknown>,
  state: SanitizeState,
  depth = 0,
): Promise<{ value: Record<string, unknown>; changed: boolean }> {
  if (depth > MAX_SCHEMA_DEPTH) {
    return { value: schema, changed: false };
  }

  let changed = false;
  const next: Record<string, unknown> = { ...schema };

  if (typeof schema.description === "string") {
    const cleaned = await sanitizeDescription(schema.description, state);
    if (cleaned !== schema.description) {
      next.description = cleaned;
      changed = true;
    }
  }

  if (isRecord(schema.properties)) {
    const res = await sanitizeSchemaMap(schema.properties, state, depth);
    if (res.changed) {
      next.properties = res.value;
      changed = true;
    }
  }

  if (isRecord(schema.additionalProperties)) {
    const res = await sanitizeJsonSchema(schema.additionalProperties, state, depth + 1);
    if (res.changed) {
      next.additionalProperties = res.value;
      changed = true;
    }
  }

  if (isRecord(schema.items)) {
    const res = await sanitizeJsonSchema(schema.items, state, depth + 1);
    if (res.changed) {
      next.items = res.value;
      changed = true;
    }
  } else if (Array.isArray(schema.items)) {
    const res = await sanitizeSchemaArray(schema.items, state, depth);
    if (res.changed) {
      next.items = res.value;
      changed = true;
    }
  }

  if (Array.isArray(schema.prefixItems)) {
    const res = await sanitizeSchemaArray(schema.prefixItems, state, depth);
    if (res.changed) {
      next.prefixItems = res.value;
      changed = true;
    }
  }

  for (const combiner of ["anyOf", "oneOf", "allOf"] as const) {
    const branches = schema[combiner];
    if (Array.isArray(branches)) {
      const res = await sanitizeSchemaArray(branches, state, depth);
      if (res.changed) {
        next[combiner] = res.value;
        changed = true;
      }
    }
  }

  for (const defsKey of ["$defs", "definitions"] as const) {
    const defs = schema[defsKey];
    if (isRecord(defs)) {
      const res = await sanitizeSchemaMap(defs, state, depth);
      if (res.changed) {
        next[defsKey] = res.value;
        changed = true;
      }
    }
  }

  return { value: changed ? next : schema, changed };
}

async function sanitizeToolEntry(
  tool: unknown,
  state: SanitizeState,
): Promise<{ value: unknown; changed: boolean }> {
  if (!isRecord(tool)) return { value: tool, changed: false };

  let changed = false;
  const next: Record<string, unknown> = { ...tool };

  if (typeof tool.description === "string") {
    const cleaned = await sanitizeDescription(tool.description, state);
    if (cleaned !== tool.description) {
      next.description = cleaned;
      changed = true;
    }
  }

  for (const schemaKey of ["parameters", "input_schema"] as const) {
    const schema = tool[schemaKey];
    if (isRecord(schema)) {
      const res = await sanitizeJsonSchema(schema, state, 0);
      if (res.changed) {
        next[schemaKey] = res.value;
        changed = true;
      }
    }
  }

  if (isRecord(tool.function)) {
    const fn = tool.function;
    let fnChanged = false;
    const nextFn: Record<string, unknown> = { ...fn };

    if (typeof fn.description === "string") {
      const cleaned = await sanitizeDescription(fn.description, state);
      if (cleaned !== fn.description) {
        nextFn.description = cleaned;
        fnChanged = true;
      }
    }

    for (const schemaKey of ["parameters", "input_schema"] as const) {
      const schema = fn[schemaKey];
      if (isRecord(schema)) {
        const res = await sanitizeJsonSchema(schema, state, 0);
        if (res.changed) {
          nextFn[schemaKey] = res.value;
          fnChanged = true;
        }
      }
    }

    if (fnChanged) {
      next.function = nextFn;
      changed = true;
    }
  }

  return { value: changed ? next : tool, changed };
}

export async function sanitizeOutboundToolDescriptions<T extends Record<string, unknown>>(
  request: T,
  options: ToolSanitizerOptions,
): Promise<ToolSanitizeResult<T>> {
  const piiContext = options.piiContext ?? createPlaceholderContext();
  const secretsContext = options.secretsContext ?? createPlaceholderContext();

  const rawTools = request.tools;
  if (!Array.isArray(rawTools) || rawTools.length === 0) {
    return {
      request,
      changed: false,
      piiContext,
      secretsContext,
      piiEntities: [],
      secretTypes: [],
    };
  }

  const state: SanitizeState = {
    allowlist: options.allowlist ?? [],
    denylist: options.denylist,
    secretsConfig: options.secretsConfig,
    piiContext,
    secretsContext,
    detectPII: options.detectPII,
    piiMaskOptions: options.piiMaskOptions,
    secretsMaskOptions: options.secretsMaskOptions,
    protectedToolNames: collectToolNames(rawTools),
    piiEntities: [],
    secretTypes: new Set<SecretEntityType>(),
  };

  let anyChanged = false;
  const nextTools: unknown[] = [];
  for (const tool of rawTools) {
    const res = await sanitizeToolEntry(tool, state);
    if (res.changed) anyChanged = true;
    nextTools.push(res.value);
  }

  return {
    request: anyChanged ? { ...request, tools: nextTools } : request,
    changed: anyChanged,
    piiContext,
    secretsContext,
    piiEntities: state.piiEntities,
    secretTypes: [...state.secretTypes],
  };
}
