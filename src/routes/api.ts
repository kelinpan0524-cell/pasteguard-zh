/**
 * Generic masking API routes
 *
 * Provides standalone masking endpoints for clients that need to mask text
 * independently of the OpenAI/Anthropic proxy routes.
 */

import { createHash, timingSafeEqual } from "node:crypto";
import { type Context, Hono } from "hono";
import { z } from "zod";
import {
  type Config,
  getConfig,
  getEffectivePolicyToken,
  getEffectiveStrictAllPrices,
  reloadConfig,
  type SecretsDetectionConfig,
  setRuntimeStrictAllPrices,
} from "../config";
import { logRequest, normalizeRequestSource } from "../logging/logger";
import { createPlaceholderContext, type PlaceholderContext } from "../masking/context";
import {
  getConversationStore,
  syncConversationStoreWithConfig,
} from "../masking/conversation-store";
import { PLACEHOLDER_DELIMITERS } from "../masking/placeholders";
import {
  filterAllowlistedEntities,
  findDenylistedEntities,
  getPIIDetector,
  mergeDenylistEntities,
  subtractPlaceholderOverlaps,
} from "../pii/detect";
import { findLocalProfilePathEntities, subtractProtectedSpans } from "../pii/filters";
import { mask as maskPII } from "../pii/mask";
import { detectSecrets } from "../secrets/detect";
import { maskSecrets } from "../secrets/mask";
import { createLogData } from "./utils";

// Request schema
const MaskRequestSchema = z.object({
  // Reject blank text without trimming it: clients align `masked` against the original input.
  text: z.string().refine((text) => text.trim().length > 0, "text is required"),
  startFrom: z.record(z.string(), z.number()).optional(),
  // Optional server-side conversation state: placeholder mapping and counters
  // persist across requests that reuse the same ID (see masking/conversation-store.ts).
  conversation_id: z.string().min(1).max(256).optional(),
  detect: z.array(z.enum(["pii", "secrets"])).optional(),
  strict_all_prices: z.boolean().optional(),
});

const PolicyUpdateSchema = z.object({
  strict_all_prices: z.boolean(),
});

type MaskRequest = z.infer<typeof MaskRequestSchema>;

// Response types
interface MaskEntity {
  type: string;
  placeholder: string;
}

interface MaskResponse {
  masked: string;
  context: Record<string, string>;
  counters: Record<string, number>;
  entities: MaskEntity[];
}

/**
 * Extracts the entities that replaced text in the current request.
 *
 * `usedPlaceholders` holds every placeholder that replaced text during masking:
 * newly created ones, ones reused from an earlier request in the same
 * conversation, and irreversible `[REDACTED_<TYPE>]` secret placeholders.
 * Building the list from `usedPlaceholders` directly — instead of walking every
 * number up to each counter — keeps a large `startFrom` from turning this into
 * a per-request scan of the counter range.
 */
function parsePlaceholderForEntity(placeholder: string): {
  type: string;
  numericSort: number;
  suffix: string;
} {
  const irrevMatch = /^\[REDACTED_([A-Z0-9_]+)\]$/i.exec(placeholder);
  if (irrevMatch) {
    return { type: irrevMatch[1], numericSort: Number.MAX_SAFE_INTEGER, suffix: "" };
  }

  if (
    placeholder.startsWith(PLACEHOLDER_DELIMITERS.start) &&
    placeholder.endsWith(PLACEHOLDER_DELIMITERS.end)
  ) {
    const inner = placeholder.slice(
      PLACEHOLDER_DELIMITERS.start.length,
      -PLACEHOLDER_DELIMITERS.end.length,
    );
    const separator = inner.lastIndexOf("_");
    if (separator > 0) {
      const type = inner.slice(0, separator);
      const suffix = inner.slice(separator + 1);
      const numericSort = /^\d+$/.test(suffix) ? Number(suffix) : Number.MAX_SAFE_INTEGER;
      return { type, numericSort, suffix };
    }
  }

  return { type: "ENTITY", numericSort: Number.MAX_SAFE_INTEGER, suffix: placeholder };
}

function extractEntities(context: PlaceholderContext, usedPlaceholders: Set<string>): MaskEntity[] {
  const typeOrder = new Map<string, number>();
  for (const type of Object.keys(context.counters)) {
    typeOrder.set(type, typeOrder.size);
  }

  const entities: {
    type: string;
    placeholder: string;
    order: number;
    numericSort: number;
    suffix: string;
  }[] = [];

  for (const placeholder of usedPlaceholders) {
    const { type, numericSort, suffix } = parsePlaceholderForEntity(placeholder);
    entities.push({
      type,
      placeholder,
      order: typeOrder.get(type) ?? Number.MAX_SAFE_INTEGER,
      numericSort,
      suffix,
    });
  }

  entities.sort(
    (a, b) =>
      a.order - b.order || a.numericSort - b.numericSort || a.suffix.localeCompare(b.suffix),
  );
  return entities.map(({ type, placeholder }) => ({ type, placeholder }));
}

/**
 * POST /api/mask
 *
 * Masks PII and secrets in text. Returns context for client-side unmasking.
 */
type DetectorProvider = () => Pick<ReturnType<typeof getPIIDetector>, "detectPII">;

async function maskHandler(c: Context, getDetector: DetectorProvider) {
  const startTime = Date.now();
  const config = getConfig();
  const userAgent = c.req.header("user-agent") || null;
  const source = normalizeRequestSource("api", c.req.header("x-pasteguard-source"));

  // Parse and validate request
  const body = await c.req.json().catch(() => null);
  const parseResult = MaskRequestSchema.safeParse(body);

  if (!parseResult.success) {
    return c.json(
      {
        error: {
          message: "Invalid request",
          type: "validation_error",
          details: parseResult.error.issues.map((e) => ({
            path: e.path.join("."),
            message: e.message,
          })),
        },
      },
      400,
    );
  }

  const request: MaskRequest = parseResult.data;
  const detectTypes = request.detect || ["pii", "secrets"];
  const detectPII = detectTypes.includes("pii");
  const detectSecretsFlag = detectTypes.includes("secrets");

  // Initialize context with optional conversation state and startFrom counters
  let context = createPlaceholderContext();
  if (request.conversation_id && config.conversation_persistence.enabled) {
    // Reuse the conversation's existing context so values keep their
    // placeholder across requests. Masking mutates the context in place, so
    // the store (which owns the object) picks up the new state automatically.
    // When conversation persistence is disabled, conversation_id is ignored.
    context = getConversationStore().get(request.conversation_id);
  }
  if (request.startFrom) {
    for (const [type, count] of Object.entries(request.startFrom)) {
      // Only raise counters, never lower them: an existing conversation has
      // already assigned lower-numbered placeholders that must stay valid,
      // so a lower startFrom value is ignored.
      context.counters[type] = Math.max(context.counters[type] ?? 0, count);
    }
  }

  let maskedText = request.text;
  const allEntities: MaskEntity[] = [];
  // A placeholder can be reused across the secrets and PII steps; list each once.
  const listedPlaceholders = new Set<string>();
  const addEntities = (entities: MaskEntity[]) => {
    for (const entity of entities) {
      if (!listedPlaceholders.has(entity.placeholder)) {
        listedPlaceholders.add(entity.placeholder);
        allEntities.push(entity);
      }
    }
  };
  const piiEntityTypes: string[] = [];
  const secretTypes: string[] = [];
  let scanTimeMs = 0;

  // Secrets before PII (as in the provider routes): otherwise PII masks a connection string's "pass@host" as an email and the CONNECTION_STRING pattern can't match.
  if (detectSecretsFlag && config.secrets_detection.enabled) {
    try {
      // Create a config for detection (always use mask action for API)
      const secretsConfig: SecretsDetectionConfig = {
        enabled: true,
        action: "mask",
        entities: config.secrets_detection.entities,
        max_scan_chars: config.secrets_detection.max_scan_chars,
        log_detected_types: false,
        scan_roles: config.secrets_detection.scan_roles,
      };

      const secretsResult = detectSecrets(maskedText, secretsConfig);

      if (secretsResult.locations && secretsResult.locations.length > 0) {
        const secretsMaskResult = maskSecrets(maskedText, secretsResult.locations, context);
        maskedText = secretsMaskResult.masked;
        addEntities(extractEntities(secretsMaskResult.context, secretsMaskResult.usedPlaceholders));

        // Collect unique secret types for logging
        for (const match of secretsResult.matches) {
          if (!secretTypes.includes(match.type)) {
            secretTypes.push(match.type);
          }
        }
      }
    } catch (error) {
      // Log the error
      logRequest(
        createLogData({
          provider: "api",
          source,
          model: "mask",
          startTime,
          pii: {
            hasPII: piiEntityTypes.length > 0,
            entityTypes: piiEntityTypes,
            scanTimeMs,
          },
          statusCode: 503,
          errorMessage: error instanceof Error ? error.message : "Secrets detection failed",
        }),
        userAgent,
      );

      return c.json(
        {
          error: {
            message: "Secrets detection failed",
            type: "detection_error",
            details: [{ message: error instanceof Error ? error.message : "Unknown error" }],
          },
        },
        503,
      );
    }
  }

  // Detect and mask PII
  if (detectPII) {
    try {
      const piiStartTime = Date.now();
      const detector = getDetector();
      // Never allow per-request body or header to downgrade an admin/config strict_all_prices policy
      const strictAllPrices =
        getEffectiveStrictAllPrices(c.req.header("x-pasteguard-strict-prices"), config) ||
        Boolean(request.strict_all_prices);
      const piiEntities = config.pii_detection.enabled
        ? strictAllPrices
          ? await detector.detectPII(maskedText, { strictAllPrices: true })
          : await detector.detectPII(maskedText)
        : [];
      scanTimeMs = Date.now() - piiStartTime;

      const knownPhs = [
        ...Object.keys(context.mapping),
        ...(context.irreversiblePlaceholders ?? []),
      ];
      const profilePathEntities = findLocalProfilePathEntities(maskedText, knownPhs);
      const filteredEntities = filterAllowlistedEntities(
        maskedText,
        piiEntities,
        config.masking.allowlist,
      );
      const uncoveredEntities = subtractProtectedSpans(
        subtractPlaceholderOverlaps(maskedText, filteredEntities, knownPhs),
        profilePathEntities,
      );
      const denylistedEntities = subtractProtectedSpans(
        findDenylistedEntities(
          maskedText,
          config.masking.denylist,
          knownPhs,
          config.masking.allowlist,
        ),
        profilePathEntities,
      );
      const entitiesToMask = mergeDenylistEntities(
        mergeDenylistEntities(uncoveredEntities, denylistedEntities),
        profilePathEntities,
      );

      const piiResult = maskPII(maskedText, entitiesToMask, context);
      maskedText = piiResult.masked;
      addEntities(extractEntities(piiResult.context, piiResult.usedPlaceholders));

      // Collect unique entity types for logging
      for (const entity of entitiesToMask) {
        if (!piiEntityTypes.includes(entity.entity_type)) {
          piiEntityTypes.push(entity.entity_type);
        }
      }
    } catch (error) {
      // Log the error
      logRequest(
        createLogData({
          provider: "api",
          source,
          model: "mask",
          startTime,
          pii: { hasPII: false, entityTypes: [], scanTimeMs: 0 },
          statusCode: 503,
          errorMessage: error instanceof Error ? error.message : "PII detection failed",
        }),
        userAgent,
      );

      return c.json(
        {
          error: {
            message: "PII detection failed",
            type: "detection_error",
            details: [{ message: error instanceof Error ? error.message : "Unknown error" }],
          },
        },
        503,
      );
    }
  }

  // Log successful request
  logRequest(
    createLogData({
      provider: "api",
      source,
      model: "mask",
      startTime,
      pii: {
        hasPII: piiEntityTypes.length > 0,
        entityTypes: piiEntityTypes,
        scanTimeMs,
      },
      secrets:
        secretTypes.length > 0 ? { detected: true, types: secretTypes, masked: true } : undefined,
      maskedContent: config.logging.log_masked_content ? maskedText : undefined,
      statusCode: 200,
    }),
    userAgent,
  );

  // Build response (shallow copies isolate callers from in-memory conversation state)
  const response: MaskResponse = {
    masked: maskedText,
    context: { ...context.mapping },
    counters: { ...context.counters },
    entities: allEntities,
  };

  return c.json(response);
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const digestA = createHash("sha256").update(a, "utf-8").digest();
  const digestB = createHash("sha256").update(b, "utf-8").digest();
  return timingSafeEqual(digestA, digestB);
}

function isBrowserCrossSiteRequest(c: Context): boolean {
  const secFetchSite = c.req.header("sec-fetch-site")?.trim().toLowerCase();
  return Boolean(c.req.header("origin") || secFetchSite === "cross-site");
}

function authorizePolicyMutation(c: Context): Response | null {
  if (isBrowserCrossSiteRequest(c)) {
    return c.json(
      {
        error: {
          message: "Browser requests to /api/policy are not allowed",
          type: "forbidden",
        },
      },
      403,
    );
  }

  const config = getConfig();
  const policyToken = getEffectivePolicyToken(config);
  const dashboardAuth = config.dashboard.auth;
  const hasDashboardAuth = Boolean(
    dashboardAuth && dashboardAuth.username.length > 0 && dashboardAuth.password.length > 0,
  );

  // Fail-closed: refuse policy mutation unless an explicit credential is configured.
  if (!policyToken && !hasDashboardAuth) {
    return c.json(
      {
        error: {
          message:
            "Policy updates are disabled: configure server.policy_token (or PASTEGUARD_POLICY_TOKEN) or dashboard.auth",
          type: "forbidden",
        },
      },
      403,
    );
  }

  const authHeader = c.req.header("authorization")?.trim() ?? "";
  let authorized = false;

  if (policyToken) {
    const bearerMatch = /^Bearer\s+(.+)$/i.exec(authHeader);
    if (bearerMatch && timingSafeStringEqual(bearerMatch[1].trim(), policyToken)) {
      authorized = true;
    }
  }

  if (!authorized && hasDashboardAuth && dashboardAuth) {
    const basicMatch = /^Basic\s+(.+)$/i.exec(authHeader);
    if (basicMatch) {
      const decoded = Buffer.from(basicMatch[1].trim(), "base64").toString("utf-8");
      const sep = decoded.indexOf(":");
      if (sep !== -1) {
        const username = decoded.slice(0, sep);
        const password = decoded.slice(sep + 1);
        const userMatch = timingSafeStringEqual(username, dashboardAuth.username);
        const passMatch = timingSafeStringEqual(password, dashboardAuth.password);
        if (userMatch && passMatch) {
          authorized = true;
        }
      }
    }
  }

  if (!authorized) {
    const scheme = policyToken
      ? 'Bearer realm="PasteGuard Policy"'
      : 'Basic realm="PasteGuard Policy"';
    c.header("WWW-Authenticate", scheme);
    return c.json(
      {
        error: {
          message: "Unauthorized policy update",
          type: "authentication_error",
        },
      },
      401,
    );
  }

  return null;
}

export function createApiRoutes(
  getDetector: DetectorProvider = getPIIDetector,
  reloadConfigFn: () => Config = reloadConfig,
): Hono {
  const routes = new Hono();
  routes.post("/mask", (c) => maskHandler(c, getDetector));
  routes.get("/policy", (c) => {
    if (isBrowserCrossSiteRequest(c)) {
      return c.json(
        {
          error: {
            message: "Browser requests to /api/policy are not allowed",
            type: "forbidden",
          },
        },
        403,
      );
    }
    const config = getConfig();
    const strictAllPrices = getEffectiveStrictAllPrices(null, config);
    return c.json({
      strict_all_prices: strictAllPrices,
      redaction_mode: strictAllPrices ? "strict_all_prices" : "three_tier_balanced",
      denylist_count: config.masking.denylist.length,
      allowlist_count: config.masking.allowlist.length,
    });
  });
  routes.post("/policy", async (c) => {
    const denied = authorizePolicyMutation(c);
    if (denied) return denied;

    const body = await c.req.json().catch(() => null);
    const parsed = PolicyUpdateSchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: { message: "Invalid policy payload", type: "validation_error" } },
        400,
      );
    }
    setRuntimeStrictAllPrices(parsed.data.strict_all_prices);
    return c.json({
      strict_all_prices: parsed.data.strict_all_prices,
      redaction_mode: parsed.data.strict_all_prices ? "strict_all_prices" : "three_tier_balanced",
    });
  });
  routes.post("/policy/reload", (c) => {
    const denied = authorizePolicyMutation(c);
    if (denied) return denied;

    try {
      const reloaded = reloadConfigFn();
      syncConversationStoreWithConfig(reloaded);
      return c.json({
        ok: true,
        reloaded: true,
        denylist_count: reloaded.masking.denylist.length,
        allowlist_count: reloaded.masking.allowlist.length,
        entities_count: reloaded.pii_detection.entities.length,
        strict_all_prices: getEffectiveStrictAllPrices(null, reloaded),
      });
    } catch {
      return c.json(
        {
          error: {
            message: "Failed to reload configuration",
            type: "config_reload_error",
          },
        },
        500,
      );
    }
  });
  return routes;
}

export const apiRoutes = createApiRoutes();
