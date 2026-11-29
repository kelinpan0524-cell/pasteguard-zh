/**
 * Generic masking API routes
 *
 * Provides standalone masking endpoints for clients that need to mask text
 * independently of the OpenAI/Anthropic proxy routes.
 */

import { type Context, Hono } from "hono";
import { z } from "zod";
import {
  getConfig,
  getEffectiveStrictAllPrices,
  type SecretsDetectionConfig,
  setRuntimeStrictAllPrices,
} from "../config";
import { logRequest, normalizeRequestSource } from "../logging/logger";
import { createPlaceholderContext, type PlaceholderContext } from "../masking/context";
import {
  filterAllowlistedEntities,
  findDenylistedEntities,
  getPIIDetector,
  mergeDenylistEntities,
  subtractPlaceholderOverlaps,
} from "../pii/detect";
import { mask as maskPII } from "../pii/mask";
import { detectSecrets } from "../secrets/detect";
import { maskSecrets } from "../secrets/mask";
import { createLogData } from "./utils";

// Request schema
const MaskRequestSchema = z.object({
  // Reject blank text without trimming it: clients align `masked` against the original input.
  text: z.string().refine((text) => text.trim().length > 0, "text is required"),
  startFrom: z.record(z.string(), z.number()).optional(),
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
 * Extracts entities from context by comparing counters before/after masking
 */
function extractEntities(
  keysBefore: Set<string>,
  irrevBefore: Set<string>,
  context: PlaceholderContext,
): MaskEntity[] {
  const entities: MaskEntity[] = [];

  for (const placeholder of Object.keys(context.mapping)) {
    if (keysBefore.has(placeholder)) continue;
    const match = /^\[\[([A-Z0-9_]+)_[0-9a-f]+\]\]$/i.exec(placeholder);
    const type = match ? match[1] : "ENTITY";
    entities.push({ type, placeholder });
  }

  for (const placeholder of context.irreversiblePlaceholders ?? []) {
    if (irrevBefore.has(placeholder)) continue;
    const match = /^\[REDACTED_([A-Z0-9_]+)\]$/i.exec(placeholder);
    const type = match ? match[1] : "REDACTED";
    entities.push({ type, placeholder });
  }

  return entities;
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

  // Initialize context with optional startFrom counters
  const context = createPlaceholderContext();
  if (request.startFrom) {
    for (const [type, count] of Object.entries(request.startFrom)) {
      context.counters[type] = count;
    }
  }

  let maskedText = request.text;
  const allEntities: MaskEntity[] = [];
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
        const keysBefore = new Set(Object.keys(context.mapping));
        const irrevBefore = new Set(context.irreversiblePlaceholders ?? []);
        const secretsMaskResult = maskSecrets(maskedText, secretsResult.locations, context);
        maskedText = secretsMaskResult.masked;
        allEntities.push(...extractEntities(keysBefore, irrevBefore, secretsMaskResult.context));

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
      const strictAllPrices =
        request.strict_all_prices !== undefined
          ? Boolean(request.strict_all_prices)
          : getEffectiveStrictAllPrices(c.req.header("x-pasteguard-strict-prices"));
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
      const uncoveredEntities = subtractPlaceholderOverlaps(maskedText, piiEntities, knownPhs);
      const filteredEntities = filterAllowlistedEntities(
        maskedText,
        uncoveredEntities,
        config.masking.allowlist,
      );
      const entitiesToMask = mergeDenylistEntities(
        filteredEntities,
        findDenylistedEntities(maskedText, config.masking.denylist, knownPhs),
      );

      const keysBefore = new Set(Object.keys(context.mapping));
      const irrevBefore = new Set(context.irreversiblePlaceholders ?? []);
      const piiResult = maskPII(maskedText, entitiesToMask, context);
      maskedText = piiResult.masked;
      allEntities.push(...extractEntities(keysBefore, irrevBefore, piiResult.context));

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

  // Build response
  const response: MaskResponse = {
    masked: maskedText,
    context: context.mapping,
    counters: { ...context.counters },
    entities: allEntities,
  };

  return c.json(response);
}

export function createApiRoutes(getDetector: DetectorProvider = getPIIDetector): Hono {
  const routes = new Hono();
  routes.post("/mask", (c) => maskHandler(c, getDetector));
  routes.get("/policy", (c) => {
    const strictAllPrices = getEffectiveStrictAllPrices();
    return c.json({
      strict_all_prices: strictAllPrices,
      redaction_mode: strictAllPrices ? "strict_all_prices" : "three_tier_balanced",
    });
  });
  routes.post("/policy", async (c) => {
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
  return routes;
}

export const apiRoutes = createApiRoutes();
