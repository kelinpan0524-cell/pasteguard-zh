import { randomUUID } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { resolve } from "node:path";
import { parseDocument } from "yaml";
import { z } from "zod";

// Schema definitions

// Local provider - for route mode when PII is detected
const LocalProviderSchema = z.object({
  type: z.enum(["openai", "ollama"]), // ollama native or openai-compatible (vLLM, LocalAI, etc.)
  api_key: z.string().optional(),
  base_url: z.string().url(),
  model: z.string(), // Required: all PII requests use this model
});

// Providers - OpenAI-compatible endpoints (cloud or self-hosted)
const OpenAIProviderSchema = z.object({
  base_url: z.string().url().default("https://api.openai.com/v1"),
  api_key: z.string().optional(), // Optional fallback if client doesn't send auth header
});

// Anthropic provider
const AnthropicProviderSchema = z.object({
  base_url: z.string().url().default("https://api.anthropic.com"),
  api_key: z.string().optional(), // Optional fallback if client doesn't send auth header
});

// Codex ChatGPT-login backend
const CodexProviderSchema = z.object({
  base_url: z.string().url().default("https://chatgpt.com/backend-api/codex"),
});

const DEFAULT_ALLOWLIST = [
  { pattern: "You are Claude Code, Anthropic's official CLI for Claude.", regex: false },
];

function validateRegexPattern(
  pattern: string,
  regex: boolean,
  ctx: z.RefinementCtx,
  message: string,
): void {
  if (!regex) return;

  let compiled: RegExp;
  try {
    compiled = new RegExp(pattern, "g");
  } catch {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ["pattern"],
      message,
    });
    return;
  }

  // Reject patterns that match the empty string: zero-length matches are skipped, so they mask nothing.
  if (compiled.test("")) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ["pattern"],
      message: `${message} (must not match the empty string)`,
    });
  }
}

const AllowlistPatternSchema = z.union([
  z
    .string()
    .min(1)
    .transform((pattern) => ({ pattern, regex: false })),
  z
    .object({
      pattern: z.string().min(1),
      regex: z.boolean().default(false),
    })
    .superRefine((entry, ctx) => {
      validateRegexPattern(entry.pattern, entry.regex, ctx, "Invalid allowlist regex pattern");
    }),
]);

const DenylistPatternSchema = z
  .object({
    pattern: z.string().min(1),
    type: z.string().min(1),
    regex: z.boolean().default(false),
    case_insensitive: z.boolean().optional(),
  })
  .superRefine((entry, ctx) => {
    validateRegexPattern(entry.pattern, entry.regex, ctx, "Invalid denylist regex pattern");
  });

// All supported secret entity types
export const SecretEntityTypes = [
  "OPENSSH_PRIVATE_KEY",
  "PEM_PRIVATE_KEY",
  "API_KEY_SK",
  "API_KEY_AWS",
  "API_KEY_GITHUB",
  "JWT_TOKEN",
  "BEARER_TOKEN",
  "ENV_PASSWORD",
  "ENV_SECRET",
  "CONNECTION_STRING",
] as const;

// Only secret entity types are permitted to be irreversible (never added to restore map).
export const IrreversibleSecretEntityTypes = ["COMMON_SECRET", ...SecretEntityTypes] as const;

const ALLOWED_NON_RESTORABLE_TYPES: ReadonlySet<string> = new Set(IrreversibleSecretEntityTypes);

export function isAllowedNonRestorableType(entityType: string): boolean {
  return ALLOWED_NON_RESTORABLE_TYPES.has(entityType);
}

const KNOWN_SCAN_ROLES = ["user", "tool", "function", "mcp", "system", "developer", "assistant"];
const DEFAULT_SCAN_ROLES = ["user", "tool", "function", "mcp"];
const optionalScanRolesField = z
  .array(
    z.string().refine((role) => KNOWN_SCAN_ROLES.includes(role), {
      message: `Unknown scan role (allowed: ${KNOWN_SCAN_ROLES.join(", ")})`,
    }),
  )
  .optional();
const scanRolesField = z
  .array(
    z.string().refine((role) => KNOWN_SCAN_ROLES.includes(role), {
      message: `Unknown scan role (allowed: ${KNOWN_SCAN_ROLES.join(", ")})`,
    }),
  )
  .default([...DEFAULT_SCAN_ROLES])
  .transform((roles) => (roles.length > 0 ? roles : [...DEFAULT_SCAN_ROLES]));

const MaskingSchema = z.object({
  show_markers: z.boolean().default(false),
  marker_text: z.string().default("[protected]"),
  placeholder_mode: z.enum(["sequential", "stable_hash"]).optional(),
  placeholder_instruction: z.boolean().optional(),
  non_restorable_types: z
    .array(z.string())
    .refine((types) => types.every((t) => ALLOWED_NON_RESTORABLE_TYPES.has(t)), {
      message: `non_restorable_types may only contain secret entity types (${IrreversibleSecretEntityTypes.join(", ")})`,
    })
    .default(["COMMON_SECRET"]),
  secrets_irreversible: z.boolean().default(true),
  mask_tool_descriptions: z.boolean().default(true),
  allowlist: z
    .array(AllowlistPatternSchema)
    .default([])
    .transform((arr) => [...DEFAULT_ALLOWLIST, ...arr]),
  denylist: z.array(DenylistPatternSchema).default([]),
  // Roles the denylist applies to. Unset or empty keeps the default: follow pii_detection.scan_roles.
  denylist_scan_roles: optionalScanRolesField,
});

const PhoneRegionSchema = z
  .string()
  .trim()
  .transform((value) => value.toUpperCase())
  .pipe(z.string().regex(/^[A-Z]{2}$/, "Expected ISO 3166-1 alpha-2 region code"));

const PhoneRegionsSchema = z
  .union([z.array(PhoneRegionSchema), z.string()])
  .transform((val) => {
    if (Array.isArray(val)) return val;
    return val
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  })
  .pipe(z.array(PhoneRegionSchema))
  .default([]);

const PIIDetectionSchema = z.object({
  enabled: z.boolean().default(true),
  detector_url: z.string().url(),
  detector_timeout: z.coerce.number().int().min(0).default(30),
  phone_regions: PhoneRegionsSchema,
  score_threshold: z.coerce.number().min(0).max(1).default(0.7),
  strict_all_prices: z.boolean().optional(),
  cache_max_entries: z.coerce.number().int().min(0).max(50000).optional(),
  cache_ttl_seconds: z.coerce.number().int().min(0).max(86400).optional(),
  batch_size: z.coerce.number().int().min(1).max(128).optional(),
  entities: z
    .array(z.string())
    .default([
      "PERSON",
      "LOCATION",
      "EMAIL_ADDRESS",
      "PHONE_NUMBER",
      "CREDIT_CARD",
      "IBAN_CODE",
      "IP_ADDRESS",
      "VAT_CODE",
      "CN_RESIDENT_ID",
      "CN_USCC",
      "BANK_ACCOUNT",
      "COST_FLOOR",
      "SALARY",
      "COMMON_SECRET",
      "UNLISTED_ORG",
      "STORE_NAME",
      "CN_LANDLINE",
      "CN_ADDRESS",
    ]),
  scan_roles: scanRolesField,
});

const ServerSchema = z.object({
  port: z.coerce.number().int().min(1).max(65535).default(3000),
  host: z.string().default("0.0.0.0"),
  request_timeout: z.coerce.number().int().min(0).default(600),
  policy_token: z.string().optional(),
});

const LoggingSchema = z
  .object({
    driver: z.enum(["sqlite", "postgres"]).default("sqlite"),
    database: z.string().default("./data/pasteguard.db"),
    postgres_url: z.string().optional(),
    retention_days: z.coerce.number().int().min(0).default(30),
    log_masked_content: z.boolean().default(true),
  })
  .refine((logging) => logging.driver !== "postgres" || Boolean(logging.postgres_url), {
    path: ["postgres_url"],
    message: "logging.postgres_url is required when logging.driver is 'postgres'",
  });

const DashboardAuthSchema = z.object({
  username: z.string(),
  password: z.string(),
});

const DashboardSchema = z.object({
  enabled: z.boolean().default(false),
  auth: DashboardAuthSchema.optional(),
  approval_model: z
    .string()
    .regex(/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/)
    .optional(),
});

const SecretsDetectionSchema = z.object({
  enabled: z.boolean().default(true),
  action: z.enum(["block", "mask", "route_local"]).default("mask"),
  entities: z.array(z.enum(SecretEntityTypes)).default([...SecretEntityTypes]),
  max_scan_chars: z.coerce.number().int().min(0).default(200000),
  log_detected_types: z.boolean().default(true),
  scan_roles: scanRolesField,
});

const ConversationPersistenceSchema = z.object({
  // Disabled by default: the server retains PII mappings in memory while
  // enabled. When disabled, `conversation_id` is ignored and masking stays
  // stateless.
  enabled: z.boolean().default(false),
  ttl_hours: z.coerce.number().int().min(1).default(24),
  max_conversations: z.coerce.number().int().min(1).default(10000),
});

const ConfigSchema = z
  .object({
    mode: z.enum(["route", "mask"]).default("route"),
    server: ServerSchema.prefault({}),
    // Providers
    providers: z.object({
      openai: OpenAIProviderSchema.prefault({}),
      anthropic: AnthropicProviderSchema.prefault({}),
      codex: CodexProviderSchema.prefault({}),
    }),
    // Local provider - only for route mode
    local: LocalProviderSchema.optional(),
    masking: MaskingSchema.prefault({}),
    pii_detection: PIIDetectionSchema,
    logging: LoggingSchema.prefault({}),
    dashboard: DashboardSchema.prefault({}),
    secrets_detection: SecretsDetectionSchema.prefault({}),
    conversation_persistence: ConversationPersistenceSchema.prefault({}),
  })
  .refine(
    (config) => {
      // Route mode requires local provider
      if (config.mode === "route") {
        return config.local !== undefined;
      }
      return true;
    },
    {
      message: "Route mode requires 'local' provider configuration",
    },
  )
  .refine(
    (config) => {
      // route_local action requires route mode
      if (config.secrets_detection.action === "route_local" && config.mode === "mask") {
        return false;
      }
      return true;
    },
    {
      message:
        "secrets_detection.action 'route_local' is not compatible with mode 'mask'. Use mode 'route' or change secrets_detection.action to 'block' or 'mask'",
    },
  );

export type Config = z.infer<typeof ConfigSchema>;
export type OpenAIProviderConfig = z.infer<typeof OpenAIProviderSchema>;
export type AnthropicProviderConfig = z.infer<typeof AnthropicProviderSchema>;
export type CodexProviderConfig = z.infer<typeof CodexProviderSchema>;
export type LocalProviderConfig = z.infer<typeof LocalProviderSchema>;
export type MaskingConfig = z.infer<typeof MaskingSchema>;
export type AllowlistPattern = z.infer<typeof AllowlistPatternSchema>;
export type DenylistPattern = z.infer<typeof DenylistPatternSchema>;
export type SecretsDetectionConfig = z.infer<typeof SecretsDetectionSchema>;
export type ConversationPersistenceConfig = z.infer<typeof ConversationPersistenceSchema>;
export type ServerConfig = z.infer<typeof ServerSchema>;

// Bun.serve caps idleTimeout at 255 seconds; 0 disables the idle timeout.
export const MAX_BUN_IDLE_TIMEOUT_SECONDS = 255;

/**
 * Derives a safe Bun HTTP idleTimeout (seconds) from server.request_timeout.
 * Prevents Bun's 10s default from cutting off slow reasoning / streaming LLMs.
 */
export function resolveServerIdleTimeout(requestTimeoutSeconds: number): number {
  if (!Number.isFinite(requestTimeoutSeconds) || requestTimeoutSeconds <= 0) {
    return 0;
  }
  return Math.min(Math.floor(requestTimeoutSeconds), MAX_BUN_IDLE_TIMEOUT_SECONDS);
}

/**
 * Replaces ${VAR} and ${VAR:-default} patterns with environment variable values
 */
function substituteEnvVars(value: string): string {
  return value.replace(/\$\{([^}]+)\}/g, (_, expr) => {
    // Support ${VAR:-default} syntax
    const [varName, defaultValue] = expr.split(":-");
    const envValue = process.env[varName];
    if (envValue) {
      return envValue;
    }
    if (defaultValue !== undefined) {
      return defaultValue;
    }
    console.warn(`Warning: Environment variable ${varName} is not set`);
    return "";
  });
}

/**
 * Recursively substitutes environment variables in an object
 */
function substituteEnvVarsInObject(obj: unknown): unknown {
  if (typeof obj === "string") {
    return substituteEnvVars(obj);
  }
  if (Array.isArray(obj)) {
    return obj.map(substituteEnvVarsInObject);
  }
  if (obj !== null && typeof obj === "object") {
    const result: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(obj)) {
      result[key] = substituteEnvVarsInObject(value);
    }
    return result;
  }
  return obj;
}

/**
 * Loads configuration from YAML file with environment variable substitution
 */
function loadConfigWithPath(configPath?: string): { config: Config; resolvedPath: string } {
  const paths = configPath
    ? [configPath]
    : ["./config.yaml", "./config.yml", "./config.example.yaml"];

  let configFile: string | null = null;
  let foundPath: string | null = null;

  for (const path of paths) {
    if (existsSync(path)) {
      if (!statSync(path).isFile()) {
        throw new Error(
          `'${path}' is a directory, not a file. Run: cp config.example.yaml config.yaml`,
        );
      }
      configFile = readFileSync(path, "utf-8");
      foundPath = path;
      break;
    }
  }

  if (!configFile || !foundPath) {
    throw new Error(
      `No config file found. Tried: ${paths.join(", ")}\nCreate a config.yaml file or copy config.example.yaml`,
    );
  }

  let rawConfig: unknown;
  try {
    const doc = parseDocument(configFile, { logLevel: "silent" });
    if (doc.errors.length > 0 || doc.warnings.some((w) => w.code === "TAG_RESOLVE_FAILED")) {
      throw new Error("Invalid configuration: YAML syntax error");
    }
    rawConfig = doc.toJS();
  } catch (err) {
    if (err instanceof Error && err.message === "Invalid configuration: YAML syntax error") {
      throw err;
    }
    throw new Error("Invalid configuration: YAML syntax error");
  }
  const configWithEnv = substituteEnvVarsInObject(rawConfig);

  const result = ConfigSchema.safeParse(configWithEnv);

  if (!result.success) {
    console.error("Config validation errors:");
    for (const error of result.error.issues) {
      console.error(`  - ${error.path.join(".")}: ${error.message}`);
    }
    throw new Error("Invalid configuration");
  }

  return { config: result.data, resolvedPath: resolve(foundPath) };
}

export function loadConfig(configPath?: string): Config {
  return loadConfigWithPath(configPath).config;
}

// Singleton config instance
let configInstance: Config | null = null;
let loadedConfigPath: string | undefined;
let runtimeStrictAllPrices: boolean | null = null;
let configRevision = 0;
let policyRevision = 0;

function readStrictPolicy(configPath: string): boolean | null {
  let value: string;
  try {
    value = readFileSync(
      process.env.PASTEGUARD_POLICY_FILE || `${configPath}.privacy-policy`,
      "utf8",
    );
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw new Error("Could not read saved privacy policy");
  }
  if (value === "strict\n") return true;
  if (value === "balanced\n") return false;
  throw new Error("Invalid saved privacy policy");
}

function requireDetectionForStrict(config: Config, override: boolean | null): void {
  if ((override ?? config.pii_detection.strict_all_prices) && !config.pii_detection.enabled) {
    throw new Error("Strict privacy policy requires PII detection");
  }
}

export function getConfigRevision(): number {
  return configRevision;
}

export function getPolicyRevision(): number {
  return policyRevision;
}

export function getConfig(): Config {
  if (!configInstance) {
    const loaded = loadConfigWithPath();
    const override = readStrictPolicy(loaded.resolvedPath);
    requireDetectionForStrict(loaded.config, override);
    runtimeStrictAllPrices = override;
    configInstance = loaded.config;
    loadedConfigPath = loaded.resolvedPath;
  }
  return configInstance;
}

export function reloadConfig(configPath?: string): Config {
  const targetPath = configPath ?? loadedConfigPath;
  const loaded = loadConfigWithPath(targetPath);
  const override =
    readStrictPolicy(loaded.resolvedPath) ??
    (loaded.resolvedPath === loadedConfigPath ? runtimeStrictAllPrices : null);
  requireDetectionForStrict(loaded.config, override);
  configInstance = loaded.config;
  loadedConfigPath = loaded.resolvedPath;
  runtimeStrictAllPrices = override;
  configRevision += 1;
  return configInstance;
}

export function setConfigForTest(config: Config | null, configPath?: string): void {
  configInstance = config;
  loadedConfigPath = configPath !== undefined ? resolve(configPath) : undefined;
  configRevision += 1;
}

export function setRuntimeStrictAllPrices(value: boolean | null): void {
  runtimeStrictAllPrices = value;
  policyRevision += 1;
}

export function setPersistentStrictAllPrices(value: boolean): void {
  requireDetectionForStrict(getConfig(), value);
  if (!loadedConfigPath) throw new Error("No active configuration path");
  const target = process.env.PASTEGUARD_POLICY_FILE || `${loadedConfigPath}.privacy-policy`;
  const temporary = `${target}.${randomUUID()}.tmp`;
  const file = openSync(temporary, "wx", 0o600);
  try {
    try {
      writeFileSync(file, value ? "strict\n" : "balanced\n");
      fsyncSync(file);
    } finally {
      closeSync(file);
    }
    renameSync(temporary, target);
  } catch (error) {
    unlinkSync(temporary);
    throw error;
  }
  setRuntimeStrictAllPrices(value);
}

export function getEffectivePolicyToken(config: Config = getConfig()): string | undefined {
  const configured = config.server.policy_token?.trim();
  if (configured) return configured;
  const envToken = process.env.PASTEGUARD_POLICY_TOKEN?.trim();
  return envToken || undefined;
}

export function getEffectiveStrictAllPrices(
  headerValue?: string | null,
  config: Config = getConfig(),
): boolean {
  const baseStrict =
    runtimeStrictAllPrices !== null
      ? runtimeStrictAllPrices
      : Boolean(config.pii_detection.strict_all_prices);
  // Per-request header may only escalate false -> true, NEVER downgrade an admin/config strict policy.
  if (baseStrict) return true;
  const raw = (headerValue ?? "").trim().toLowerCase();
  return raw === "1" || raw === "true" || raw === "on";
}
