import { z } from "zod";
import { type Config, SecretEntityTypes } from "../config";
import type { getPIIDetector } from "../pii/detect";
import {
  findDenylistedEntities,
  findLocalProfilePathEntities,
  mergeDenylistEntities,
  subtractPlaceholderOverlaps,
} from "../pii/filters";
import { detectSecrets } from "../secrets/detect";
import { maskSecrets } from "../secrets/mask";

export const INSPECT_MAX_BYTES = 32_000;

const EntityType = z.enum([
  ...SecretEntityTypes,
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
  "STRICT_PRICE",
  "STRICT_PROFIT",
  "LOCAL_PROFILE_PATH",
  "OTHER_SENSITIVE",
]);

const Recommendation = z.enum([
  "检测未完整，请先确认检测服务可用。",
  "检测到敏感信息，请先脱敏再发送。",
  "检测到价格或毛利，建议使用严格策略。",
  "未检测到敏感信息，请按业务规则核对。",
]);

export const Inspection = z.object({
  counts: z.partialRecord(EntityType, z.number().int().positive()),
  recommendation: Recommendation,
});

export async function inspectText(
  text: string,
  config: Config,
  detector: Pick<ReturnType<typeof getPIIDetector>, "detectPII">,
): Promise<z.infer<typeof Inspection>> {
  const secrets = detectSecrets(
    text,
    {
      ...config.secrets_detection,
      enabled: true,
      entities: [...SecretEntityTypes],
      max_scan_chars: 0,
    },
    { cache: false },
  );
  const masked = maskSecrets(text, secrets.locations ?? [], undefined, { irreversibleAll: true });
  const known = [...(masked.context.irreversiblePlaceholders ?? [])];
  const working = masked.masked;
  const detected = config.pii_detection.enabled
    ? await detector.detectPII(working, { strictAllPrices: true, cache: false })
    : [];
  const entities = mergeDenylistEntities(
    mergeDenylistEntities(
      subtractPlaceholderOverlaps(working, detected, known),
      findDenylistedEntities(working, config.masking.denylist, known, [], { cache: false }),
    ),
    findLocalProfilePathEntities(working, known),
  );

  const counts: z.infer<typeof Inspection>["counts"] = {};
  for (const [name, count] of [
    ...secrets.matches.map(({ type, count }) => [type, count] as const),
    ...entities.map(({ entity_type }) => [entity_type, 1] as const),
  ]) {
    const type = EntityType.safeParse(name).data ?? "OTHER_SENSITIVE";
    counts[type] = (counts[type] ?? 0) + count;
  }

  let recommendation: z.infer<typeof Recommendation>;
  if (!config.pii_detection.enabled) {
    recommendation = "检测未完整，请先确认检测服务可用。";
  } else if (
    Object.keys(counts).some((type) => type !== "STRICT_PRICE" && type !== "STRICT_PROFIT")
  ) {
    recommendation = "检测到敏感信息，请先脱敏再发送。";
  } else if (counts.STRICT_PRICE || counts.STRICT_PROFIT) {
    recommendation = "检测到价格或毛利，建议使用严格策略。";
  } else {
    recommendation = "未检测到敏感信息，请按业务规则核对。";
  }
  return { counts, recommendation };
}
