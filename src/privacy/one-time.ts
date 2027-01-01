import { createHmac, randomBytes } from "node:crypto";
import {
  type Config,
  getConfigRevision,
  getEffectivePolicyToken,
  getEffectiveStrictAllPrices,
  getPolicyRevision,
  SecretEntityTypes,
} from "../config";
import { findDenylistedEntities, getPIIDetector } from "../pii/detect";
import { getOpenAIChatEndpoint } from "../providers/openai/client";
import type { OpenAIRequest } from "../providers/openai/types";
import { detectSecrets } from "../secrets/detect";
import { timingSafeStringEqual } from "./admin-auth";

export const APPROVAL_HEADER = "x-pasteguard-one-time";
export const APPROVAL_PATH = "/openai/v1/chat/completions";
export const APPROVAL_LIFETIME_MS = 120_000;
export const APPROVAL_BODY_MAX_BYTES = 2048;

const REQUEST_ID =
  /^(\d{13})\.[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const PROMPT = "请将以下公开售价翻译成英文。公开售价：";
const AMOUNT = /^(?:0|[1-9][0-9]{0,5})\.[0-9]{2}元$/;
const MAX_APPROVALS = 1000;
const signingKey = randomBytes(32);

type Destination = {
  model: string;
  endpoint: string;
};

function approvalCredential(config: Config): string | undefined {
  const token = process.env.PASTEGUARD_APPROVAL_TOKEN?.trim();
  const auth = config.dashboard.auth;
  if (!token || token.length < 32 || token.length > 512 || !auth?.username || !auth.password)
    return;
  if (
    [auth.password, getEffectivePolicyToken(config), config.providers.openai.api_key].some(
      (other) => other && timingSafeStringEqual(token, other.trim()),
    )
  )
    return;
  return token;
}

export function approvalDestination(
  config: Config,
): (Destination & { confirmation: string }) | undefined {
  const model = config.dashboard.approval_model;
  if (
    !config.dashboard.enabled ||
    config.mode !== "mask" ||
    !config.pii_detection.enabled ||
    !config.secrets_detection.enabled ||
    !getEffectiveStrictAllPrices(null, config) ||
    !model ||
    !approvalCredential(config)
  )
    return;

  const url = new URL(getOpenAIChatEndpoint(config.providers.openai));
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) return;
  const destination = { model, endpoint: url.href };
  return { ...destination, confirmation: binding(config, destination, "") };
}

function parseApprovedRequest(body: string, model: string): OpenAIRequest | undefined {
  const content = /^\{"model":"[^"]+","messages":\[\{"role":"user","content":"([^"]+)"\}\]\}$/.exec(
    body,
  )?.[1];
  if (!content?.startsWith(PROMPT) || !AMOUNT.test(content.slice(PROMPT.length))) return;
  const request = { model, messages: [{ role: "user" as const, content }] };
  // Exact bytes, including property order. Reject extra fields, duplicate keys,
  // different escaping, other roles, and any extra user-controlled content.
  if (body === JSON.stringify(request)) return request;
}

function fingerprint(...parts: (number | string)[]): string {
  return createHmac("sha256", signingKey).update(JSON.stringify(parts)).digest("hex");
}

function binding(config: Config, destination: Destination, body: string): string {
  return fingerprint(
    getConfigRevision(),
    getPolicyRevision(),
    APPROVAL_PATH,
    destination.endpoint,
    destination.model,
    approvalCredential(config) ?? "",
    config.providers.openai.api_key ?? "",
    body,
  );
}

type Approval = { binding: string | null; expiresAt: number };

class OneTimeApprovals {
  private readonly approvals = new Map<string, Approval>();

  approve(
    config: Config,
    credential: string,
    requestId: string,
    body: string,
    confirmation: string,
  ): boolean {
    const token = approvalCredential(config);
    const destination = approvalDestination(config);
    if (
      !token ||
      !destination ||
      !timingSafeStringEqual(token, credential) ||
      !timingSafeStringEqual(destination.confirmation, confirmation)
    )
      return false;

    const now = Date.now();
    const timestamp = Number(REQUEST_ID.exec(requestId)?.[1]);
    const expiresAt = timestamp + APPROVAL_LIFETIME_MS;
    if (!Number.isFinite(timestamp) || timestamp > now || expiresAt <= now) return false;
    if (!parseApprovedRequest(body, destination.model)) return false;

    for (const [id, approval] of this.approvals) {
      if (approval.expiresAt <= now) this.approvals.delete(id);
    }
    const id = fingerprint(requestId);
    if (this.approvals.has(id) || this.approvals.size >= MAX_APPROVALS) return false;
    this.approvals.set(id, { binding: binding(config, destination, body), expiresAt });
    return true;
  }

  consume(config: Config, requestId: string, body: string) {
    const destination = approvalDestination(config);
    if (!destination || !REQUEST_ID.test(requestId)) return;
    const approval = this.approvals.get(fingerprint(requestId));
    if (
      !approval?.binding ||
      approval.expiresAt <= Date.now() ||
      !timingSafeStringEqual(approval.binding, binding(config, destination, body))
    )
      return;

    const request = parseApprovedRequest(body, destination.model);
    if (!request) return;
    const approvedBinding = approval.binding;
    // No await between checking and spending. Keep the tombstone until the ID
    // itself expires so a duplicate approval form cannot re-arm the request.
    approval.binding = null;
    return {
      request,
      isCurrent: (current: Config) => {
        const currentDestination = approvalDestination(current);
        return (
          currentDestination &&
          approval.expiresAt > Date.now() &&
          binding(current, currentDestination, body) === approvedBinding
        );
      },
    };
  }
}

export const oneTimeApprovals = new OneTimeApprovals();

export async function verifyOrdinaryPrice(
  request: OpenAIRequest,
  config: Config,
): Promise<boolean> {
  const content = request.messages[0]?.content;
  if (typeof content !== "string") return false;
  if (
    detectSecrets(
      content,
      {
        ...config.secrets_detection,
        entities: [...SecretEntityTypes],
        max_scan_chars: 0,
      },
      { cache: false },
    ).detected ||
    findDenylistedEntities(content, config.masking.denylist, [], [], { cache: false }).length > 0
  )
    return false;

  const entities = await getPIIDetector().detectPII(content, {
    strictAllPrices: true,
    cache: false,
  });
  return (
    entities.length === 1 &&
    entities[0].entity_type === "STRICT_PRICE" &&
    entities[0].start === PROMPT.length &&
    entities[0].end === content.length
  );
}
