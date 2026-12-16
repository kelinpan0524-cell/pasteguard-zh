import type { Context } from "hono";
import { getConfig } from "../config";
import {
  APPROVAL_BODY_MAX_BYTES,
  APPROVAL_PATH,
  oneTimeApprovals,
  verifyOrdinaryPrice,
} from "../privacy/one-time";
import { readRequestText } from "../privacy/request-text";
import { callOpenAI } from "../providers/openai/client";

export async function approvedChat(c: Context, requestId: string): Promise<Response> {
  const denied = () => c.json({ error: { message: "One-time approval rejected" } }, 403);
  c.header("Cache-Control", "no-store");
  if (
    c.req.path !== APPROVAL_PATH ||
    c.req.url.includes("?") ||
    c.req.header("origin") ||
    c.req.header("sec-fetch-site") === "cross-site" ||
    c.req.header("content-type")?.split(";", 1)[0] !== "application/json" ||
    c.req.header("content-encoding")
  )
    return denied();

  const body = await readRequestText(c.req.raw, APPROVAL_BODY_MAX_BYTES).catch(() => null);
  if (!body) return denied();
  const approval = oneTimeApprovals.consume(getConfig(), requestId, body);
  if (!approval) return denied();

  try {
    if (!(await verifyOrdinaryPrice(approval.request, getConfig()))) return denied();
    const config = getConfig();
    if (!approval.isCurrent(config)) return denied();

    // Use only the configured destination and credentials. No client headers,
    // fallback routing, retries, or provider details in errors and request logs.
    const result = await callOpenAI(
      approval.request,
      config.providers.openai,
      {},
      {
        singleAttempt: true,
      },
    );
    if (!result.isStreaming) return c.json(result.response);
  } catch {
    // A failed scan or send still consumes the approval.
    console.warn("One-time request failed after approval consumption");
  }
  return c.json({ error: { message: "One-time request could not be completed" } }, 502);
}
