import { zValidator } from "@hono/zod-validator";
import type { Context } from "hono";
import { Hono } from "hono";
import { z } from "zod";
import { getConfig, getEffectiveStrictAllPrices } from "../config";
import { formatMaskedRequestForLog } from "../logging/log-content";
import { logRequest } from "../logging/logger";
import type { PlaceholderContext } from "../masking/context";
import {
  appendResponsesInstructions,
  type ResponsesRequest as CodexResponsesRequest,
  type ResponsesResponse as CodexResponsesResponse,
  dropCodexWorkspaces,
  remaskResponsesKnownValues,
  responsesExtractor,
} from "../masking/extractors/responses";
import { addPlaceholderInstruction } from "../masking/placeholder-instruction";
import { restoreResponse } from "../masking/restorer";
import type { PIIDetectResult } from "../pii/request";
import {
  PrivacyPipelineDetectionError,
  type PrivacyPipelineResult,
  processPrivacyPipeline,
} from "../privacy/pipeline";
import { createResponsesUnmaskingStream } from "../protocols/responses/stream-transformer";
import { ProviderError } from "../providers/errors";
import { fetchWithTransientRetry } from "../providers/fetch-retry";
import { buildUpstreamHeaders, forwardClientHeaders } from "../providers/forwarded-headers";
import type { SecretsProcessResult } from "../secrets/request";
import {
  createLogData,
  errorFormats,
  handleProviderError,
  setBlockedHeaders,
  setResponseHeaders,
  setStreamingHeaders,
  toPIIHeaderData,
  toPIILogData,
  toSecretsHeaderData,
  toSecretsLogData,
} from "./utils";

export const codexRoutes = new Hono();

const CodexResponsesRequestSchema = z
  .object({
    model: z.string().optional(),
    instructions: z.string().optional(),
    input: z.unknown().optional(),
    stream: z.boolean().optional(),
  })
  .passthrough();

codexRoutes.post(
  "/responses",
  zValidator("json", CodexResponsesRequestSchema, (result, c) => {
    if (!result.success) {
      return c.json(
        errorFormats.openai.error(
          `Invalid request body: ${result.error.message}`,
          "invalid_request_error",
        ),
        400,
      );
    }
  }),
  async (c) => {
    const startTime = Date.now();
    const request = dropCodexWorkspaces(c.req.valid("json") as CodexResponsesRequest);
    const config = getConfig();
    const strictAllPrices = getEffectiveStrictAllPrices(c.req.header("x-pasteguard-strict-prices"));

    let privacy: PrivacyPipelineResult<CodexResponsesRequest>;
    try {
      privacy = await processPrivacyPipeline(request, config, responsesExtractor, {
        strictAllPrices,
      });
    } catch (error) {
      if (error instanceof PrivacyPipelineDetectionError) {
        console.error("PII detection error:", error.cause ?? error);
        return respondDetectionError(c, error.request as CodexResponsesRequest, startTime);
      }
      throw error;
    }

    const { secretsResult, piiResult } = privacy;
    if (secretsResult.blocked) {
      return respondBlocked(c, request, secretsResult, startTime);
    }

    if (!piiResult) {
      throw new Error("PII detection result missing from privacy pipeline");
    }

    const shouldBlockRouteMode =
      config.mode === "route" &&
      (piiResult.hasPII ||
        (secretsResult.detection?.detected && config.secrets_detection.action === "route_local"));

    if (shouldBlockRouteMode) {
      return respondRouteModeBlocked(c, request, piiResult, secretsResult, startTime);
    }

    const upstreamRequest = addPlaceholderInstruction(
      remaskResponsesKnownValues(
        privacy.request,
        secretsResult.maskingContext,
        privacy.piiMaskingContext,
      ),
      appendResponsesInstructions,
      config.masking,
      { piiContext: privacy.piiMaskingContext, secretsContext: secretsResult.maskingContext },
    );

    return sendToCodex(c, request, {
      request: upstreamRequest,
      piiResult,
      piiMaskingContext: privacy.piiMaskingContext,
      secretsResult,
      startTime,
      headers: c.req.header(),
    });
  },
);

const NULL_BODY_STATUSES = new Set([204, 205, 304]);
// Only retry transient pre-response transport errors for safe read-only methods;
// non-idempotent writes (POST/PUT/PATCH/DELETE) on passthrough routes must not be replayed.
const SAFE_RETRY_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

codexRoutes.all("/*", async (c) => {
  const config = getConfig();
  const normalizedBaseUrl = config.providers.codex.base_url.replace(/\/$/, "");
  const path = c.req.path.replace(/^\/codex/, "");
  const query = new URL(c.req.url).search;
  const headers = forwardClientHeaders(c.req.header());
  headers.delete("content-length");
  const host = c.req.header("host");
  headers.delete("X-Forwarded-Host");
  if (host) headers.set("X-Forwarded-Host", host);

  const method = c.req.method.toUpperCase();
  const rawBody =
    method !== "GET" && method !== "HEAD" ? new Uint8Array(await c.req.arrayBuffer()) : undefined;
  const body =
    rawBody &&
    (rawBody.byteLength > 0 || method === "POST" || method === "PUT" || method === "PATCH")
      ? rawBody
      : undefined;
  if (body !== undefined) {
    headers.set("content-length", String(body.byteLength));
  }

  const timeoutMs = config.server.request_timeout * 1000;
  const timeoutSignal = timeoutMs > 0 ? AbortSignal.timeout(timeoutMs) : undefined;
  const clientSignal = c.req.raw.signal;
  const signals = [clientSignal, timeoutSignal].filter((s): s is AbortSignal => Boolean(s));
  const signal = signals.length > 1 ? AbortSignal.any(signals) : signals[0];

  const targetUrl = `${normalizedBaseUrl}${path}${query}`;
  try {
    const upstream = await fetchWithTransientRetry(
      targetUrl,
      {
        method,
        headers,
        body,
        signal,
      },
      { maxRetries: SAFE_RETRY_METHODS.has(method) ? undefined : 0 },
    );
    const respHeaders = new Headers(upstream.headers);
    respHeaders.delete("content-encoding");
    respHeaders.delete("content-length");
    respHeaders.delete("transfer-encoding");

    const shouldOmitBody = method === "HEAD" || NULL_BODY_STATUSES.has(upstream.status);
    if (shouldOmitBody && upstream.body) {
      await upstream.body.cancel().catch(() => {});
    }
    return new Response(shouldOmitBody ? null : upstream.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: respHeaders,
    });
  } catch (error) {
    if (clientSignal?.aborted) {
      throw error;
    }
    const isTimeout =
      Boolean(timeoutSignal?.aborted) || (error instanceof Error && error.name === "TimeoutError");
    const message = error instanceof Error ? error.message : "Unknown upstream error";
    if (isTimeout) {
      return c.json(
        errorFormats.openai.error(
          `Upstream timeout: ${message}`,
          "server_error",
          "upstream_timeout",
        ),
        504,
      );
    }
    return c.json(
      errorFormats.openai.error(`Provider error: ${message}`, "server_error", "upstream_error"),
      502,
    );
  }
});

async function callCodex(
  request: CodexResponsesRequest,
  baseUrl: string,
  headers: Record<string, string>,
): Promise<Response> {
  const endpoint = `${baseUrl.replace(/\/$/, "")}/responses`;
  const timeoutMs = getConfig().server.request_timeout * 1000;
  const upstreamHeaders = buildUpstreamHeaders(headers);
  upstreamHeaders.set("X-Forwarded-Host", headers.host || "");

  const response = await fetchWithTransientRetry(endpoint, {
    method: "POST",
    headers: upstreamHeaders,
    body: JSON.stringify(request),
    signal: timeoutMs > 0 ? AbortSignal.timeout(timeoutMs) : undefined,
  });

  if (!response.ok) {
    throw new ProviderError(response.status, response.statusText, await response.text());
  }

  return response;
}

interface CodexOptions {
  request: CodexResponsesRequest;
  piiResult: PIIDetectResult;
  piiMaskingContext?: PlaceholderContext;
  secretsResult: SecretsProcessResult<CodexResponsesRequest>;
  startTime: number;
  headers: Record<string, string>;
}

function formatCodexForLog(request: CodexResponsesRequest): string | undefined {
  const config = getConfig();
  return formatMaskedRequestForLog(request, responsesExtractor, config);
}

function respondBlocked(
  c: Context,
  body: CodexResponsesRequest,
  secretsResult: SecretsProcessResult<CodexResponsesRequest>,
  startTime: number,
) {
  const secretTypes = secretsResult.blockedTypes ?? [];

  setBlockedHeaders(c, secretTypes);

  logRequest(
    createLogData({
      provider: "codex",
      model: body.model || "unknown",
      startTime,
      secrets: { detected: true, types: secretTypes, masked: false },
      statusCode: 400,
      errorMessage: secretsResult.blockedReason,
    }),
    c.req.header("User-Agent") || null,
  );

  return c.json(
    errorFormats.openai.error(
      `Request blocked: detected secret material (${secretTypes.join(",")}). Remove secrets and retry.`,
      "invalid_request_error",
      "secrets_detected",
    ),
    400,
  );
}

function respondDetectionError(c: Context, body: CodexResponsesRequest, startTime: number) {
  logRequest(
    createLogData({
      provider: "codex",
      model: body.model || "unknown",
      startTime,
      statusCode: 503,
      errorMessage: "Detection service unavailable",
    }),
    c.req.header("User-Agent") || null,
  );

  return c.json(
    errorFormats.openai.error(
      "Detection service unavailable",
      "server_error",
      "service_unavailable",
    ),
    503,
  );
}

function respondRouteModeBlocked(
  c: Context,
  body: CodexResponsesRequest,
  piiResult: PIIDetectResult,
  secretsResult: SecretsProcessResult<CodexResponsesRequest>,
  startTime: number,
) {
  const message =
    "Codex route mode cannot route sensitive requests to a local provider. Use mask mode or remove sensitive data.";

  setResponseHeaders(
    c,
    "route",
    "codex",
    toPIIHeaderData(piiResult),
    toSecretsHeaderData(secretsResult),
  );

  logRequest(
    createLogData({
      provider: "codex",
      model: body.model || "unknown",
      startTime,
      pii: toPIILogData(piiResult),
      secrets: toSecretsLogData(secretsResult),
      statusCode: 400,
      errorMessage: message,
    }),
    c.req.header("User-Agent") || null,
  );

  return c.json(
    errorFormats.openai.error(message, "invalid_request_error", "route_mode_not_supported"),
    400,
  );
}

async function sendToCodex(c: Context, originalRequest: CodexResponsesRequest, opts: CodexOptions) {
  const config = getConfig();
  const { request, piiResult, piiMaskingContext, secretsResult, startTime, headers } = opts;
  const maskedContent =
    piiResult.hasPII || secretsResult.masked ? formatCodexForLog(request) : undefined;

  setResponseHeaders(
    c,
    config.mode,
    "codex",
    toPIIHeaderData(piiResult),
    toSecretsHeaderData(secretsResult),
  );

  try {
    const response = await callCodex(request, config.providers.codex.base_url, headers);

    const contentType = response.headers.get("content-type") || "";
    if (contentType.includes("text/event-stream") || request.stream === true) {
      if (!response.body) {
        throw new Error("No response body for streaming request");
      }
      logCodexSuccess(c, originalRequest, startTime, piiResult, secretsResult, maskedContent);
      return respondStreaming(
        c,
        response.body,
        piiMaskingContext,
        secretsResult.maskingContext,
        config.masking,
      );
    }

    const responseBody = (await response.json()) as CodexResponsesResponse;
    logCodexSuccess(c, originalRequest, startTime, piiResult, secretsResult, maskedContent);

    return respondJson(
      c,
      responseBody,
      piiMaskingContext,
      secretsResult.maskingContext,
      config.masking,
    );
  } catch (error) {
    return handleProviderError(
      c,
      error,
      {
        provider: "codex",
        model: originalRequest.model || "unknown",
        startTime,
        pii: toPIILogData(piiResult),
        secrets: toSecretsLogData(secretsResult),
        maskedContent,
        userAgent: c.req.header("User-Agent") || null,
      },
      (msg) => errorFormats.openai.error(msg, "server_error", "upstream_error"),
    );
  }
}

function logCodexSuccess(
  c: Context,
  originalRequest: CodexResponsesRequest,
  startTime: number,
  piiResult: PIIDetectResult,
  secretsResult: SecretsProcessResult<CodexResponsesRequest>,
  maskedContent?: string,
) {
  logRequest(
    createLogData({
      provider: "codex",
      model: originalRequest.model || "unknown",
      startTime,
      pii: toPIILogData(piiResult),
      secrets: toSecretsLogData(secretsResult),
      maskedContent,
      statusCode: 200,
    }),
    c.req.header("User-Agent") || null,
  );
}

function respondStreaming(
  c: Context,
  stream: ReadableStream<Uint8Array>,
  piiContext?: PlaceholderContext,
  secretsContext?: PlaceholderContext,
  maskingConfig = getConfig().masking,
) {
  setStreamingHeaders(c);

  if (piiContext || secretsContext) {
    return c.body(
      createResponsesUnmaskingStream(stream, piiContext, maskingConfig, secretsContext),
    );
  }

  return c.body(stream);
}

function respondJson(
  c: Context,
  response: CodexResponsesResponse,
  piiContext?: PlaceholderContext,
  secretsContext?: PlaceholderContext,
  maskingConfig = getConfig().masking,
) {
  const result = restoreResponse(response, responsesExtractor, maskingConfig, {
    piiContext,
    secretsContext,
  });

  return c.json(result);
}
