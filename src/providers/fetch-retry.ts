/**
 * Bounded retry helper for transient pre-response upstream transport/TLS errors.
 * Only retries errors raised before an HTTP response is received; never bypasses
 * TLS verification and never retries HTTP error responses or aborted requests.
 */

import { ProviderError } from "./errors";

const TRANSIENT_ERROR_CODES = new Set([
  "UNKNOWN_CERTIFICATE_VERIFICATION_ERROR",
  "ECONNRESET",
  "ECONNREFUSED",
  "ETIMEDOUT",
  "EPIPE",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "UND_ERR_CONNECT_TIMEOUT",
  "UND_ERR_SOCKET",
  "FailedToOpenSocket",
  "ConnectionClosed",
]);

const TRANSIENT_MESSAGE_SNIPPETS = [
  "unknown certificate verification error",
  "socket connection was closed unexpectedly",
  "failed to open socket",
  "unable to connect",
  "econnreset",
];

function extractErrorChain(error: unknown): Array<Record<string, unknown>> {
  const chain: Array<Record<string, unknown>> = [];
  let current: unknown = error;
  for (let depth = 0; depth < 4 && current && typeof current === "object"; depth++) {
    const record = current as Record<string, unknown>;
    chain.push(record);
    current = record.cause;
  }
  return chain;
}

export function isTransientTransportError(error: unknown): boolean {
  if (!error || typeof error !== "object" || error instanceof ProviderError) {
    return false;
  }

  for (const node of extractErrorChain(error)) {
    const name = typeof node.name === "string" ? node.name : "";
    if (name === "AbortError" || name === "TimeoutError") {
      return false;
    }
  }

  for (const node of extractErrorChain(error)) {
    const code = typeof node.code === "string" ? node.code : "";
    if (code && TRANSIENT_ERROR_CODES.has(code)) {
      return true;
    }
    const message = typeof node.message === "string" ? node.message.toLowerCase() : "";
    if (message && TRANSIENT_MESSAGE_SNIPPETS.some((snippet) => message.includes(snippet))) {
      return true;
    }
  }

  return false;
}

export interface TransientRetryOptions {
  maxRetries?: number;
  baseDelayMs?: number;
  sleepFn?: (ms: number, signal?: AbortSignal) => Promise<void>;
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  if (signal?.aborted) {
    return Promise.reject(signal.reason ?? new DOMException("Aborted", "AbortError"));
  }
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason ?? new DOMException("Aborted", "AbortError"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export async function fetchWithTransientRetry(
  input: string | URL,
  init: RequestInit,
  options: TransientRetryOptions = {},
): Promise<Response> {
  const maxRetries = options.maxRetries ?? 2;
  const baseDelayMs = options.baseDelayMs ?? 150;
  const sleepFn = options.sleepFn ?? defaultSleep;

  for (let attempt = 0; ; attempt++) {
    try {
      return await fetch(input, init);
    } catch (error) {
      if (init.signal?.aborted || attempt >= maxRetries || !isTransientTransportError(error)) {
        throw error;
      }
      const code =
        error && typeof error === "object" && typeof (error as { code?: unknown }).code === "string"
          ? (error as { code: string }).code
          : "TRANSPORT_ERROR";
      console.warn(
        `Upstream transport error (${code}), retrying attempt ${attempt + 2}/${maxRetries + 1}`,
      );
      await sleepFn(baseDelayMs * 2 ** attempt, init.signal ?? undefined);
      if (init.signal?.aborted) {
        throw init.signal.reason ?? error;
      }
    }
  }
}
