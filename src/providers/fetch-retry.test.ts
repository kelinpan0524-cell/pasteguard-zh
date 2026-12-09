import { afterEach, describe, expect, test } from "bun:test";
import { ProviderError } from "./errors";
import { fetchWithTransientRetry, isTransientTransportError } from "./fetch-retry";

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

describe("isTransientTransportError", () => {
  test("recognizes TLS and socket transport errors including wrapped causes", () => {
    expect(
      isTransientTransportError(
        Object.assign(new Error("unknown certificate verification error"), {
          code: "UNKNOWN_CERTIFICATE_VERIFICATION_ERROR",
        }),
      ),
    ).toBe(true);

    expect(
      isTransientTransportError(
        new TypeError("fetch failed", {
          cause: Object.assign(new Error("read ECONNRESET"), { code: "ECONNRESET" }),
        }),
      ),
    ).toBe(true);

    expect(
      isTransientTransportError(
        new Error("Unable to connect. Is the computer able to access the url?"),
      ),
    ).toBe(true);
  });

  test("rejects ProviderError, AbortError, TimeoutError, and generic programming errors", () => {
    expect(isTransientTransportError(new ProviderError(500, "Internal Server Error", "{}"))).toBe(
      false,
    );
    expect(isTransientTransportError(new DOMException("Aborted", "AbortError"))).toBe(false);
    expect(isTransientTransportError(new DOMException("Timed out", "TimeoutError"))).toBe(false);
    expect(isTransientTransportError(new TypeError("Invalid URL"))).toBe(false);
  });
});

describe("fetchWithTransientRetry", () => {
  test("retries transient transport errors with exponential backoff and succeeds", async () => {
    let calls = 0;
    const delays: number[] = [];
    globalThis.fetch = (async () => {
      calls++;
      if (calls < 3) {
        throw Object.assign(new Error("socket error"), { code: "ECONNRESET" });
      }
      return new Response("ok", { status: 200 });
    }) as unknown as typeof fetch;

    const response = await fetchWithTransientRetry(
      "https://upstream.example/v1/chat/completions",
      { method: "POST", body: "{}" },
      {
        maxRetries: 2,
        baseDelayMs: 10,
        sleepFn: async (ms) => {
          delays.push(ms);
        },
      },
    );

    expect(calls).toBe(3);
    expect(delays).toEqual([10, 20]);
    expect(response.status).toBe(200);
  });

  test("does not retry when signal is aborted or error is non-transient", async () => {
    const controller = new AbortController();
    let calls = 0;
    globalThis.fetch = (async () => {
      calls++;
      controller.abort();
      throw Object.assign(new Error("unknown certificate verification error"), {
        code: "UNKNOWN_CERTIFICATE_VERIFICATION_ERROR",
      });
    }) as unknown as typeof fetch;

    await expect(
      fetchWithTransientRetry(
        "https://upstream.example/v1/chat/completions",
        { method: "POST", signal: controller.signal },
        { sleepFn: async () => {} },
      ),
    ).rejects.toThrow("unknown certificate verification error");
    expect(calls).toBe(1);

    let nonTransientCalls = 0;
    globalThis.fetch = (async () => {
      nonTransientCalls++;
      throw new TypeError("Invalid URL");
    }) as unknown as typeof fetch;

    await expect(
      fetchWithTransientRetry("bad-url", { method: "POST" }, { sleepFn: async () => {} }),
    ).rejects.toThrow("Invalid URL");
    expect(nonTransientCalls).toBe(1);
  });
});
