import type { MiddlewareHandler } from "hono";

// Bun's default idle timeout; kept exported for compatibility and default fallback.
export const IDLE_TIMEOUT_SECONDS = 10;

type IdleTimeoutEnv = {
  Bindings: { timeout?: (request: Request, seconds: number) => void } | undefined;
};

/**
 * Disables Bun's idle timeout while SSE streams are active so long reasoning pauses
 * (even beyond Bun's 255s cap) do not disconnect the client, then restores the
 * configured base idle timeout when the stream ends.
 */
export function createIdleTimeoutMiddleware(
  restoreTimeoutSeconds = IDLE_TIMEOUT_SECONDS,
): MiddlewareHandler<IdleTimeoutEnv> {
  return async (c, next) => {
    await next();

    const server = c.env;
    const isStream = c.res.headers.get("content-type")?.includes("text/event-stream");
    if (restoreTimeoutSeconds === 0 || !server?.timeout || !isStream) return;
    const body = c.res.body;
    if (!body) return;

    const request = c.req.raw;
    server.timeout(request, 0);
    // Restoring the timeout when the stream ends lets an idle keep-alive connection close again.
    const restoreAtEnd = new TransformStream({
      flush: () => server.timeout?.(request, restoreTimeoutSeconds),
    });
    c.res = new Response(body.pipeThrough(restoreAtEnd), c.res);
  };
}

export const disableIdleTimeoutWhileStreaming = createIdleTimeoutMiddleware(IDLE_TIMEOUT_SECONDS);
