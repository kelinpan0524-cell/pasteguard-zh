import { describe, expect, mock, test } from "bun:test";
import { Hono } from "hono";
import {
  createIdleTimeoutMiddleware,
  disableIdleTimeoutWhileStreaming,
  IDLE_TIMEOUT_SECONDS,
} from "./idle-timeout";

const url = "http://127.0.0.1:3000/openai/v1/chat/completions";

function createApp(middleware = disableIdleTimeoutWhileStreaming) {
  const app = new Hono();
  app.use("*", middleware);
  app.post("/openai/v1/chat/completions", (c) =>
    c.body("data: first\n\ndata: [DONE]\n\n", 200, {
      "Content-Type": "text/event-stream",
      "X-PasteGuard-PII-Masked": "true",
    }),
  );
  app.get("/openai/v1/models", (c) => c.json({ data: [] }));
  return app;
}

describe("idle timeout middleware", () => {
  test("turns off the idle timeout for a stream and restores default timeout when it ends", async () => {
    const timeout = mock((_request: Request, _seconds: number) => {});
    const request = new Request(url, { method: "POST" });

    const response = await createApp().fetch(request, { timeout });

    expect(timeout.mock.calls).toEqual([[request, 0]]);
    expect(response.headers.get("content-type")).toBe("text/event-stream");
    expect(response.headers.get("x-pasteguard-pii-masked")).toBe("true");
    expect(await response.text()).toBe("data: first\n\ndata: [DONE]\n\n");
    expect(timeout.mock.calls).toEqual([
      [request, 0],
      [request, IDLE_TIMEOUT_SECONDS],
    ]);
  });

  test("restores a configured base idle timeout when the stream ends", async () => {
    const timeout = mock((_request: Request, _seconds: number) => {});
    const request = new Request(url, { method: "POST" });

    const response = await createApp(createIdleTimeoutMiddleware(255)).fetch(request, { timeout });

    expect(timeout.mock.calls).toEqual([[request, 0]]);
    expect(await response.text()).toBe("data: first\n\ndata: [DONE]\n\n");
    expect(timeout.mock.calls).toEqual([
      [request, 0],
      [request, 255],
    ]);
  });

  test("skips timeout toggling when the base idle timeout is already disabled", async () => {
    const timeout = mock((_request: Request, _seconds: number) => {});
    const request = new Request(url, { method: "POST" });

    const response = await createApp(createIdleTimeoutMiddleware(0)).fetch(request, { timeout });

    expect(await response.text()).toBe("data: first\n\ndata: [DONE]\n\n");
    expect(timeout).not.toHaveBeenCalled();
  });

  test("keeps the idle timeout for responses that are not streams", async () => {
    const timeout = mock((_request: Request, _seconds: number) => {});

    const response = await createApp().fetch(
      new Request("http://127.0.0.1:3000/openai/v1/models"),
      { timeout },
    );

    expect(await response.json()).toEqual({ data: [] });
    expect(timeout).not.toHaveBeenCalled();
  });

  test("passes streams through when no Bun server is attached", async () => {
    const response = await createApp().request(url, { method: "POST" });

    expect(await response.text()).toBe("data: first\n\ndata: [DONE]\n\n");
  });
});
