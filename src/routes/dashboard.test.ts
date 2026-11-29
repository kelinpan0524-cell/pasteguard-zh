import { describe, expect, mock, test } from "bun:test";
import vm from "node:vm";
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { createDashboardRoutes } from "./dashboard";

const auth = { username: "admin", password: "test-password" };
const credentials = { Authorization: `Basic ${btoa(`${auth.username}:${auth.password}`)}` };

function createApp(buildStyles?: () => Promise<string>) {
  const app = new Hono();
  app.route("/dashboard", createDashboardRoutes(auth, buildStyles));
  // Like src/index.ts, without logging the expected build failure
  app.onError((error, c) =>
    error instanceof HTTPException ? error.getResponse() : c.text("Internal Server Error", 500),
  );
  return app;
}

function requestCss(app: Hono, headers: Record<string, string> = credentials) {
  return app.request("/dashboard/tailwind.css", { headers });
}

describe("GET /dashboard/tailwind.css", () => {
  test("serves the Tailwind CSS for the dashboard classes", async () => {
    const res = await requestCss(createApp());

    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("text/css; charset=utf-8");

    const css = await res.text();
    expect(css).toContain("tailwindcss");
    // Utility classes used by src/views/dashboard/page.tsx
    expect(css).toContain(".grid-cols-6");
    expect(css).toContain(".rounded-xl");
  });

  test("only generates classes found in the dashboard views", async () => {
    const css = await (await requestCss(createApp())).text();

    // docker/supervisord.conf contains [program:detector], a valid Tailwind candidate
    expect(css).not.toContain("program");
  });

  test("builds the CSS once for concurrent and later requests", async () => {
    const build = mock(
      () => new Promise<string>((resolve) => setTimeout(() => resolve(".built {}"), 20)),
    );
    const app = createApp(build);

    const concurrent = await Promise.all([requestCss(app), requestCss(app), requestCss(app)]);
    const later = await requestCss(app);

    for (const res of [...concurrent, later]) {
      expect(res.status).toBe(200);
      expect(await res.text()).toBe(".built {}");
    }
    expect(build).toHaveBeenCalledTimes(1);
  });

  test("retries a failed build on the next request", async () => {
    const build = mock(async () => {
      if (build.mock.calls.length === 1) throw new Error("build failed");
      return ".built {}";
    });
    const app = createApp(build);

    expect((await requestCss(app)).status).toBe(500);

    const retried = await requestCss(app);
    expect(retried.status).toBe(200);
    expect(await retried.text()).toBe(".built {}");
    expect(build).toHaveBeenCalledTimes(2);
  });

  test("requires the dashboard credentials when auth is enabled", async () => {
    const build = mock(async () => ".built {}");
    const app = createApp(build);

    const anonymous = await requestCss(app, {});
    expect(anonymous.status).toBe(401);
    expect(anonymous.headers.get("www-authenticate")).toContain("PasteGuard Dashboard");

    const wrongPassword = await requestCss(app, {
      Authorization: `Basic ${btoa(`${auth.username}:wrong`)}`,
    });
    expect(wrongPassword.status).toBe(401);
    expect(build).not.toHaveBeenCalled();

    expect((await requestCss(app)).status).toBe(200);
    expect(build).toHaveBeenCalledTimes(1);
  });
});

describe("GET /dashboard", () => {
  test("renders Chinese-first PasteGuard-ZH dashboard with EN toggle, enterprise labels, and HTML escaping", async () => {
    const app = new Hono();
    app.route(
      "/dashboard",
      createDashboardRoutes(undefined, async () => ".built {}"),
    );

    const res = await app.request("/dashboard");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/html");

    const html = await res.text();
    expect(html).toContain('<html lang="zh-CN">');
    expect(html).toContain("PasteGuard-ZH 脱敏引擎看板");
    expect(html).toContain('id="lang-toggle"');
    expect(html).toContain("请求总数");
    expect(html).toContain("最近请求记录");
    expect(html).toContain("敏感类型命中分布");
    expect(html).toContain("BOM成本/进价/底价");
    expect(html).toContain("18 位统一信用代码");
    expect(html).toContain("通用密钥/口令");
    expect(html).toContain("REDACTED_");
    expect(html).toContain("escapeHtml(log.error_message)");
  });

  test("executes client script for route mode, secrets preview, error banner, XSS escape, and EN toggle", async () => {
    const app = new Hono();
    app.route(
      "/dashboard",
      createDashboardRoutes(undefined, async () => ".built {}"),
    );

    const html = await (await app.request("/dashboard")).text();
    const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
    expect(scriptMatch).not.toBeNull();
    const scriptCode = scriptMatch![1];

    const makeEl = (attrs: Record<string, string> = {}) => {
      const attrMap: Record<string, string> = { ...attrs };
      return {
        textContent: "",
        innerHTML: "",
        className: "",
        dataset: {} as Record<string, string>,
        getAttribute: (k: string) => attrMap[k] ?? null,
        setAttribute: (k: string, v: string) => {
          attrMap[k] = v;
        },
      };
    };

    const ids: Record<string, ReturnType<typeof makeEl>> = {
      "lang-toggle": makeEl(),
      "mode-badge": makeEl(),
      "live-dot": makeEl(),
      "live-text": makeEl({ "data-i18n": "live" }),
      "stats-error": makeEl(),
      "stats-grid": makeEl(),
      "charts-grid": makeEl(),
      "total-requests": makeEl(),
      "api-requests": makeEl(),
      "browser-extension-requests": makeEl(),
      "avg-scan": makeEl(),
      "requests-hour": makeEl(),
      "pii-label": makeEl(),
      "pii-requests": makeEl(),
      "proxy-requests": makeEl(),
      "local-requests": makeEl(),
      "provider-split": makeEl(),
      "entity-chart": makeEl(),
      "logs-body": makeEl(),
    };
    const i18nNodes = [ids["live-text"]];

    let failMode = false;
    let failStatsOnly = false;
    const sandbox = {
      window: {} as Record<string, unknown>,
      document: {
        documentElement: { lang: "zh-CN" },
        title: "",
        body: { dataset: {} as Record<string, string> },
        getElementById: (id: string) => ids[id] ?? null,
        querySelectorAll: (sel: string) => (sel === "[data-i18n]" ? i18nNodes : []),
      },
      localStorage: {
        getItem: () => {
          throw new Error("sandboxed");
        },
        setItem: () => {
          throw new Error("sandboxed");
        },
      },
      fetch: async (url: string) => {
        if (failMode || (failStatsOnly && url.includes("/stats"))) {
          return { ok: false, status: 503, json: async () => ({ error: "offline" }) };
        }
        if (url.includes("/stats")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              mode: "route",
              total_requests: 12,
              api_requests: 10,
              browser_extension_requests: 2,
              avg_scan_time_ms: 8,
              requests_last_hour: 5,
              pii_requests: 4,
              pii_percentage: 33,
              proxy_requests: 7,
              local_requests: 5,
              entity_breakdown: [{ entity: "COST_FLOOR", count: 3 }],
            }),
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            logs: [
              {
                id: 1,
                timestamp: "2026-11-29T12:00:00Z",
                source: "openai",
                status_code: 200,
                model: "deepseek-chat",
                entities: "",
                secrets_detected: 1,
                secrets_types: "COMMON_SECRET",
                masked_content: null,
                scan_time_ms: 9,
              },
              {
                id: 2,
                timestamp: "2026-11-29T12:01:00Z",
                source: "openai",
                status_code: 500,
                model: "deepseek-chat",
                entities: "",
                secrets_detected: 0,
                secrets_types: "",
                error_message: "<script>alert(1)</script>",
                scan_time_ms: 1,
              },
            ],
          }),
        };
      },
      setInterval: () => 1,
      console: { error: () => {} },
    };

    vm.runInNewContext(scriptCode, sandbox);
    await new Promise((r) => setTimeout(r, 10));

    // Route mode applies to BOTH grid containers and shows Chinese labels
    expect(ids["stats-grid"].dataset.mode).toBe("route");
    expect(ids["charts-grid"].dataset.mode).toBe("route");
    expect(ids["mode-badge"].textContent).toBe("路由模式 (ROUTE)");
    expect(ids["entity-chart"].innerHTML).toContain("BOM成本/进价/底价");
    // Secrets-only omitted content does NOT claim "no PII or secrets detected"
    expect(ids["logs-body"].innerHTML).toContain("已关闭脱敏正文留存");
    // Error HTML is escaped at runtime
    expect(ids["logs-body"].innerHTML).not.toContain("<script>alert(1)");
    expect(ids["logs-body"].innerHTML).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");

    // Toggling language switches live without refetching (even with broken localStorage)
    (sandbox.window.toggleLang as () => void)();
    expect(ids["mode-badge"].textContent).toBe("ROUTE");
    expect(ids["entity-chart"].innerHTML).toContain("COST_FLOOR");
    expect(ids["lang-toggle"].textContent).toBe("中文");

    // 503 failure marks Live -> Offline and renders explicit error row + stats banner, then recovers
    failMode = true;
    await (sandbox as unknown as { fetchLogs: () => Promise<void> }).fetchLogs();
    expect(ids["live-text"].textContent).toBe("Offline");
    expect(ids["live-dot"].className).toContain("bg-error");
    expect(ids["live-dot"].className).not.toContain("animate-pulse-dot");
    expect(ids["logs-body"].innerHTML).toContain("Failed to load logs (HTTP 503)");

    failMode = false;
    await (sandbox as unknown as { fetchLogs: () => Promise<void> }).fetchLogs();
    expect(ids["live-text"].textContent).toBe("Live");
    expect(ids["live-dot"].className).toContain("animate-pulse-dot");

    // Stats-only 503 renders dedicated stats error banner, keeps logs clean, updates on toggle, and clears on recovery
    failStatsOnly = true;
    await (sandbox as unknown as { fetchStats: () => Promise<void> }).fetchStats();
    await (sandbox as unknown as { fetchLogs: () => Promise<void> }).fetchLogs();
    expect(ids["live-text"].textContent).toBe("Offline");
    expect(ids["stats-error"].className).not.toContain("hidden");
    expect(ids["stats-error"].textContent).toBe("Failed to load stats (HTTP 503)");
    expect(ids["logs-body"].innerHTML).not.toContain("HTTP 503");

    (sandbox.window.toggleLang as () => void)();
    expect(ids["stats-error"].textContent).toBe("统计指标加载失败，等待重试（HTTP 503)");

    failStatsOnly = false;
    await (sandbox as unknown as { fetchStats: () => Promise<void> }).fetchStats();
    expect(ids["stats-error"].className).toBe("hidden");
    expect(ids["stats-error"].textContent).toBe("");
    expect(ids["live-text"].textContent).toBe("实时监控");
    expect(ids["live-dot"].className).toContain("animate-pulse-dot");
  });
});
