import { afterEach, describe, expect, mock, spyOn, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Hono } from "hono";
import { getConfig, reloadConfig, setConfigForTest, setRuntimeStrictAllPrices } from "../config";
import { getLogger, Logger, normalizeRequestSource } from "../logging/logger";
import { PIIDetector } from "../pii/detect";

mock.module("../logging/logger", () => ({
  getLogger,
  Logger,
  logRequest: mock(() => {}),
  normalizeRequestSource,
}));

const { createApiRoutes } = await import("./api");
const { createDashboardRoutes } = await import("./dashboard");

describe("production reload integration (/api/policy/reload + detector + dashboard auth)", () => {
  const originalFetch = globalThis.fetch;
  const baselineConfig = getConfig();
  let tempDir: string | null = null;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    setRuntimeStrictAllPrices(null);
    setConfigForTest(baselineConfig);
    if (tempDir) {
      rmSync(tempDir, { recursive: true, force: true });
      tempDir = null;
    }
  });

  test("hot-reloads detector entities, denylist, and dashboard auth via default production routes without leaking YAML warnings", async () => {
    tempDir = mkdtempSync(join(tmpdir(), "pasteguard-reload-e2e-"));
    const cfgPath = join(tempDir, "config.yaml");

    writeFileSync(
      cfgPath,
      `
mode: mask
providers: {}
server:
  policy_token: e2e-reload-secret
pii_detection:
  detector_url: http://localhost:5002
  strict_all_prices: false
  entities:
    - PERSON
    - EMAIL_ADDRESS
masking:
  denylist:
    - pattern: "原始供应商甲"
      type: SUPPLIER_NAME
      regex: false
logging:
  driver: sqlite
  database: ${join(tempDir, "e2e.db")}
dashboard:
  enabled: true
`,
    );

    reloadConfig(cfgPath);

    const observedDetectorBodies: Array<{ entities?: string[] }> = [];
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.endsWith("/analyze")) {
        observedDetectorBodies.push(JSON.parse(String(init?.body || "{}")));
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return originalFetch(input, init);
    }) as typeof fetch;

    const app = new Hono();
    app.route(
      "/api",
      createApiRoutes(() => new PIIDetector()),
    );
    app.route(
      "/dashboard",
      createDashboardRoutes(undefined, async () => ".built {}"),
    );

    // 1. Before reload: dashboard open, detector receives boot entities, new supplier not masked yet
    expect((await app.request("/dashboard")).status).toBe(200);
    const m1 = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "联系原始供应商甲与新增供应商乙" }),
    });
    expect(m1.status).toBe(200);
    const body1 = (await m1.json()) as { masked: string };
    expect(body1.masked).not.toContain("原始供应商甲");
    expect(body1.masked).toContain("新增供应商乙");
    expect(observedDetectorBodies.at(-1)?.entities).toEqual(["PERSON", "EMAIL_ADDRESS"]);

    // 2. Duplicate YAML keys or unresolved tags must fail closed (500) AND not log YAML/secret lines
    const prevCfgRef = getConfig();
    const warnSpy = spyOn(console, "warn").mockImplementation(() => {});
    const errSpy = spyOn(console, "error").mockImplementation(() => {});
    try {
      for (const badYaml of [
        `
mode: mask
providers: {}
server:
  policy_token: first-secret-should-not-log
  policy_token: second-secret-should-not-log
pii_detection:
  detector_url: http://localhost:5002
`,
        `
mode: mask
providers: {}
server:
  policy_token: !LEAK_TAG super-secret-token-value
  port: not-a-number
pii_detection:
  detector_url: http://localhost:5002
`,
      ]) {
        writeFileSync(cfgPath, badYaml);
        const badRes = await app.request("/api/policy/reload", {
          method: "POST",
          headers: { Authorization: "Bearer e2e-reload-secret" },
        });
        expect(badRes.status).toBe(500);
        expect(await badRes.json()).toEqual({
          error: { message: "Failed to reload configuration", type: "config_reload_error" },
        });
        expect(getConfig()).toBe(prevCfgRef);
        expect(getConfig().server.policy_token).toBe("e2e-reload-secret");
      }
      const loggedText = [...warnSpy.mock.calls, ...errSpy.mock.calls]
        .flat()
        .map(String)
        .join("\n");
      expect(loggedText).not.toContain("LEAK_TAG");
      expect(loggedText).not.toContain("super-secret-token-value");
      expect(loggedText).not.toContain("first-secret-should-not-log");
      expect(loggedText).not.toContain("second-secret-should-not-log");
    } finally {
      warnSpy.mockRestore();
      errSpy.mockRestore();
    }

    // 3. Valid reload updates entities, denylist, and dashboard.auth while preserving runtime strictness
    setRuntimeStrictAllPrices(true);
    writeFileSync(
      cfgPath,
      `
mode: mask
providers: {}
server:
  policy_token: e2e-reload-secret
pii_detection:
  detector_url: http://localhost:5002
  strict_all_prices: false
  entities:
    - CUSTOMER_NAME
    - COST_FLOOR
masking:
  denylist:
    - pattern: "原始供应商甲"
      type: SUPPLIER_NAME
      regex: false
    - pattern: "新增供应商乙"
      type: SUPPLIER_NAME
      regex: false
logging:
  driver: sqlite
  database: ${join(tempDir, "e2e.db")}
dashboard:
  enabled: true
  auth:
    username: admin
    password: new-dash-secret-pw
`,
    );

    const okRes = await app.request("/api/policy/reload", {
      method: "POST",
      headers: { Authorization: "Bearer e2e-reload-secret" },
    });
    expect(okRes.status).toBe(200);
    expect(await okRes.json()).toEqual({
      ok: true,
      reloaded: true,
      denylist_count: 2,
      allowlist_count: 1,
      entities_count: 2,
      strict_all_prices: true,
    });

    // Detector and masking immediately reflect reloaded config
    const m2 = await app.request("/api/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "联系新增供应商乙核对报价" }),
    });
    expect(m2.status).toBe(200);
    const body2 = (await m2.json()) as { masked: string };
    expect(body2.masked).not.toContain("新增供应商乙");
    expect(body2.masked).toContain("[[SUPPLIER_NAME_");
    expect(observedDetectorBodies.at(-1)?.entities).toEqual(["CUSTOMER_NAME", "COST_FLOOR"]);

    // Dashboard immediately enforces reloaded credentials (401 without / wrong auth, 200 with new auth)
    expect((await app.request("/dashboard")).status).toBe(401);
    expect(
      (
        await app.request("/dashboard", {
          headers: { Authorization: `Basic ${Buffer.from("admin:wrong").toString("base64")}` },
        })
      ).status,
    ).toBe(401);
    expect(
      (
        await app.request("/dashboard", {
          headers: {
            Authorization: `Basic ${Buffer.from("admin:new-dash-secret-pw").toString("base64")}`,
          },
        })
      ).status,
    ).toBe(200);
  });
});
