import { afterEach, beforeEach, expect, spyOn, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Hono } from "hono";
import {
  getConfig,
  loadConfig,
  reloadConfig,
  setConfigForTest,
  setRuntimeStrictAllPrices,
} from "../config";
import { browserAccessMiddleware } from "../middleware/browser-access";
import { APPROVAL_HEADER, APPROVAL_LIFETIME_MS, APPROVAL_PATH } from "../privacy/one-time";
import { createApiRoutes } from "../routes/api";
import { createDashboardRoutes } from "../routes/dashboard";
import { openaiRoutes } from "../routes/openai";

const token = "synthetic-approval-passphrase-for-tests-only";
const policyToken = "synthetic-policy-key";
const admin = `Basic ${btoa("synthetic-admin:synthetic-dashboard-password")}`;
const origin = "http://pasteguard.test";
const price = "19.90元";
const prompt = "请将以下公开售价翻译成英文。公开售价：";
const model = "fictional-model";
const approvedBody = JSON.stringify({
  model,
  messages: [{ role: "user", content: prompt + price }],
});
const path = "/dashboard/privacy";
const originalFetch = globalThis.fetch;
const baseline = loadConfig("./config.example.yaml");
const originalToken = process.env.PASTEGUARD_APPROVAL_TOKEN;
const originalPolicyToken = process.env.PASTEGUARD_POLICY_TOKEN;

let app: Hono;
let directory: string;
let configFile: string;
let sent: Array<{ url: string; body: string; headers: Headers; redirect?: RequestRedirect }>;
let failSend: boolean;
let failScan: boolean;

function form(action: string, fields: Record<string, string>, auth = admin, from = origin) {
  return app.request(`${origin + path}/${action}`, {
    method: "POST",
    headers: { origin: from, "sec-fetch-site": "same-origin", authorization: auth },
    body: new URLSearchParams(fields),
  });
}

async function panelConfirmation(auth = admin) {
  const page = await app.request(origin + path, { headers: { authorization: auth } });
  return /name="confirmation" value="([a-f\d]+)"/.exec(await page.text())?.[1] ?? "";
}

async function approve(
  id: string,
  request = approvedBody,
  credential = token,
  auth = admin,
  confirmation?: string,
) {
  return form(
    "approve",
    {
      request_id: id,
      request,
      approval_token: credential,
      confirm: "yes",
      confirmation: confirmation ?? (await panelConfirmation(auth)),
    },
    auth,
  );
}

function requestId(now = Date.now()) {
  return `${now}.${crypto.randomUUID()}`;
}

function send(body = approvedBody, id?: string, endpoint = APPROVAL_PATH) {
  return app.request(origin + endpoint, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-pasteguard-strict-prices": "false",
      ...(id === undefined ? {} : { [APPROVAL_HEADER]: id, authorization: "Bearer agent-key" }),
    },
    body,
  });
}

function fixture({ authentication = true, upstream = "first.example.test", strict = true } = {}) {
  writeFileSync(
    configFile,
    `
mode: mask
providers:
  openai:
    base_url: https://${upstream}/v1
    api_key: synthetic-upstream-key
server:
  policy_token: ${authentication ? policyToken : '""'}
pii_detection:
  detector_url: http://localhost:5019
  strict_all_prices: ${strict}
dashboard:
  enabled: true
  approval_model: ${model}
${authentication ? "  auth: { username: synthetic-admin, password: synthetic-dashboard-password }" : ""}
logging:
  database: ":memory:"
  log_masked_content: true
masking:
  allowlist: ["${price}", "28.5%"]
`,
  );
  reloadConfig(configFile);
}

function fakeEntities(text: string, strict: boolean) {
  const known = [
    ["COST_FLOOR", "77.00元"],
    ["EMAIL_ADDRESS", "fictional@example.test"],
    ...(strict
      ? [
          ["STRICT_PRICE", price],
          ["STRICT_PROFIT", "28.5%"],
        ]
      : []),
  ];
  return known.flatMap(([entity_type, value]) =>
    Array.from(text.matchAll(new RegExp(value.replaceAll(".", "\\."), "g")), (match) => ({
      entity_type,
      start: match.index,
      end: match.index + value.length,
      score: 1,
    })),
  );
}

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), "pasteguard-privacy-e2e-"));
  configFile = join(directory, "fictional.yaml");
  process.env.PASTEGUARD_APPROVAL_TOKEN = token;
  delete process.env.PASTEGUARD_POLICY_TOKEN;
  setRuntimeStrictAllPrices(null);
  fixture();
  sent = [];
  failSend = false;
  failScan = false;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const body = String(init?.body);
    if (url.startsWith("http://localhost:5019/")) {
      if (failScan) return new Response("private detector diagnostics", { status: 503 });
      const request = JSON.parse(body);
      return Response.json(
        request.texts
          ? request.texts.map((text: string) => fakeEntities(text, request.strict_all_prices))
          : fakeEntities(request.text, request.strict_all_prices),
      );
    }
    if (
      url === "https://first.example.test/v1/chat/completions" ||
      url === "https://second.example.test/v1/chat/completions"
    ) {
      sent.push({ url, body, headers: new Headers(init?.headers), redirect: init?.redirect });
      if (failSend) throw new Error("Failed to open socket with upstream private diagnostics");
      return Response.json({
        id: "fictional-completion",
        object: "chat.completion",
        created: 0,
        model,
        choices: [
          {
            index: 0,
            message: { role: "assistant", content: "Fictional reply" },
            finish_reason: "stop",
          },
        ],
      });
    }
    throw new Error("Unexpected synthetic fetch");
  }) as typeof fetch;
  app = new Hono();
  app.use("*", browserAccessMiddleware);
  app.route("/api", createApiRoutes());
  app.route("/dashboard", createDashboardRoutes());
  app.route("/openai", openaiRoutes);
});

afterEach(() => {
  globalThis.fetch = originalFetch;
  if (originalToken === undefined) delete process.env.PASTEGUARD_APPROVAL_TOKEN;
  else process.env.PASTEGUARD_APPROVAL_TOKEN = originalToken;
  if (originalPolicyToken !== undefined) process.env.PASTEGUARD_POLICY_TOKEN = originalPolicyToken;
  setRuntimeStrictAllPrices(null);
  setConfigForTest(baseline);
  rmSync(directory, { recursive: true, force: true });
});

test("the Chinese panel requires admin auth, accepts only same-origin changes, and saves the default", async () => {
  expect((await app.request(origin + path)).status).toBe(401);
  const panel = await app.request(origin + path, { headers: { authorization: admin } });
  expect(panel.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
  expect(panel.headers.get("cache-control")).toBe("no-store");
  expect(await panel.text()).toContain("单次授权");
  expect(
    (await form("policy", { policy: "balanced" }, admin, "https://other.example.test")).status,
  ).toBe(403);
  expect((await form("policy", { policy: "balanced" })).status).toBe(200);
  expect(readFileSync(`${configFile}.privacy-policy`, "utf8")).toBe("balanced\n");

  setConfigForTest(null);
  reloadConfig(configFile);
  expect(await (await app.request("/api/policy")).json()).toMatchObject({
    strict_all_prices: false,
  });
  expect((await form("policy", { policy: "strict" })).status).toBe(200);
  expect(await (await app.request("/api/policy")).json()).toMatchObject({
    strict_all_prices: true,
  });
});

test("balanced keeps ordinary prices and margin, strict masks them and keeps bottom prices and PII protected", async () => {
  const text = `底价 77.00元，售价 ${price}，毛利率 28.5%，fictional@example.test`;
  const body = JSON.stringify({
    model,
    messages: [
      { role: "user", content: text },
      { role: "system", content: "毛利率 28.5%" },
    ],
  });
  expect((await form("policy", { policy: "balanced" })).status).toBe(200);
  expect((await send(body)).status).toBe(200);
  expect(sent.at(-1)?.body).toContain(price);
  expect(sent.at(-1)?.body).toContain("28.5%");
  expect(sent.at(-1)?.body).not.toContain("77.00元");
  expect((await form("policy", { policy: "strict" })).status).toBe(200);
  expect((await send(body)).status).toBe(200);
  for (const value of [price, "28.5%", "77.00元", "fictional@example.test"]) {
    expect(sent.at(-1)?.body).not.toContain(value);
  }
});

test("no credentials disables both controls, and dashboard auth alone cannot approve", async () => {
  const id = requestId();
  expect((await approve(id, approvedBody, policyToken)).status).toBe(403);
  expect((await approve(id, approvedBody, token, "")).status).toBe(401);
  expect((await send(approvedBody, id)).status).toBe(403);
  fixture({ authentication: false });
  expect((await form("policy", { policy: "balanced" }, "")).status).toBe(403);
  expect((await approve(id, approvedBody, token, "")).status).toBe(403);
  expect((await send(approvedBody, id)).status).toBe(403);
  expect(sent).toHaveLength(0);
});

test("approval binds exact bytes, endpoint, model and server config; only one concurrent redemption sends", async () => {
  const id = requestId();
  const authorized = await approve(id);
  expect(authorized.status).toBe(200);
  const html = await authorized.text();
  for (const value of [id, price, token]) expect(html).not.toContain(value);
  expect((await send(approvedBody.replace(price, "19.91元"), id)).status).toBe(403);
  expect((await send(` ${approvedBody}`, id)).status).toBe(403);
  expect((await send(approvedBody.replace(model, "another-model"), id)).status).toBe(403);
  expect((await send(approvedBody, id, "/openai/v1/responses")).status).toBe(403);
  expect((await send(approvedBody, id, `${APPROVAL_PATH}?route=somewhere`)).status).toBe(403);
  expect(sent).toHaveLength(0);

  const changedDestination = requestId();
  expect((await approve(changedDestination)).status).toBe(200);
  const provider = getConfig().providers.openai;
  const originalUrl = provider.base_url;
  provider.base_url = "https://second.example.test/v1";
  try {
    expect((await send(approvedBody, changedDestination)).status).toBe(403);
  } finally {
    provider.base_url = originalUrl;
  }

  const results = await Promise.all([send(approvedBody, id), send(approvedBody, id)]);
  expect(results.map((response) => response.status).sort()).toEqual([200, 403]);
  expect(sent).toHaveLength(1);
  expect(sent[0].url).toBe("https://first.example.test/v1/chat/completions");
  expect(sent[0].body).toBe(approvedBody);
  expect(sent[0].headers.get("authorization")).toBe("Bearer synthetic-upstream-key");
  expect(sent[0].headers.has(APPROVAL_HEADER)).toBe(false);
  expect(sent[0].redirect).toBe("error");
  expect((await approve(id)).status).toBe(403);
  expect((await send(approvedBody, id)).status).toBe(403);

  const beforeReload = requestId();
  expect((await approve(beforeReload)).status).toBe(200);
  fixture();
  expect((await send(approvedBody, beforeReload)).status).toBe(403);
});

test("an expired approval cannot send, even after submitting the form again", async () => {
  const now = Date.now();
  const clock = spyOn(Date, "now").mockReturnValue(now);
  try {
    const id = requestId(now);
    expect((await approve(id)).status).toBe(200);
    clock.mockReturnValue(now + APPROVAL_LIFETIME_MS);
    expect((await send(approvedBody, id)).status).toBe(403);
    expect((await approve(id)).status).toBe(403);
    expect(sent).toHaveLength(0);
  } finally {
    clock.mockRestore();
  }
});

test("a form displayed for an old destination cannot approve a new destination", async () => {
  const confirmation = await panelConfirmation();
  expect(confirmation).not.toBe("");
  fixture({ upstream: "second.example.test" });
  const id = requestId();
  expect((await approve(id, approvedBody, token, admin, confirmation)).status).toBe(403);
  expect((await send(approvedBody, id)).status).toBe(403);
  expect(sent).toHaveLength(0);
});

test("additional materials and sensitive amounts cannot be selected for release", async () => {
  for (const changed of [
    approvedBody.replace("公开售价：", "底价："),
    approvedBody.replace("公开售价：", "毛利率："),
    approvedBody.replace(price, `${price}，客户 fictional@example.test`),
    approvedBody.replace(price, `${price}，PASSWORD=fictional-secret`),
    approvedBody.replace(price, `${price}，底价 77.00元`),
    approvedBody.replace('{"model"', '{"tools":[],"model"'),
  ])
    expect((await approve(requestId(), changed)).status).toBe(403);

  const id = requestId();
  expect((await approve(id)).status).toBe(200);
  getConfig().masking.denylist = [{ pattern: price, type: "COST_FLOOR", regex: false }];
  expect((await send(approvedBody, id)).status).toBe(403);
  expect(sent).toHaveLength(0);
});

test("failed detection or upstream send consumes the approval, and the upstream is never retried", async () => {
  const scan = requestId();
  expect((await approve(scan)).status).toBe(200);
  failScan = true;
  expect((await send(approvedBody, scan)).status).toBe(502);
  failScan = false;
  expect((await send(approvedBody, scan)).status).toBe(403);
  expect(sent).toHaveLength(0);

  const fail = requestId();
  expect((await approve(fail)).status).toBe(200);
  failSend = true;
  const failure = await send(approvedBody, fail);
  expect(failure.status).toBe(502);
  expect(await failure.text()).not.toContain("diagnostics");
  expect((await send(approvedBody, fail)).status).toBe(403);
  expect(sent).toHaveLength(1);
});

test("inspect returns only fixed recommendations and counts without posting to the model", async () => {
  const inspect = await app.request("/api/privacy/inspect", {
    method: "POST",
    headers: { "content-type": "text/plain; charset=utf-8" },
    body: `售价 ${price}，毛利率 28.5%，fictional@example.test`,
  });
  expect(inspect.status).toBe(200);
  expect(inspect.headers.get("cache-control")).toBe("no-store");
  expect(await inspect.json()).toEqual({
    counts: { STRICT_PRICE: 1, STRICT_PROFIT: 1, EMAIL_ADDRESS: 1 },
    recommendation: "检测到敏感信息，请先脱敏再发送。",
  });
  expect(sent).toHaveLength(0);
});

test("the Bun CLI consumes stdin and serializes the API results without any write command", async () => {
  const text = `虚构售价 ${price}`;
  const status = await (await app.request("/api/policy")).json();
  const inspection = await (
    await app.request("/api/privacy/inspect", {
      method: "POST",
      headers: { "content-type": "text/plain" },
      body: text,
    })
  ).json();
  const preload = join(directory, "mock-fetch.ts");
  writeFileSync(
    preload,
    `
    globalThis.fetch = async (url, init) => {
      const request = new Request(url, init);
      if (request.headers.has("authorization") || init.redirect !== "error") throw new Error();
      if (url.pathname === "/api/policy" && request.method === "GET") {
        return Response.json(${JSON.stringify(status)});
      }
      if (url.pathname === "/api/privacy/inspect" && request.method === "POST" &&
          await request.text() === ${JSON.stringify(text)}) {
        return Response.json(${JSON.stringify(inspection)});
      }
      throw new Error();
    };
  `,
  );
  const cli = (args: string[], input = "") =>
    Bun.spawnSync(
      [
        process.execPath,
        "--no-env-file",
        "--preload",
        preload,
        join(import.meta.dir, "../cli.ts"),
        ...args,
      ],
      { env: {}, stdin: new Blob([input]) },
    );

  const initial = cli(["status"]);
  expect(initial.exitCode).toBe(0);
  expect(JSON.parse(initial.stdout.toString())).toMatchObject({ strict_all_prices: true });

  const inspected = cli(["inspect"], text);
  expect(inspected.exitCode).toBe(0);
  expect(JSON.parse(inspected.stdout.toString())).toEqual({
    counts: { STRICT_PRICE: 1 },
    recommendation: "检测到价格或毛利，建议使用严格策略。",
  });
  expect(inspected.stdout.toString()).not.toContain(price);
  expect(cli(["approve"]).exitCode).toBe(2);
  expect(cli(["status", "balanced"]).exitCode).toBe(2);
  expect(await (await app.request("/api/policy")).json()).toMatchObject({
    strict_all_prices: true,
  });
  expect(sent).toHaveLength(0);
});

test("a newly saved policy invalidates an approval while the request is being checked", async () => {
  const id = requestId();
  expect((await approve(id)).status).toBe(200);
  const started = Promise.withResolvers<void>();
  const continueScan = Promise.withResolvers<void>();
  const fakeFetch = globalThis.fetch;
  globalThis.fetch = (async (input, init) => {
    if (String(input).startsWith("http://localhost:5019/")) {
      started.resolve();
      await continueScan.promise;
    }
    return fakeFetch(input, init);
  }) as typeof fetch;

  const pending = Promise.resolve(send(approvedBody, id));
  // If the route rejects before scanning, surface that failure instead of hanging.
  expect(
    await Promise.race([started.promise.then(() => "scanning"), pending.then(() => "returned")]),
  ).toBe("scanning");
  try {
    expect((await form("policy", { policy: "balanced" })).status).toBe(200);
    expect((await form("policy", { policy: "strict" })).status).toBe(200);
  } finally {
    continueScan.resolve();
  }
  expect((await pending).status).toBe(403);
  expect(sent).toHaveLength(0);
});
