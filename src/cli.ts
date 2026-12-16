import { z } from "zod";
import { INSPECT_MAX_BYTES, Inspection } from "./privacy/inspect";
import { readRequestText } from "./privacy/request-text";

const Status = z.object({
  strict_all_prices: z.boolean(),
  redaction_mode: z.enum(["strict_all_prices", "three_tier_balanced"]),
  denylist_count: z.number().int().nonnegative(),
  allowlist_count: z.number().int().nonnegative(),
});

async function main() {
  const [command, ...extra] = process.argv.slice(2);
  if (extra.length || (command !== "status" && command !== "inspect")) {
    console.error("用法：bun --no-env-file run cli status | inspect（从 stdin 读取文本）");
    process.exitCode = 2;
    return;
  }

  const base = new URL(process.env.PASTEGUARD_URL || "http://127.0.0.1:3000");
  if (
    !["http:", "https:"].includes(base.protocol) ||
    !["127.0.0.1", "[::1]"].includes(base.hostname) ||
    base.username ||
    base.password ||
    base.pathname !== "/" ||
    base.search ||
    base.hash
  )
    throw new Error("代理地址须为本机回环地址。");

  const inspect = command === "inspect";
  const url = new URL(inspect ? "/api/privacy/inspect" : "/api/policy", base);
  let body: string | undefined;
  if (inspect) {
    body = await readRequestText(
      new Request(url, { method: "POST", body: Bun.stdin.stream() }),
      INSPECT_MAX_BYTES,
    ).catch(() => undefined);
    if (!body?.trim()) throw new Error("请通过 stdin 提供不超过 32,000 字节的 UTF-8 文本。");
  }
  const response = await fetch(url, {
    method: inspect ? "POST" : "GET",
    headers: inspect ? { "Content-Type": "text/plain; charset=utf-8" } : undefined,
    body,
    redirect: "error",
    signal: AbortSignal.timeout(30_000),
  }).catch(() => null);

  if (!response?.ok) throw new Error("无法读取本机代理的隐私结果。");
  const result = (inspect ? Inspection : Status).safeParse(await response.json().catch(() => null));
  if (!result.success) throw new Error("代理返回的隐私结果格式无效。");
  console.log(JSON.stringify(result.data));
}

await main().catch((error) => {
  // Output only fixed messages. Malformed URLs and transport errors can include input.
  const messages = [
    "代理地址须为本机回环地址。",
    "请通过 stdin 提供不超过 32,000 字节的 UTF-8 文本。",
    "无法读取本机代理的隐私结果。",
    "代理返回的隐私结果格式无效。",
  ];
  console.error(messages.includes(error.message) ? error.message : "隐私命令执行失败。");
  process.exitCode = 1;
});
