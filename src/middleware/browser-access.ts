import type { MiddlewareHandler } from "hono";
import { cors } from "hono/cors";

const PROXY_PATH_PREFIXES = ["/openai", "/anthropic", "/codex"];
const POLICY_PATH_PREFIX = "/api/policy";
const publicCors = cors();

function matchesPrefix(path: string, prefix: string): boolean {
  return path === prefix || path.startsWith(`${prefix}/`);
}

function isProxyPath(path: string): boolean {
  return PROXY_PATH_PREFIXES.some((prefix) => matchesPrefix(path, prefix));
}

function isPolicyPath(path: string): boolean {
  return matchesPrefix(path, POLICY_PATH_PREFIX);
}

export const browserAccessMiddleware: MiddlewareHandler = async (c, next) => {
  if (matchesPrefix(c.req.path, "/dashboard")) {
    return next();
  }

  const isProxy = isProxyPath(c.req.path);
  const isPolicy = isPolicyPath(c.req.path);
  if (!isProxy && !isPolicy) return publicCors(c, next);

  const secFetchSite = c.req.header("sec-fetch-site")?.trim().toLowerCase();
  if (c.req.header("origin") || secFetchSite === "cross-site") {
    const message = isPolicy
      ? "Browser requests to /api/policy are not allowed"
      : "Browser proxy requests are not allowed";
    return c.json({ error: { message } }, 403);
  }
  return next();
};
