import type { MiddlewareHandler } from "hono";
import { cors } from "hono/cors";
import { APPROVAL_HEADER, APPROVAL_PATH } from "../privacy/one-time";

const PROXY_PATH_PREFIXES = ["/openai", "/anthropic", "/codex"];
const PRIVACY_PATH_PREFIXES = ["/api/policy", "/api/privacy"];
const publicCors = cors();

function matchesPrefix(path: string, prefix: string): boolean {
  return path === prefix || path.startsWith(`${prefix}/`);
}

function isProxyPath(path: string): boolean {
  return PROXY_PATH_PREFIXES.some((prefix) => matchesPrefix(path, prefix));
}

export const browserAccessMiddleware: MiddlewareHandler = async (c, next) => {
  if (
    c.req.header(APPROVAL_HEADER) !== undefined &&
    (c.req.path !== APPROVAL_PATH || c.req.method !== "POST")
  ) {
    return c.json({ error: { message: "One-time approval rejected" } }, 403);
  }

  if (matchesPrefix(c.req.path, "/dashboard")) {
    return next();
  }

  const isProxy = isProxyPath(c.req.path);
  const isPrivacy = PRIVACY_PATH_PREFIXES.some((prefix) => matchesPrefix(c.req.path, prefix));
  if (!isProxy && !isPrivacy) return publicCors(c, next);

  const secFetchSite = c.req.header("sec-fetch-site")?.trim().toLowerCase();
  if (c.req.header("origin") || secFetchSite === "cross-site") {
    const message = isProxy
      ? "Browser proxy requests are not allowed"
      : "Browser requests to this privacy API are not allowed";
    return c.json({ error: { message } }, 403);
  }
  return next();
};
