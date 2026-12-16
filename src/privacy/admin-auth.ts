import { createHash, timingSafeEqual } from "node:crypto";
import type { Context } from "hono";
import { type Config, getConfig, getEffectivePolicyToken } from "../config";

export function timingSafeStringEqual(a: string, b: string): boolean {
  const digestA = createHash("sha256").update(a, "utf-8").digest();
  const digestB = createHash("sha256").update(b, "utf-8").digest();
  return timingSafeEqual(digestA, digestB);
}

export function isBrowserCrossSiteRequest(c: Context): boolean {
  const secFetchSite = c.req.header("sec-fetch-site")?.trim().toLowerCase();
  return Boolean(c.req.header("origin") || secFetchSite === "cross-site");
}

export function matchesDashboardCredentials(c: Context, config: Config): boolean {
  const auth = config.dashboard.auth;
  const match = /^Basic\s+(.+)$/i.exec(c.req.header("authorization")?.trim() ?? "");
  if (!auth?.username || !auth.password || !match) return false;

  const decoded = Buffer.from(match[1].trim(), "base64").toString("utf-8");
  const sep = decoded.indexOf(":");
  if (sep < 0) return false;
  const usernameMatches = timingSafeStringEqual(decoded.slice(0, sep), auth.username);
  const passwordMatches = timingSafeStringEqual(decoded.slice(sep + 1), auth.password);
  return usernameMatches && passwordMatches;
}

export function authorizePolicyMutation(
  c: Context,
  source: "api" | "panel",
  bearer?: string,
): Response | null {
  if (source === "api" && isBrowserCrossSiteRequest(c)) {
    return c.json(
      {
        error: {
          message: "Browser requests to /api/policy are not allowed",
          type: "forbidden",
        },
      },
      403,
    );
  }

  const config = getConfig();
  const policyToken = getEffectivePolicyToken(config);
  const dashboardAuth = config.dashboard.auth;
  const hasDashboardAuth = Boolean(
    dashboardAuth && dashboardAuth.username.length > 0 && dashboardAuth.password.length > 0,
  );

  // Fail-closed: refuse policy mutation unless an explicit credential is configured.
  if (!policyToken && !hasDashboardAuth) {
    return c.json(
      {
        error: {
          message:
            "Policy updates are disabled: configure server.policy_token (or PASTEGUARD_POLICY_TOKEN) or dashboard.auth",
          type: "forbidden",
        },
      },
      403,
    );
  }

  const authHeader = c.req.header("authorization")?.trim() ?? "";
  let authorized = Boolean(policyToken && bearer && timingSafeStringEqual(bearer, policyToken));

  if (!authorized && policyToken) {
    const bearerMatch = /^Bearer\s+(.+)$/i.exec(authHeader);
    if (bearerMatch && timingSafeStringEqual(bearerMatch[1].trim(), policyToken)) {
      authorized = true;
    }
  }

  authorized ||= matchesDashboardCredentials(c, config);

  if (!authorized) {
    const scheme = policyToken
      ? 'Bearer realm="PasteGuard Policy"'
      : 'Basic realm="PasteGuard Policy"';
    if (source === "api") c.header("WWW-Authenticate", scheme);
    return c.json(
      {
        error: {
          message: "Unauthorized policy update",
          type: "authentication_error",
        },
      },
      401,
    );
  }

  return null;
}

export function isSameOriginForm(c: Context): boolean {
  const site = c.req.header("sec-fetch-site");
  return (
    c.req.header("origin") === (process.env.PASTEGUARD_PANEL_ORIGIN || new URL(c.req.url).origin) &&
    (!site || site === "same-origin") &&
    c.req.header("content-type")?.split(";", 1)[0] === "application/x-www-form-urlencoded"
  );
}
