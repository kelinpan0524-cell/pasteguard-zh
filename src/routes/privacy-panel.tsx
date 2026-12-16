import { type Context, Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import {
  getConfig,
  getEffectivePolicyToken,
  getEffectiveStrictAllPrices,
  setPersistentStrictAllPrices,
} from "../config";
import {
  authorizePolicyMutation,
  isSameOriginForm,
  matchesDashboardCredentials,
} from "../privacy/admin-auth";
import { approvalDestination, oneTimeApprovals } from "../privacy/one-time";
import { PrivacyPage } from "../views/dashboard/privacy";

function renderPanel(
  c: Context,
  message?: string,
  status: 200 | 400 | 401 | 403 | 409 | 503 = 200,
) {
  const config = getConfig();
  const auth = config.dashboard.auth;
  const hasDashboardAuth = Boolean(auth?.username && auth.password);
  const hasPolicyToken = Boolean(getEffectivePolicyToken(config));
  c.header("Cache-Control", "no-store");
  c.header("Referrer-Policy", "no-referrer");
  c.header(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  );
  return c.html(
    <PrivacyPage
      strict={getEffectiveStrictAllPrices(null, config)}
      canChange={hasDashboardAuth || hasPolicyToken}
      needsPolicyToken={!hasDashboardAuth && hasPolicyToken}
      detectorEnabled={config.pii_detection.enabled}
      destination={approvalDestination(config)}
      message={message}
    />,
    status,
  );
}

export const privacyPanelRoutes = new Hono();
privacyPanelRoutes.get("/", (c) => renderPanel(c));
privacyPanelRoutes.post("/:action", bodyLimit({ maxSize: 8192 }), async (c) => {
  if (!isSameOriginForm(c)) return renderPanel(c, "请从本页面提交操作。", 403);

  const form = await c.req.parseBody({ all: true }).catch(() => null);
  if (!form) return renderPanel(c, "表单格式无效。", 400);

  if (c.req.param("action") === "policy") {
    const token = typeof form.policy_token === "string" ? form.policy_token : undefined;
    const denied = authorizePolicyMutation(c, "panel", token);
    if (denied)
      return renderPanel(c, "需要有效的策略管理员凭据。", denied.status === 401 ? 401 : 403);
    if (form.policy !== "strict" && form.policy !== "balanced") {
      return renderPanel(c, "请选择均衡或严格策略。", 400);
    }
    const strict = form.policy === "strict";
    if (strict && !getConfig().pii_detection.enabled) {
      return renderPanel(c, "请先启用个人与商业信息检测。", 409);
    }
    try {
      setPersistentStrictAllPrices(strict);
    } catch {
      return renderPanel(c, "保存失败。请检查配置文件所在目录的写入权限。", 503);
    }
    return renderPanel(c, "默认策略已保存。");
  }

  if (c.req.param("action") === "approve") {
    const config = getConfig();
    const { approval_token: token, request_id: id, request, confirm, confirmation } = form;
    if (
      !matchesDashboardCredentials(c, config) ||
      confirm !== "yes" ||
      typeof token !== "string" ||
      typeof id !== "string" ||
      typeof request !== "string" ||
      typeof confirmation !== "string" ||
      !oneTimeApprovals.approve(config, token, id, request, confirmation)
    )
      return renderPanel(c, "授权失败。请检查配置、审批口令、请求格式和有效时间。", 403);
    return renderPanel(c, "已批准。请在请求号到期前发送原请求一次。");
  }

  return c.notFound();
});
