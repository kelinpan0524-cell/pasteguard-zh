import type { FC } from "hono/jsx";

interface Props {
  strict: boolean;
  canChange: boolean;
  detectorEnabled: boolean;
  needsPolicyToken: boolean;
  destination?: { endpoint: string; model: string; confirmation: string };
  message?: string;
}

const button =
  "rounded-md bg-amber-800 px-4 py-2 text-sm font-medium text-white hover:bg-amber-900 disabled:opacity-50";
const field = "w-full rounded-md border border-stone-400 bg-white px-3 py-2 text-sm";
const card = "rounded-xl border border-stone-200 bg-white p-5 sm:p-6";

export const PrivacyPage: FC<Props> = (props) => (
  <html lang="zh-CN">
    <head>
      <meta charset="UTF-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1" />
      <title>隐私策略 · PasteGuard-ZH</title>
      <link rel="stylesheet" href="/dashboard/tailwind.css" />
    </head>
    <body class="min-h-screen bg-stone-50 text-stone-900">
      <main class="mx-auto max-w-3xl space-y-5 px-4 py-8 sm:py-12">
        <a href="/dashboard" class="text-sm font-medium text-amber-800 underline">
          返回脱敏看板
        </a>
        <h1 class="text-3xl font-bold">隐私策略</h1>
        {props.message && (
          <p role="status" class="rounded-md border border-amber-300 bg-amber-50 p-3">
            {props.message}
          </p>
        )}
        <section class={card} aria-labelledby="policy-title">
          <h2 id="policy-title" class="text-xl font-semibold">
            默认策略
          </h2>
          <p class="mt-2 text-sm">
            当前生效 <strong>{props.strict ? "严格" : "均衡"}</strong>
          </p>
          {!props.canChange && <p class="mt-2 text-sm">请先配置管理员鉴权，才能修改策略。</p>}
          {!props.detectorEnabled && (
            <p class="mt-2 text-sm">请先启用个人与商业信息检测，才能使用严格策略。</p>
          )}
          <form
            action="/dashboard/privacy/policy"
            method="post"
            class="mt-4 space-y-4"
            autocomplete="off"
          >
            <fieldset disabled={!props.canChange} class="space-y-3">
              <legend class="sr-only">选择默认策略</legend>
              <label class="flex items-start gap-3 rounded-md border border-stone-200 p-3">
                <input
                  class="mt-1"
                  type="radio"
                  name="policy"
                  value="balanced"
                  checked={!props.strict}
                  required
                />
                <span>
                  <strong>均衡</strong>
                  <br />
                  <span class="text-sm text-stone-700">
                    沿用现有规则，保护凭证、个人信息和底价。普通价格和毛利按现有配置处理。
                  </span>
                </span>
              </label>
              <label class="flex items-start gap-3 rounded-md border border-stone-200 p-3">
                <input
                  class="mt-1"
                  type="radio"
                  name="policy"
                  value="strict"
                  checked={props.strict}
                  disabled={!props.detectorEnabled}
                />
                <span>
                  <strong>严格</strong>
                  <br />
                  <span class="text-sm text-stone-700">
                    额外保护检测到的售价、报价、合同金额和毛利。保存后对后续请求生效，重启后继续生效。
                  </span>
                </span>
              </label>
              {props.needsPolicyToken && (
                <label class="block space-y-1">
                  <span>策略管理员令牌</span>
                  <input class={field} type="password" name="policy_token" required />
                </label>
              )}
              <button class={button} type="submit">
                保存默认策略
              </button>
            </fieldset>
          </form>
        </section>
        <section class={card} aria-labelledby="approval-title">
          <h2 id="approval-title" class="text-xl font-semibold">
            单次授权
          </h2>
          <p class="mt-2 text-sm text-stone-700">
            管理员可核对并批准一条固定格式的公开售价翻译请求。请求号生成后两分钟内可使用一次。
          </p>
          {props.destination ? (
            <>
              <dl class="mt-3 space-y-1 rounded-md bg-stone-100 p-3 text-sm">
                <dt class="font-medium">目的端</dt>
                <dd class="break-all font-mono">{props.destination.endpoint}</dd>
                <dt class="font-medium">模型</dt>
                <dd class="break-all font-mono">{props.destination.model}</dd>
              </dl>
              <form
                action="/dashboard/privacy/approve"
                method="post"
                class="mt-4 space-y-4"
                autocomplete="off"
              >
                <input type="hidden" name="confirmation" value={props.destination.confirmation} />
                <label class="block space-y-1">
                  <span>请求号</span>
                  <input class={field} type="password" name="request_id" maxlength={50} required />
                </label>
                <label class="block space-y-1">
                  <span>完整的单行请求正文</span>
                  <textarea
                    class={field}
                    name="request"
                    rows={4}
                    maxlength={2048}
                    spellcheck={false}
                    required
                  />
                </label>
                <label class="block space-y-1">
                  <span>独立审批口令</span>
                  <input
                    class={field}
                    type="password"
                    name="approval_token"
                    maxlength={512}
                    required
                  />
                </label>
                <label class="flex items-start gap-2 text-sm">
                  <input class="mt-1" type="checkbox" name="confirm" value="yes" required />
                  <span>我已核对目的端、模型和请求正文，确认此金额是可以对外发送的公开售价。</span>
                </label>
                <button class={button} type="submit">
                  批准这条请求
                </button>
              </form>
            </>
          ) : (
            <p class="mt-3 rounded-md bg-stone-100 p-3 text-sm">
              单次授权未启用。需要严格脱敏、开启个人与凭证检测、看板管理员登录、独立审批口令和指定的
              HTTPS 模型目的端。
            </p>
          )}
        </section>
      </main>
    </body>
  </html>
);
