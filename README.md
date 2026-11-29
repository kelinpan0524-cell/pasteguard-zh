<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/wordmark-light.svg">
    <img src="assets/wordmark-light.svg" width="220" height="44" alt="PasteGuard">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/sgasser/pasteguard/actions/workflows/ci.yml"><img src="https://github.com/sgasser/pasteguard/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="License"></a>
  <a href="https://github.com/sgasser/pasteguard/releases"><img src="https://img.shields.io/github/v/release/sgasser/pasteguard" alt="Release"></a>
</p>

<p align="center">
  <strong>AI gets the context. Not your private data.</strong><br>
  PasteGuard masks PII and secrets before they reach ChatGPT, Claude, Gemini, your API provider, Codex, or Claude Code.
</p>

<p align="center">
  <a href="#browser-chat"><strong>Browser Chat</strong></a> ·
  <a href="#apps--apis"><strong>Apps & APIs</strong></a> ·
  <a href="#coding-agents"><strong>Coding Agents</strong></a> ·
  <a href="https://pasteguard.com/docs"><strong>Documentation</strong></a>
</p>

<br/>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/comparison-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/comparison.png">
  <img src="assets/comparison.png" width="100%" alt="PasteGuard masks names, emails, and API keys before they reach AI">
</picture>

<p align="center">
  You keep the originals. Providers see placeholders.<br>
  Run it locally or self-host it in your own infrastructure.
</p>

## PasteGuard-ZH（中文企业增强版）

本仓库基于开源 [sgasser/pasteguard](https://github.com/sgasser/pasteguard)（Apache-2.0）进行中文企业环境增强，保持全部上游协议（OpenAI Chat Completions / OpenAI Responses / Codex / Anthropic Messages / `/api/mask`）兼容，同时新增：

- **轻量中英双语检测器（默认 `AstrLink Guard` 35MB int8 ONNX）**：采用 [QuantumNous/astrlink-guard](https://huggingface.co/QuantumNous/astrlink-guard)（Apache-2.0），无需 PyTorch 与 Docker，CPU 推理约 6~15ms，覆盖中文/英文人名、地址、电话、邮箱、银行卡与无前缀密钥（仍可选 `DETECTOR_BACKEND=gliner` 或 `none`）。
- **中文企业三档规则**：内置 18 位统一社会信用代码（GB 32100 校验）、18 位身份证（GB 11643 校验）、上下文锚定银行账号、BOM 成本 / 采购进价 / 核定底价、员工薪资、中英文未收录公司全称、电商店铺、中国座机、中文详细地址、中文人名上下文识别（带业务词防误杀），以及 Markdown/CSV/TSV 表格列识别。
- **默认仅密钥不可逆还原与稳定哈希代号**：默认启用 `secrets_irreversible: true` 与 `non_restorable_types: [COMMON_SECRET]`（仅密钥类永不还原为 `[REDACTED_<TYPE>]`；其余全部敏感项对云端遮蔽并自动还原给授权本人，`non_restorable_types` 启动校验禁止填入非密钥类型）；`placeholder_mode: stable_hash` 使用固定哈希代号保住云端 Prompt Caching。
- **工具定义仅脱说明不炸协议**：默认启用 `mask_tool_descriptions: true`，仅遍历协议定义的工具 `description` 与 JSON Schema `description`（绝不触碰 `enum`/`const`/`default`/`examples`），走常规密钥 + PII/企业规则 + 词表管线并共用主请求还原上下文，同时隐藏本机 `~/.hermes/profiles/<name>` 路径（无论是否带尾斜杠），仅豁免已注册的精确工具名。
- **严格全价格模式热切换与安全加固**：支持 `GET/POST /api/policy` 与请求头 `X-PasteGuard-Strict-Prices: 1`；`/api/policy` 默认拒绝浏览器跨站/带 `Origin` 请求且 `POST /api/policy` 必须配置 `server.policy_token`（或 `PASTEGUARD_POLICY_TOKEN`）或 `dashboard.auth` 鉴权（未配置时 fail-closed 返回 403），管理员开启严格模式后单次请求头只能升级不能降级。
- 参考配置模板见 [`config.zh-enterprise.example.yaml`](config.zh-enterprise.example.yaml)。

---

## What PasteGuard Protects

PasteGuard is a local-first privacy layer for teams that cannot send raw client data, customer records, logs, credentials, or production details directly to model providers.

It works in three places:

### Browser Chat

**ChatGPT, Claude, and Gemini.** Paste customer notes, contracts, support tickets, candidate details, or internal context without sending the raw private values to the chat provider. You see the originals; the AI sees placeholders.

The experimental browser extension is available for ChatGPT, Claude, and Gemini.

**[Install the extension →](https://pasteguard.com/browser-extension)** · **[Chat docs →](https://pasteguard.com/docs/use-cases/chat)**

### Apps & APIs

**Apps, SDKs, and internal AI products.** Point your application to PasteGuard instead of the provider directly.

Change one base URL. PasteGuard masks the request, forwards it to the configured provider, and restores supported placeholders in the response.

**[Apps & APIs docs](https://pasteguard.com/docs/use-cases/api-integration)**

### Coding Agents

**Codex, Claude Code, Cursor, Windsurf, Copilot, and other coding agents.** Agent prompts often include logs, stack traces, tickets, config files, test fixtures, and codebase context. PasteGuard masks secrets and PII before that context leaves your machine.

**[Coding Agents docs](https://pasteguard.com/docs/use-cases/coding-tools)**

## Built For Strict Privacy Rules

PasteGuard is a privacy control point before AI providers. It can support regulated workflows, but it does not replace your legal, security, or compliance program.

Use it when your current options are:

- Do not use cloud AI for sensitive work
- Redact client or production data manually
- Switch to a local model even when a cloud provider would give better results
- Build one-off masking code inside every app

## Quick Start

Run PasteGuard as a local proxy:

```bash
docker run --rm -p 3000:3000 ghcr.io/sgasser/pasteguard:latest
```

If the detector in 0.9.3 exits with `SIGSEGV`, add `-e ORT_DISABLE_TELEMETRY=1`
to `docker run`; see [installation troubleshooting](https://pasteguard.com/docs/installation).

Open [localhost:3000/health](http://localhost:3000/health) to check the service.

The dashboard is disabled by default. Set `dashboard.enabled: true` in `config.yaml`
to enable it; see [dashboard configuration](https://pasteguard.com/docs/configuration/overview#dashboard).

Point your app or agent to PasteGuard instead of the provider:

| Target | PasteGuard URL | Original URL |
|----------|----------------|--------------|
| OpenAI | `http://localhost:3000/openai/v1` | `https://api.openai.com/v1` |
| Anthropic | `http://localhost:3000/anthropic` | `https://api.anthropic.com` |
| Codex CLI | `http://localhost:3000/codex` | `https://chatgpt.com/backend-api/codex` |

```python
from openai import OpenAI

client = OpenAI(base_url="http://localhost:3000/openai/v1")
```

Both `client.chat.completions.create(...)` and `client.responses.create(...)` pass through PasteGuard's privacy pipeline.

For custom config, persistent logs, Docker Compose, or
[custom GLiNER models](https://pasteguard.com/docs/configuration/gliner):
**[Read the docs](https://pasteguard.com/docs/installation)**.

## Privacy Modes

<details>
<summary><strong>Mask Mode</strong></summary>

Mask Mode replaces PII and secrets with placeholders before sending the request to the upstream AI provider. Supported responses are restored before they return to the user.

</details>

<details>
<summary><strong>Route Mode</strong></summary>

Route Mode sends requests containing sensitive data to a local LLM such as Ollama, vLLM, or llama.cpp. Requests without sensitive data can still go to the configured cloud provider.

**[Route Mode docs](https://pasteguard.com/docs/concepts/route-mode)**

</details>

## What It Catches

**Personal data**: Names, locations, emails, phone numbers, credit cards, IBANs, IP addresses, EU VAT numbers, and Chinese Resident ID numbers. Detection is multilingual.

**Secrets**: API keys for providers such as OpenAI, Anthropic, Stripe, AWS, and GitHub; SSH and PEM private keys; JWT tokens; bearer tokens; passwords; and connection strings.

Both are detected and masked in real time, including streaming responses.

## Dashboard

Every request is logged with masking details. See what was detected, what was masked, and what reached the provider.

<img src="assets/dashboard.png" width="100%" alt="PasteGuard Dashboard">

[localhost:3000](http://localhost:3000)

## How Detection Works

The detector combines checksums and format checks for structured values with a
semantic backend for names and places. GLiNER is currently the only backend.
See [Semantic Backends](https://pasteguard.com/docs/configuration/semantic-backends).

## Tech Stack

[Bun](https://bun.sh) · [Hono](https://hono.dev) · [GLiNER](https://github.com/urchade/GLiNER) + [python-stdnum](https://arthurdejong.org/python-stdnum/) ([`detector/`](detector/)) · SQLite or Postgres

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on how to contribute.

## License

[Apache 2.0](LICENSE)
