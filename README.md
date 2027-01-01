<p align="center">
  <img src="./assets/readme/hero.svg" width="100%" alt="PasteGuard-ZH：面向中文企业的轻量 AI 隐私脱敏代理，基于 35MB AstrLink Guard ONNX 与中文三档规则，发云端前自动遮蔽客户、成本、税号与密钥，回包实时还原给本人，仅密钥永久拦截。">
</p>

<p align="center">
  <strong>让中文工厂与企业放心用云端大模型：数据发往云端前自动遮蔽敏感项，回包实时还原给授权本人，仅密钥永久拦截。</strong><br>
  默认 35MB int8 ONNX（零 PyTorch、CPU 6–15ms），兼容 OpenAI / Anthropic / Codex / MCP Agent 全协议。
</p>

## 先确认：哪些数字会发给模型？

PasteGuard-ZH 是自托管的 AI 隐私代理。把兼容客户端的模型地址指向代理后，代理会在转发前检查支持的文本字段。**均衡模式不会隐藏所有金额。**

| 场景 | 选择 | 模型看到什么 |
| --- | --- | --- |
| 查型号、整理产品资料 | 均衡（默认） | 型号通常保留；识别到的客户代号和采购成本替换为占位符。普通报价和毛利可能可见。 |
| 审报价、分析利润 | 严格 | 额外遮蔽识别到的售价、报价和毛利率。要计算时请在本地用原值，不要让模型对占位符做运算。 |
| 严格模式下需要引用一条公开售价 | 单次授权 | 管理员用独立口令确认指定请求，只能消费一次，不改变其他请求的策略。 |

**先试用：** [交互演示](https://kelinpan0524-cell.github.io/pasteguard-zh/#demo)使用虚构数据，不会修改服务配置。部署后进入 `/dashboard/privacy` 设置策略。单次授权默认不可用，须先完成[管理员配置](./docs/use-cases/privacy-agent.mdx)。

### 让 Agent 先检查，再决定是否继续

在源码目录用 Bun 执行，默认连接本机 3000 端口。自定义端口请设置 `PASTEGUARD_URL` 为本机回环 IP 地址和端口。

```sh
bun --no-env-file run cli status
printf '%s' '虚构售价 89元，毛利率 25%' | bun --no-env-file run cli inspect
```

`inspect` 返回类型、计数和建议，不返回输入内容。真实文件用标准输入重定向，不把原文写在命令行里。只读检查不能批准放行，也不会自动接管客户端。检查失败时暂停发送。

> **保护边界**：客户端直连、第三方工具独立请求、图片和原始附件不因安装代理而自动受保护。检测器若配置在远程，待检测文本可能离开本机。需要本地处理时先核实检测器地址，并用虚构样例验证出口。


<p align="center">
  <a href="https://kelinpan0524-cell.github.io/pasteguard-zh/"><strong>在线介绍与交互演示</strong></a> ·
  <a href="#核心能力与三档策略">三档策略</a> ·
  <a href="#快速开始">三分钟启动</a> ·
  <a href="#内置看板与安全策略">Dashboard 与安全</a> ·
  <a href="#关于出品方与开源致谢">出品方与致谢</a> ·
  <a href="#english-summary">English</a>
</p>

```bash
# 最短路径：构建一体化镜像并仅向本机回环地址发布端口（config.example.yaml 默认 0.0.0.0:3000）
docker build -f docker/Dockerfile -t pasteguard-zh:latest .
docker run --rm -p 127.0.0.1:3000:3000 -v "$(pwd)/config.example.yaml:/pasteguard/config.yaml:ro" pasteguard-zh:latest
```

---

<p align="center">
  <img src="./assets/readme/section-proof.svg" width="100%" alt="01 · 先看真实脱敏对比，再决定要不要装">
</p>

中国企业在日常办公与制造现场推广 AI 时，最现实的矛盾往往不是“模型不够聪明”，而是**核心经营数据不敢直接发给云端**：客户全称、BOM 成本、采购底价、员工薪资、统一社会信用代码、银行账号、以及 Agent 工具定义里的本机路径和 API Key。

**PasteGuard-ZH 把隐私闸门前置到本地网关**：只需把客户端的 Base URL 指向本机或内网代理，请求在出站前自动遮蔽敏感信息，模型回答经流式网关实时还原给本人。

<p align="center">
  <img src="./assets/readme/before-after.svg" width="100%" alt="直连云端模型与接入 PasteGuard-ZH 的四项企业隐私对比：18类实体稳定哈希、仅密钥不可逆、工具说明安全脱敏、35MB ONNX 零 PyTorch">
</p>

### 一条真实往返（全部为合成示例数据）

```text
员工本地输入：
  请核算 示例星澜精密机械有限公司（税号 91350100M000100Y43）的新品报价：
  BOM成本 72元，公开售价 29.99美元，毛利率 28.5%，临时测试密钥 sk-example-demo000000000000

均衡模式下的云端请求示例（stable_hash）：
  请核算 [[UNLISTED_ORG_a91f2c]]（税号 [[CN_USCC_41d80e]]）的新品报价：
  BOM成本 [[COST_FLOOR_3e7b10]]，公开售价 29.99美元，毛利率 28.5%，临时测试密钥 [REDACTED_API_KEY_SK]

网关流式回包自动还原给本人：
  示例星澜精密机械有限公司（91350100M000100Y43）按 BOM成本 72元 核算合理……
  注意：请求中的凭据已永久拦截为 [REDACTED_API_KEY_SK]，不会还原。
```

> **覆盖范围说明**：脱敏仅作用于已配置 `scan_roles` 的消息正文以及工具协议定义的 `description` 字段；`masking.allowlist` 仅按整词/词边界豁免并精确覆盖同词条 `denylist` 命中，绝不因短词子串误放行更长实体（例如放行 `ALT` 不会漏放 `SYNTHETIC WALTER 01` 或 `ALT SYNTHETIC VENDOR 01`）；工具参数中的 `enum` / `const` / `default` / `examples`（为避免破坏结构化调用触发上游 400）按设计保留原样，请勿在工具枚举或默认值中放置客户名或凭据。
>
> 仓库已接入 CI 持续验证：TypeScript 校验与单测（`tsc` + `biome` + `bun test`，推荐 Bun 1.3.14+ / `oven/bun:1-slim`）、Python 检测器多版本检查（`ruff` + `pyright` + `pytest`，覆盖 Python 3.11 / 3.12 / 3.14）以及 Docker 真实 ONNX 双语冒烟测试。

---

<p align="center">
  <img src="./assets/readme/section-arch.svg" width="100%" alt="02 · 三档中文策略与全链路架构">
</p>

<p align="center">
  <img src="./assets/readme/architecture.svg" width="100%" alt="PasteGuard-ZH 架构图：客户端经 3000 端口 Bun 网关调用 5002 端口 AstrLink ONNX 与中文三档规则检测器，脱敏后转发云端并流式还原">
</p>

## 核心能力与三档策略

### 1. 仅密钥永久不可逆，其余敏感项云端遮蔽并自动还原

PasteGuard-ZH 把「发云端保护」和「回包可读性」分得很清楚：

| 分级 | 覆盖范围（默认开启 18 类实体） | 发往云端 | 回包给本人 |
| --- | --- | --- | --- |
| **密钥不可逆层** | `API_KEY_*`、`OPENSSH/PEM_PRIVATE_KEY`、`JWT/BEARER_TOKEN`、`ENV_PASSWORD/SECRET`、`CONNECTION_STRING`、`COMMON_SECRET` | 替换为 `[REDACTED_<TYPE>]` | **永不还原**（不写入还原映射表；配置非密钥进 `non_restorable_types` 会在启动校验被拒） |
| **常规敏感可还原层** | `PERSON`、`LOCATION`、`EMAIL_ADDRESS`、`PHONE_NUMBER`、`CREDIT_CARD`、`IBAN_CODE`、`IP_ADDRESS`、`VAT_CODE`、`CN_RESIDENT_ID`、`CN_USCC`（GB 32100 校验）、`BANK_ACCOUNT`、`COST_FLOOR`（BOM/进价/底价）、`SALARY`、`UNLISTED_ORG`（中英文公司全称）、`STORE_NAME`、`CN_LANDLINE`、`CN_ADDRESS` + 自定义 `denylist` | 替换为稳定哈希 `[[TYPE_6位哈希]]` 或顺序 `[[TYPE_N]]` | **流式/JSON 自动还原**给有权限的发起人 |
| **严格全价格层（按需开启）** | `STRICT_PRICE`（公开售价/报价/合同金额）、`STRICT_PROFIT`（毛利率/净利率/负毛利如 `-28.5%`/ACOS） | 默认放行分析；开启 `strict_all_prices: true` 后一并遮蔽 | 开启后同样自动还原 |

### 2. 为中文企业与现代 AI Agent 专门补齐的五项工程能力

- **35MB `AstrLink Guard` int8 ONNX 默认后端（零 PyTorch）**：采用 [QuantumNous/astrlink-guard](https://huggingface.co/QuantumNous/astrlink-guard)（Apache-2.0），CPU 推理约 **6–15ms**；内置 4 个模型文件（含 `config.json`）无条件 SHA-256 强校验，以及 508-token 重叠滑窗（长文与 Unicode 扩增文本不截断尾部实体）。仍可通过 `DETECTOR_BACKEND=gliner` 或 `none` 切换。
- **中文业务规则与多行表格引擎**：支持 GB 32100 统一社会信用代码、GB 11643 身份证、上下文锚定银行账号、BOM 成本/采购进价/核定底价、薪资奖金、未收录中英文公司名、电商店铺、座机、详细地址、带业务词防误杀的中文人名，以及 Markdown / TSV / RFC-4180 多行引号 CSV 表格列精准识别。
- **稳定哈希代号（Prompt Caching 友好）与固定盐值**：开启 `masking.placeholder_mode: stable_hash` 后，同一敏感实体在多轮对话里映射为固定密钥哈希代号，避免云端前缀变化导致 Prompt Caching 失效。**生产部署务必配置固定环境变量 `PASTEGUARD_HASH_SALT`**（否则重启后随机盐会更换，历史会话占位符无法还原；未设置时启动日志会告警提醒）。配合可选的 `masking.placeholder_instruction: true`，会在含可逆占位符的出境请求里自动提醒模型原样抄写 `[[TYPE_ID]]`，减少模型改写或只写序号导致的还原失败。
- **黑名单独立角色与流式长连接保护**：可选 `masking.denylist_scan_roles` 允许黑名单词表单独覆盖 `system` 等角色而无需对这些角色调用慢速识别模型；SSE 流式响应期间自动关闭 Bun 空闲超时（结束后恢复基础超时，上限 255s），兼容慢思考模型长停顿而不截断非流式请求。
- **通用私有词表与回环自检工具**：[`tools/wordlist/`](tools/wordlist/README.md) 提供完全去公司化的 Excel/CSV/TSV 清洗导入、多词表 JSON → `config.yaml` 编译（含 `keep_regex` 强校验、短代码区分大小写与保 inode 原地刷新）及纯虚构数据回环自检脚本。
- **协议级 Agent / MCP 工具说明脱敏**：默认 `mask_tool_descriptions: true`，仅遍历协议定义的工具 `description` 与 JSON Schema `description`（绝不触碰 `enum`、`const`、`default`、`examples`），走常规密钥 + PII/企业规则 + 词表管线并与主消息共用还原上下文；自动掩盖本机 `~/.hermes/profiles/<name>` 路径（无论是否带尾斜杠），仅豁免已注册的精确工具名；`mask` 与 `route` 双模式全覆盖，同步对 OpenAI / Anthropic / Responses / Codex 历史工具参数重遮蔽，并剥离 Codex `x-codex-turn-metadata` 请求头与 `workspaces` 元数据。
- **防降级策略热切换、配置热重载与内置看板**：支持 `GET/POST /api/policy`、鉴权热重载 `POST /api/policy/reload`（修改 `config.yaml` 与词表后免重启秒级生效）以及单次请求头 `X-PasteGuard-Strict-Prices: 1`；管理员开启严格模式后，客户端请求头或请求体**只能升级、绝不能降级**。

---

<p align="center">
  <img src="./assets/readme/section-start.svg" width="100%" alt="03 · 三分钟跑通，自带中文企业安全默认值">
</p>

## 快速开始

### 方式 A：Docker 一体化镜像（推荐）

镜像内置 Bun 隐私网关（容器内默认 `:3000`）+ Python AstrLink ONNX 检测器（`:5002`）+ 离线验证过的 35MB 模型权重。注意：`config.zh-enterprise.example.yaml` 默认面向本机原生运行（回环 `:3100`，见模板内 `server` 段），放入容器时需将容器内监听改为 `0.0.0.0` 和 `3000`（与 Dockerfile `EXPOSE 3000` / `HEALTHCHECK` 对齐），同时在宿主机仅发布到 `127.0.0.1:3000`：

```bash
# 1. 复制中文企业模板并适配容器内监听地址（真实配置放仓库外私密目录；密钥通过 -e 环境变量传入）
cp config.zh-enterprise.example.yaml config.yaml
sed -e 's/^  host: 127\.0\.0\.1/  host: 0.0.0.0/' -e '/^server:/,/^$/ s/3100/3000/' config.yaml > config.docker.yaml \
  && mv config.docker.yaml config.yaml
mkdir -p data
# 注意：容器以非 root 用户 UID 65532 运行（docker/Dockerfile）。
# Linux 宿主机建议执行以下权限收紧，使 UID 65532 可读配置、可写 data 且拒绝其他系统用户访问：
#   sudo chown 65532:65532 config.yaml data && sudo chmod 600 config.yaml && sudo chmod 700 data

# 2. 构建并运行（首次构建自动下载并校验 AstrLink Guard ONNX 模型；仅绑定宿主机回环地址 127.0.0.1）
docker build -f docker/Dockerfile -t pasteguard-zh:latest .
docker run --rm -p 127.0.0.1:3000:3000 \
  -v "$(pwd)/config.yaml:/pasteguard/config.yaml:ro" \
  -v "$(pwd)/data:/pasteguard/data" \
  -e PASTEGUARD_HASH_SALT="replace-with-fixed-random-salt" \
  -e PASTEGUARD_POLICY_FILE=/pasteguard/data/config.yaml.privacy-policy \
  -e PASTEGUARD_POLICY_TOKEN="replace-with-strong-random-token" \
  pasteguard-zh:latest
```

### 方式 B：本机原生运行（无需 Docker，零 PyTorch）

本机原生运行直接使用 `config.zh-enterprise.example.yaml` 默认的本机回环 **`:3100`**（无需改动监听地址；如改用 `config.example.yaml` 则默认监听 `:3000`）：

```bash
# 1. 启动 35MB ONNX 检测器（Python 3.11–3.14 + uv）
cd detector
uv sync --locked
.venv/bin/uvicorn detector.app:app --host 127.0.0.1 --port 5002

# 2. 另开终端启动 Bun 隐私代理（监听地址由 config.yaml 中 server 段决定，中文模板默认 :3100）
bun install --frozen-lockfile
cp config.zh-enterprise.example.yaml config.yaml && chmod 600 config.yaml
bun run src/index.ts
```

### 3. 客户端只需改一行 Base URL

下表以 **Docker 方式（`127.0.0.1:3000`）** 为例；若采用**方式 B 本机原生运行**（`config.zh-enterprise.example.yaml` 默认），将端口改为 **`3100`** 即可：

| 客户端 / 协议 | PasteGuard-ZH 地址（Docker `:3000` / 本机 `:3100`） | 原上游地址 |
| --- | --- | --- |
| OpenAI Chat / Responses | `http://127.0.0.1:3000/openai/v1` | `https://api.openai.com/v1` |
| Anthropic Messages（含 `count_tokens`） | `http://127.0.0.1:3000/anthropic` | `https://api.anthropic.com` |
| Codex CLI | `http://127.0.0.1:3000/codex` | `https://chatgpt.com/backend-api/codex` |
| 独立脱敏 API（支持可选 `conversation_id`） | `POST http://127.0.0.1:3000/api/mask` | — |

### Agent 接入与验证

默认端口为 3000，下面的路径相对于代理地址。按**客户端实际发出的协议**选路径，不按模型名称猜。不同厂商共用一种协议时，建议为每个上游开独立实例和端口，防止请求或凭据发给错误的厂商。

| 客户端 | 接入路径 | 验证范围 |
| --- | --- | --- |
| Hermes Agent | OpenAI 兼容提供方用 `/openai/v1`，Codex 提供方用 `/codex` | 已观察到代理请求；单独核对备用模型和工具出口 |
| Codex CLI | 自定义 Responses 提供方指向 `/codex`，关闭请求压缩和 WebSocket | 已验证文本请求及只读预检；预检工具需另行注册 |
| ZCode | 可注册只读 MCP 工具；模型出口需另配 | 工具配置已检查，未验证模型流量 |
| [DeepSeek Harness (DSH)](https://github.com/deepseek-ai/deepseek-harness/tree/master/packages/llm/llm-deepseek) | API Key 模式使用 Messages，见下方 | 按上游接口整理，未实测账号登录或文件上传 |
| Kimi Code、Qwen Code、其他国产 Agent | 仅限允许修改服务地址并兼容对应协议的版本 | 接入候选，未做端到端验证 |

**DSH 示例**：独立实例中启用 `providers.anthropic`，将其 `base_url` 设为 `https://api.deepseek.com/anthropic`，确认上游与认证方式后，启动 DSH 时设置 `DEEPSEEK_BASE_URL=http://127.0.0.1:3000/anthropic`。不要把密钥写入仓库，也不要覆盖其他实例的上游。已显式配置的 `baseURL` 优先于环境变量。

**验收方法**：只用虚构数据，确认请求抵达预期代理、模拟上游看到占位符、客户端收到预期还原结果，再在隔离环境断开代理确认不会直连。未通过前不要发送真实业务数据。固定登录渠道、文件、第三方 MCP 和备用模型分别验收。

```python
from openai import OpenAI

# Docker 默认 :3000；若按方式 B 使用 config.zh-enterprise.example.yaml 本机运行，改为 :3100
client = OpenAI(base_url="http://127.0.0.1:3000/openai/v1")
# Chat Completions 与 Responses API 均自动经过脱敏与流式还原
```

以下仅适用于读取这些变量的 Codex 与 OpenAI 兼容客户端，且 `/openai/v1` 的上游必须已指向 DeepSeek。**不要把下例用于 DSH 的 Messages 通道，也不要全局导出。** 保留现有 `NO_PROXY` 条目。

```bash
# 默认示例（:3000；若按方式 B 使用 config.zh-enterprise.example.yaml 本机运行，改为 :3100）
HERMES_CODEX_BASE_URL=http://127.0.0.1:3000/codex
DEEPSEEK_BASE_URL=http://127.0.0.1:3000/openai/v1
NO_PROXY=localhost,127.0.0.1
```

---

## 内置看板与安全策略

- **中文隐私策略面板**位于 `/dashboard/privacy`，管理员可保存均衡或严格策略，也可用独立口令核准一条公开售价请求。Bun CLI 提供只读的 `status` 与从 stdin 输入的 `inspect`。 [Agent 指南与启用步骤](docs/use-cases/privacy-agent.mdx)
- **可视化审计看板（Dashboard）**：默认关闭；在 `config.yaml` 设置 `dashboard.enabled: true` 并配置 `dashboard.auth` 后，访问 `http://127.0.0.1:3000/dashboard`（本机原生中文模板为 `:3100`）可查看每次请求的脱敏实体统计与脱敏后正文（支持 SQLite / Postgres，可设 `logging.log_masked_content: false` 关闭正文留存）。
- **`/api/policy` 与 `/api/policy/reload` Fail-Closed 鉴权**：
  - 拒绝任何带 `Origin` 请求头或 `Sec-Fetch-Site: cross-site` 的浏览器请求（返回 `403` 且不附带 CORS）。
  - `POST /api/policy` 与 `POST /api/policy/reload` 均必须配置 `server.policy_token`（或环境变量 `PASTEGUARD_POLICY_TOKEN`）或 `dashboard.auth`，两者均未配置时默认 **fail-closed 返回 `403`**（后者支持修改 `config.yaml` 后免重启热重载）。
  - 鉴权采用恒定时间比较（SHA-256 + `timingSafeEqual`）。
- **示例配置模板**：
  - [`config.zh-enterprise.example.yaml`](config.zh-enterprise.example.yaml)（推荐：中文企业三档 + 稳定哈希 + 工具说明脱敏）
  - [`config.example.yaml`](config.example.yaml)（通用默认配置，同样内置全部 18 类实体与仅密钥不可逆）

<details>
<summary>内置 Dashboard 界面预览与本地开发校验命令</summary>

<p align="center">
  <img src="./assets/dashboard.png" width="100%" alt="PasteGuard 内置审计 Dashboard 界面预览，展示请求统计与脱敏实体分布">
</p>

```bash
# TypeScript 校验与单测
bun run typecheck
bun run typecheck:benchmarks
bun run check
bun test

# Python 检测器校验与单测
cd detector
uv lock --check
.venv/bin/ruff check .
.venv/bin/ruff format . --check
.venv/bin/pyright
.venv/bin/python -m pytest -q
```

</details>

---

## 关于出品方与开源致谢

### 禾田汽车零部件工厂厂二代出品

本项目由 **禾田汽车零部件（[Hetian Auto Parts · hetianparts.com](https://hetianparts.com)）** 工厂厂二代在真实制造与外贸办公场景中打磨并开源。作为深耕汽车底盘售后件的实体工厂，我们在推进团队使用云端 AI 与 Agent 工具时，切身遇到过客户名、BOM 成本、采购底价、财务表格与工具密钥不能裸传云端的痛点——因此打造了这套**轻量、零 PyTorch、开箱即用**的中文企业增强版并全部开源，希望能帮助更多中国制造工厂与中小企业安全、务实地用好 AI。

### 上游开源致谢（Apache-2.0）

- **[sgasser/pasteguard](https://github.com/sgasser/pasteguard)**（Apache-2.0）：提供优雅的高性能代理骨架、OpenAI / Anthropic / Codex 协议适配、流式占位符还原器、Secrets Shield 与内置 Dashboard。
- **[QuantumNous/astrlink-guard](https://huggingface.co/QuantumNous/astrlink-guard)**（Apache-2.0）：提供轻量高效的 35MB int8 ONNX 中英双语隐私与密钥识别模型，让普通 CPU 机器无需 PyTorch 即可毫秒级推理。

---

<details>
<summary><strong id="english-summary">English Summary · PasteGuard-ZH (Chinese Enterprise Edition)</strong></summary>

**PasteGuard-ZH** is a Chinese enterprise-enhanced distribution of open-source [sgasser/pasteguard](https://github.com/sgasser/pasteguard) (Apache-2.0), created and open-sourced by a second-generation factory operator at **[Hetian Auto Parts](https://hetianparts.com)** (automotive chassis aftermarket manufacturer) to bring pragmatic, lightweight AI privacy protection to factories and SMBs.

- **35MB AstrLink Guard int8 ONNX default detector** ([QuantumNous/astrlink-guard](https://huggingface.co/QuantumNous/astrlink-guard), Apache-2.0): zero PyTorch, ~6–15ms CPU inference, unconditional SHA-256 verification on all 4 model files, and token-level sliding windowing.
- **18 default entities + Chinese 3-tier business rules**: GB 32100 USCC tax codes, GB 11643 resident IDs, context-anchored bank accounts, BOM/purchase/floor costs, salaries, unlisted CN/EN company names, store names, landlines, addresses, and Markdown/TSV/RFC-4180 multiline CSV table columns, plus optional strict price/margin mode (`strict_all_prices`).
- **Secrets-only irreversible default**: only secret types (`SecretEntityTypes` + `COMMON_SECRET`) are permanently replaced with `[REDACTED_<TYPE>]` and never stored in restore maps; all other sensitive entities are masked outbound (with optional `stable_hash` placeholders preserving Prompt Caching) and automatically restored in streaming/JSON responses.
- **Protocol-safe Agent/MCP tool-description sanitizer & safe allowlist precedence**: walks only protocol-defined `description` fields (never `enum`/`const`/`default`/`examples`), masks local `~/.hermes/profiles/<name>` paths, runs descriptions through the full secrets + PII/enterprise/denylist pipeline in both `mask` and `route` modes, and lets `allowlist` override exact matching `denylist` entries without substring over-exemption.
- **Hardened `/api/policy`, `/api/policy/reload`, `count_tokens`, `conversation_id`, `placeholder_instruction`, `denylist_scan_roles` & built-in Dashboard**: rejects browser `Origin`/`Sec-Fetch-Site: cross-site` requests, requires timing-safe `server.policy_token` (`PASTEGUARD_POLICY_TOKEN`) or `dashboard.auth` (fail-closed 403 otherwise), masks `POST /anthropic/v1/messages/count_tokens`, supports opt-in `conversation_id` persistence on `POST /api/mask`, optionally injects `placeholder_instruction` for reversible placeholders and `denylist_scan_roles` for cheap literal/regex scanning outside `scan_roles`, warns at startup when `stable_hash` lacks `PASTEGUARD_HASH_SALT`, disables Bun `idleTimeout` during SSE streams while preserving up to 255s base timeout for non-streaming calls, and supports zero-downtime config/wordlist hot-reload.
- **Client compatibility boundary**: automatic transparent mask-and-restore requires clients that accept a custom `Base URL` (OpenAI / Anthropic / Codex / MCP agents) or the browser extension via `/api/mask` (ChatGPT / Claude / Gemini web). **Google Antigravity** and Google-OAuth Gemini CLI use closed Google endpoints without custom Base URL support, so they cannot perform automatic transparent masking/restoration and require local pre-masking (e.g. `POST /api/mask`, offline document redaction, or pre-invocation block hooks).
- **Live Landing Page & Interactive Demo**: [https://kelinpan0524-cell.github.io/pasteguard-zh/](https://kelinpan0524-cell.github.io/pasteguard-zh/)

</details>

## 许可与安全

- 开源协议：[Apache License 2.0](LICENSE)（完整保留上游版权与声明）
- 安全漏洞披露：请见 [SECURITY.md](SECURITY.md)
