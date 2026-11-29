# Security Policy · 安全策略

## Supported Versions · 支持版本

| Version / Branch | Supported |
| --- | --- |
| `main` (latest PasteGuard-ZH) | Yes |
| Older snapshots / forks | No |

## Reporting a Vulnerability · 安全漏洞披露

请**不要**在公开 Issue、Pull Request 或讨论区中披露尚未修复的安全漏洞（特别是可能导致敏感信息未脱敏外泄、鉴权绕过、或模型完整性绕过的问题）。

Please **do not** disclose unpatched security vulnerabilities in public issues or pull requests.

- **Recommended channel（推荐方式）**：通过 GitHub Private Security Advisory 提交私密报告：
  [https://github.com/kelinpan0524-cell/pasteguard-zh/security/advisories/new](https://github.com/kelinpan0524-cell/pasteguard-zh/security/advisories/new)
- **What to include（请附带信息）**：
  - 复现步骤与最小脱敏测试样例（请使用 100% 虚构测试数据，勿附带真实密钥或客户数据）
  - 影响范围（如代理路由、检测器、工具说明脱敏、策略鉴权、容器或工作流）
  - 如已定位，请附带涉及文件路径及建议修复思路

我们通常会在 **72 小时内** 确认收到，并优先评估影响数据外泄或鉴权边界的 P0/P1 问题。

## Built-in Security Guarantees · 内置安全防线

PasteGuard-ZH 在默认配置下强制开启以下安全基线：

1. **Secrets-only irreversible redaction**：密钥类实体（`SecretEntityTypes` 与 `COMMON_SECRET`）默认替换为 `[REDACTED_<TYPE>]` 且永不写入还原映射表；配置非密钥类型进入 `masking.non_restorable_types` 会在启动校验被拒。
2. **Fail-closed policy endpoint**：`/api/policy` 拒绝浏览器 `Origin` 与 `Sec-Fetch-Site: cross-site` 请求（403），且未配置 `server.policy_token`（`PASTEGUARD_POLICY_TOKEN`）或 `dashboard.auth` 时默认拒绝全部写入（403）；客户端请求头或请求体无法降级管理员开启的 `strict_all_prices`。
3. **Model supply-chain integrity**：默认 `AstrLink Guard` ONNX 检测器对全部 4 个模型文件（`model_int8.onnx`、`model_int8.onnx_data`、`tokenizer.json`、`config.json`）执行无条件 SHA-256 校验。
4. **Deployment hygiene**：真实 `config.yaml`、自定义词表与运行日志数据库必须存放在仓库外并设置 `0600` 权限，且仅绑定内网回环地址（如 `127.0.0.1`）。
