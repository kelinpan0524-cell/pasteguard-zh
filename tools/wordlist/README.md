# 通用私有词表与回环自检工具（`tools/wordlist/`）

这组纯通用脚本帮你把**真实客户、供应商、组织、店铺与员工词表完全留在仓库外**，安全地清洗、编译、热刷新进 `pasteguard-zh`，并用 100% 虚构样例做本地回环自检。

- 仅使用 Python 标准库（`compile_wordlist.py --sync-config` 额外需要 `PyYAML`）。
- 所有脚本只输出统计条数，**绝不打印词条明文**；写出文件权限默认收紧到 `0600`（仅当前用户可读）。
- **切勿把生成的词表 JSON 或 `config.yaml` 提交进 Git 仓库。**

## 1. 清洗并导入 Excel / CSV / TSV（`import_wordlist.py`）

自动识别常见中文/英文表头与别名列，过滤纯数字、控制字符、单字符及 `无`、`合计`、`N/A` 等占位噪声；内置 5MB 文件上限、50MB 解压防炸弹上限与 XML `DOCTYPE`/`ENTITY` 拒绝检查，支持 UTF-8 与 GB18030 CSV：

```bash
python3 tools/wordlist/import_wordlist.py \
  --input ~/Downloads/demo_suppliers.xlsx \
  --output ~/.config/pasteguard-zh/wordlist.json \
  --category extra_suppliers
```

支持的 `--category`：`extra_suppliers`、`extra_customers`、`extra_orgs`、`extra_stores`、`extra_people`、`keep`。导入无表头单列文件时可显式加 `--no-header`（未识别到表头时默认也会保留首行）。

## 2. 编译或原地刷新 `config.yaml`（`compile_wordlist.py`）

- 合并多份仓库外词表 JSON，去重保序；
- `keep_regex` 严格校验为字符串数组（防止单个字符串被逐字符拆解成 `.` 这类危险通配）；
- 纯 ASCII 长词（≥ 5 字符）自动加词边界并忽略大小写；2–4 位短代码加词边界且区分大小写（避免误伤 `alt`、`ctrl` 等普通英文词）；
- `--sync-config` 在**保留原文件 inode** 的前提下原地刷新 `masking.denylist` 与 `masking.allowlist`，兼容 Docker `:ro` 单文件挂载（需 `pip install pyyaml`）。

```bash
# 生成全新的独立配置文件（默认 127.0.0.1:3100，stable_hash）
python3 tools/wordlist/compile_wordlist.py \
  --wordlist ~/.config/pasteguard-zh/wordlist.json \
  --output ~/.config/pasteguard-zh/config.yaml \
  --placeholder-instruction

# 原地更新已有配置中的黑/白名单（保留凭据与路由），再调用鉴权热重载
python3 tools/wordlist/compile_wordlist.py \
  --wordlist ~/.config/pasteguard-zh/wordlist.json \
  --wordlist ~/.config/pasteguard-zh/extra_terms.json \
  --sync-config ~/.config/pasteguard-zh/config.yaml
curl -sf -X POST -H "Authorization: Bearer $PASTEGUARD_POLICY_TOKEN" \
  http://127.0.0.1:3100/api/policy/reload
```

### 常见避坑：内部单号被误认成手机号

类似 `202612-0042`（`YYYYMM-NNNN`）的内部订单号有时会被号码识别规则误脱敏。可在**私有词表 JSON** 中添加 `keep_regex` 精确豁免（不要把真实企业前缀提交到公开仓）：

```json
{
  "keep_regex": ["\\b20\\d{4}-\\d{4}\\b"]
}
```

### 固定盐值提醒（`PASTEGUARD_HASH_SALT`）

开启 `placeholder_mode: stable_hash` 时，务必通过环境变量 `PASTEGUARD_HASH_SALT` 传入固定的随机值；否则进程重启后代号会整套变化，历史对话里的旧占位符将无法还原。

## 3. 纯虚构数据回环自检（`verify_loopback.py`）

仅允许请求本机回环地址（`127.0.0.1`、`localhost`、`[::1]`），发送 100% 虚构测试文本验证 `/health`、`/api/policy`、均衡模式 `/api/mask`、严格全价格升级头以及 `POST /anthropic/v1/messages/count_tokens` 空包 400 保护：

```bash
python3 tools/wordlist/verify_loopback.py --base-url http://127.0.0.1:3100
```

## 运行单元测试

```bash
python3 -m pytest tools/wordlist/test_wordlist_tools.py
```

---

**English note:** Generic, zero-company-specific helpers to import XLSX/CSV/TSV into repo-external `0600` wordlist JSON files, compile or inode-safely sync `masking.allowlist`/`denylist` into `config.yaml`, and run a synthetic loopback-only probe against a local PasteGuard-ZH instance.
