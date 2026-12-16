"""Chinese & Enterprise three-tier deterministic and context-aware detectors.

Three-tier entity extraction implemented natively inside pasteguard-zh
(masked on outbound requests and restorable on responses; only secrets are irreversible):
- Tier 1 (statutory IDs & core financial/HR fields): CN_USCC (18-char tax/credit code),
  BANK_ACCOUNT, COST_FLOOR (factory BOM cost / purchase price / floor price),
  SALARY (employee salary / bonus), plus structured Markdown/CSV/TSV Tier-1 columns.
- Tier 2 (parties, stores, addresses, landlines, names): UNLISTED_ORG (company names and
  labeled party codes), STORE_NAME (e-commerce store names), CN_LANDLINE (area-code phone/fax),
  CN_ADDRESS (Chinese detailed address), and Chinese context-anchored PERSON names.
- Tier 3 (balanced default — emitted ONLY when `strict_all_prices=True`):
  STRICT_PRICE (public prices / quotes / currency amounts) and STRICT_PROFIT
  (gross margin / ACOS / profit / revenue).
"""

from __future__ import annotations

import re

from .astrlink_layer import CN_NON_PERSON_WORDS
from .entities import (
    BANK_ACCOUNT,
    CN_ADDRESS,
    CN_LANDLINE,
    CN_USCC,
    COST_FLOOR,
    PERSON,
    SALARY,
    STORE_NAME,
    STRICT_PRICE,
    STRICT_PROFIT,
    UNLISTED_ORG,
    Span,
    overlaps,
)

# 18-char Chinese Unified Social Credit Code (GB 32100-2015)
_USCC_CHARS = "0123456789ABCDEFGHJKLMNPQRTUWXY"
_USCC_MAP = {ch: i for i, ch in enumerate(_USCC_CHARS)}
_USCC_WEIGHTS = (1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28)
_USCC_RE = re.compile(
    r"(?<![A-Za-z0-9])([159Y][1239][0-9]{6}[0-9A-HJ-NPQRTUWXY]{10})(?![A-Za-z0-9])"
)


def _valid_uscc(code: str) -> bool:
    if len(code) != 18:
        return False
    total = 0
    for ch, w in zip(code[:17], _USCC_WEIGHTS, strict=True):
        val = _USCC_MAP.get(ch)
        if val is None:
            return False
        total += val * w
    check = (31 - (total % 31)) % 31
    return _USCC_CHARS[check] == code[17]


# Context-anchored bank account (12-25 digits; avoids Snowflakes / order IDs)
_BANK_CONTEXT_RE = re.compile(
    r"(?:银行账号|对公账号|收款账号|付款账号|打款账号|开户账号|账户号码|银行卡号|卡号|收款账户|付款账户|对公账户|开户行账号|Bank\s*Account|Account\s*No\.?)"
    r"\s*[:：=]?\s*"
    r"((?<!\d)\d{4}(?:[\s\-]?\d{3,5}){2,5}(?!\d))",
    re.IGNORECASE,
)

# Multi-character Chinese & English business connectors (longest first)
_NL_CONNECTOR = (
    r"(?:[ \t]*[（(](?:含税|未税|不含税|元|元/件|[%％])[）)])?"
    r"\s*(?:(?:"
    r"[:：=]|"
    r"大约为|大概为|控制在|压低至|压低到|保持在|维持在|调整为|调整至|调整到|"
    r"核定为|定价为|报价为|降到|降至|调到|调至|放到|放至|给到|报到|定在|定为|"
    r"低于|高于|不超过|不少于|约为|大约|大概|高达|为|是|约|达"
    r")\s*)?"
)
_SIGN = r"(?:[+\-－−][ \t]*)?"
_NUMBER = r"(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?"
_CURRENCY_PREFIX = r"(?:[¥￥$€£]|人民币(?:[ \t]*[¥￥])?)"
_CURRENCY_SUFFIX = r"[ \t]*(?:万|千)?(?:元|美金|美元|人民币|欧元|英镑|USD|RMB|CNY|EUR)"
# Stop at the unit even without punctuation, e.g. /件采购价. A slash also
# commonly separates fields in a quote; don't consume the next field label.
_PER_UNIT = (
    r"(?:[ \t]*[/／][ \t]*(?!OE|SKU|型号|料号|单价|采购|成本|毛利|客户|供应商)"
    r"(?:件|套|个|只|台|箱|支|片|组|对|公斤|千克|吨|米|[A-Za-z\u4e00-\u9fff]{1,6}))?"
)
# ISO prefixes without a price label can be part numbers (e.g. RMB-0090).
_LABELED_NUMBER = rf"(?:{_SIGN}(?:{_CURRENCY_PREFIX}|USD|RMB|CNY|EUR)[ \t]*)?{_SIGN}{_NUMBER}"
_AMOUNT_CAPTURE = rf"({_LABELED_NUMBER}(?:{_CURRENCY_SUFFIX}|[ \t]*(?:万|千)?块)?{_PER_UNIT})"

# Tier-1: Factory BOM cost / purchase price / floor price
_COST_FLOOR_RE = re.compile(
    r"(?:"
    r"BOM\s*成本|物料成本|制造成本|生产成本|工厂成本|单位成本|出厂成本|标准成本|实际成本|总成本|含税成本|未税成本|不含税成本|"
    r"采购进价|采购单价|采购成本|采购价|进货价|进价|成本价|"
    r"(?<!运费)(?<!物流)(?<!头程)(?<!广告)(?<!时间)(?<!沟通)(?<!学习)成本|"
    r"核定底价|保底价|红线价|底线价|最低报价|最低限价|最低价|基准价|出厂价|底价|核价|"
    r"bom\s*cost|factory\s*cost|manufacturing\s*cost|material\s*cost|unit\s*cost|purchase\s*price|purchase\s*cost|floor\s*price|bottom\s*price"
    r")" + _NL_CONNECTOR + _AMOUNT_CAPTURE,
    re.IGNORECASE,
)

# Tier-1: Employee salary / bonus
_SALARY_RE = re.compile(
    r"(?:月薪|年薪|底薪|基本工资|实发工资|应发工资|薪资|工资|绩效奖金|年终奖|奖金|salary|base\s*salary|bonus)"
    + _NL_CONNECTOR
    + r"([+\-－]?\s*(?:¥|￥|\$|€|£|(?:USD|RMB|CNY|EUR)\s*)?[+\-－]?"
    + r"(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?"
    + r"(?:\s*(?:万|千|k|K)?(?:元|块|人民币|USD|RMB|CNY)?)?)",
    re.IGNORECASE,
)

# Tier-3 (strict_all_prices=True only): Public prices / quotes & profit/ACOS ratios
_STRICT_PRICE_RE = re.compile(
    r"(?:公开售价|对外公开报价|对外报价|公开报价|含税单价|未税单价|不含税单价|成交单价|销售单价|出口单价|合同单价|零售价|标价|售价|报价|单价|成交价|总价|合同总金额|合同金额|报销金额|结算金额|货款金额|总金额|金额|FOB|CIF|EXW|unit\s*price|retail\s*price|sale\s*price|quote\s*price|price)"
    + _NL_CONNECTOR
    + _AMOUNT_CAPTURE,
    re.IGNORECASE,
)
_STRICT_CURRENCY_RE = re.compile(
    rf"({_SIGN}(?:{_CURRENCY_PREFIX}[ \t]*{_SIGN}{_NUMBER}(?:{_CURRENCY_SUFFIX})?|"
    rf"(?<!\d){_NUMBER}{_CURRENCY_SUFFIX}){_PER_UNIT})",
    re.IGNORECASE,
)
_STRICT_PROFIT_RE = re.compile(
    r"(?:毛利率|净利率|利润率|净利润|毛利润|毛利额|毛利|利润|净利|营收|营业收入|销售额|广告花费|ACOS|TACOS|ROAS|gross\s*margin|net\s*margin|profit\s*margin|revenue)"
    + _NL_CONNECTOR
    + rf"({_LABELED_NUMBER}(?:[ \t]*(?:[%％]|个百分点|万|千|元|美元|USD|RMB|CNY))?)",
    re.IGNORECASE,
)

# Tier-2: party identifiers use the existing reversible org type. An OE or part
# number can have the exact same shape, so require a party label or column.
_PARTY_CODE_LABEL = r"(?:客户|供应商)(?:内部)?(?:代号|编号|编码)"
_PARTY_CODE_VALUE = (
    r"(?!(?:OEM?|SKU)(?![A-Za-z0-9_-]))(?:[\u4e00-\u9fff]{1,8}[-_]?)?"
    r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}[A-Za-z0-9](?![A-Za-z0-9_-])"
    r"|(?!待定|未填写|暂无|未定|未知|型号|料号|采购价|客户|供应商)"
    r"[\u4e00-\u9fff]{2,8}(?=$|[\s,，。;；、|\"”」])"
)
_PARTY_CODE_RE = re.compile(
    _PARTY_CODE_LABEL
    + r"(?:[ \t]*[:：=为是][ \t]*|[ \t]+|(?=[A-Za-z0-9\"“「]))"
    + rf"[\"“「]?({_PARTY_CODE_VALUE})",
    re.IGNORECASE,
)

# Tier-2: Unlisted Chinese & English company full names
_CN_ORG_SUFFIXES = (
    "有限责任公司",
    "股份有限公司",
    "有限公司",
    "集团有限公司",
    "汽车制造厂",
    "机械制造厂",
    "汽配厂",
    "模具厂",
    "机械厂",
    "贸易商行",
    "进出口公司",
    "集团公司",
    "实业公司",
    "科技公司",
)
_CN_ORG_RE = re.compile(
    r"([\u4e00-\u9fffA-Za-z0-9（）()·]{2,28}(?:" + "|".join(_CN_ORG_SUFFIXES) + r"))"
)
_CN_ORG_LEAD_STOP = tuple(
    sorted(
        (
            "收货单位",
            "接收单位",
            "客户名称",
            "供应商名称",
            "公司名称",
            "采购方",
            "供应商",
            "委托方",
            "受托方",
            "乙方",
            "甲方",
            "发往",
            "寄往",
            "客户是",
            "客户为",
            "客户",
            "公司是",
            "公司为",
            "查询",
            "查一下",
            "查",
            "给",
            "为",
            "与",
            "和",
            "及",
            "在",
            "是",
            "将",
            "把",
            "对",
            "从",
            "按",
            "经",
            "帮",
            "向",
            "关于",
        ),
        key=len,
        reverse=True,
    )
)
_PUBLIC_ORGS = frozenset(
    {
        "国家税务总局",
        "国家市场监督管理总局",
        "中国国际经济贸易仲裁委员会",
    }
)
_EN_ORG_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"([A-Z][A-Za-z0-9&.\-]{1,28}(?:\s+[A-Z][A-Za-z0-9&.\-]{1,28}){0,4}"
    r",?\s+(?:Inc\.|LLC|L\.L\.C\.|Ltd\.?|Co\.,?\s*Ltd\.?|GmbH|S\.A\.|B\.V\.|S\.r\.l\.|Corp\.|Corporation|Pte\.?\s*Ltd\.?))"
    r"(?![A-Za-z0-9])"
)

# Tier-2: E-commerce store names
_STORE_NON_NAME = (
    r"(?:ACOS|TACOS|CPC|ROAS|CTR|CVR|FBA|FBM|SKU|ASIN|USD|RMB|CNY|EUR|GMV|ROI|KPI|Q[1-4]|"
    r"and|or|for|with|in|on|at|to|of|is|are|was|were|has|have|had|by|from|the)"
)
_STORE_NAMED_RE = re.compile(
    r"(?:(?:独立站|跨境|电商|线上|海外|平台)?"
    r"(?:店铺名称|店铺名|电商店铺|卖家店铺|站点店铺|网店名称|网店名|店铺|网店))"
    r"(?:"
    r"\s*(?:[:：=]|叫作|叫做|名叫|称为|名为|叫|为|是)\s*[「『“\"《【]?((?!"
    + _STORE_NON_NAME
    + r"\b)[A-Za-z0-9\u4e00-\u9fff][A-Za-z0-9\u4e00-\u9fff_\-&·.]{1,35}(?:[ \t]+(?:&[ \t]+)?(?!"
    + _STORE_NON_NAME
    + r"\b)[A-Za-z0-9][A-Za-z0-9_\-&·.]{0,24}){0,4})[」』”\"》】]?"
    r"|\s*[「『“\"《【]([A-Za-z0-9\u4e00-\u9fff][A-Za-z0-9\u4e00-\u9fff_\-&·. ]{1,42})[」』”\"》】]"
    r"|[ \t]+((?!"
    + _STORE_NON_NAME
    + r"\b)[A-Za-z][A-Za-z0-9_\-&·.]{1,28}(?:[ \t]+(?:&[ \t]+)?(?!"
    + _STORE_NON_NAME
    + r"\b)[A-Za-z0-9][A-Za-z0-9_\-&·.]{0,24}){0,4})"
    r")",
    re.IGNORECASE,
)
_STORE_FLAGSHIP_RE = re.compile(
    r"([A-Za-z0-9\u4e00-\u9fff][A-Za-z0-9\u4e00-\u9fff_\-&·. ]{1,28}"
    r"(?:官方旗舰店|旗舰店|专卖店|专营店|自营店|Official\s+Store|Flagship\s+Store))",
    re.IGNORECASE,
)

# Tier-2: Chinese landlines / fax (010/02X 3-digit or 0XXX 4-digit area code)
_CN_LANDLINE_RE = re.compile(
    r"(?<![0-9A-Za-z])(?:0(?:10|2[0-9]|[3-9]\d{2})[\-－\s]?\d{7,8}(?:[\-－]\d{1,5})?)(?![0-9A-Za-z])"
)

# Tier-2: Chinese detailed address (province/city/district + road/no/building/room)
_CN_ADDR_RE = re.compile(
    r"((?:[\u4e00-\u9fff]{2,6}(?:省|自治区|市))"
    r"(?:[\u4e00-\u9fff]{2,8}(?:市|区|县|旗|开发区|高新区|工业园)){1,3}"
    r"[\u4e00-\u9fffA-Za-z0-9\-（）()#]{2,36}?(?:路|街|大道|巷|弄|村|园|区|广场|大厦|号|栋|座|单元|楼|室)"
    r"(?:[\u4e00-\u9fffA-Za-z0-9\-（）()#]{0,20}(?:号|栋|座|单元|楼|室|厂房|车间))?)"
)

# Tier-2: Magpie-inspired Chinese context-anchored person names (catches nicknames/titles)
_ZH_SURNAMES = (
    "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖萧田董袁潘于蒋蔡余杜叶程苏"
    "魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付傅方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵"
    "万钱严覃武戴莫孔向汤常温康施文牛樊葛邢安齐易乔伍庞颜倪庄聂章鲁岳翟殷詹申欧耿关兰焦俞左柳甘祝"
    "包宁尚符舒阮柯纪梅童凌毕单季裴霍涂成苗谷盛曲翁冉骆蓝路游辛靳管柴蒙鲍华喻祁蒲房滕屈饶解牟艾尤"
    "阳时穆农司卓古吉缪简车项连芦麦褚娄窦戚岑景党宫费卜冷晏席卫米柏宗瞿桂"
)
_ZH_NOT_GIVEN = frozenset(
    "的了在是和与跟同说他她它我你您们这那个不也都就还把被给到对从向为以等及或并而吗呢吧啊去来有没要"
    "会能让请已将再又很更最先后上下里外时年日号发打回写问讲叫找用做看想知道得地着过之其此每各某该所"
    "反表认提负总"
)
_ZH_TITLE_NAME_RE = re.compile(
    rf"(?<![\u4e00-\u9fff])([{_ZH_SURNAMES}](?:[\u4e00-\u9fff]{{0,2}}?))(?:先生|女士|小姐|经理|总监|主管|主任|工程师|总(?![结体计额价数共算部厂库台表账线]))"
)
_ZH_NICK_NAME_RE = re.compile(
    rf"(?<![\u4e00-\u9fff])([小老][{_ZH_SURNAMES}])(?![\u4e00-\u9fff]?(?:儿|子|头|大|二|三|板|师|婆|公|家|时|心|说|姐|孩|组))"
)
_ZH_CUE_NAME_RE = re.compile(
    rf"(?:联系人|经办人|负责人|收件人|发件人|采购员|业务员|审核人|审批人|姓名|客户|我叫|联系|找)\s*[:：=]?\s*([{_ZH_SURNAMES}][\u4e00-\u9fff]{{1,2}})(?![\u4e00-\u9fff])"
)

# Table header classifiers for Markdown/TSV/CSV structured tables
_TIER1_COST_COL_RE = re.compile(
    r"采购(?:单)?价|(?:bom|物料|制造|生产|工厂|单位|出厂|标准|实际|采购)?(?:成本|进价|底价|核价)|(?:bom|unit|purchase|floor)[_\s-]?(?:cost|price)",
    re.IGNORECASE,
)
_TIER1_SALARY_COL_RE = re.compile(r"薪资|月薪|年薪|底薪|工资|奖金|salary|bonus", re.IGNORECASE)
_TIER1_BANK_COL_RE = re.compile(
    r"银行账号|对公账号|收款账号|银行卡号|bank[_\s-]?account", re.IGNORECASE
)
_TIER3_PRICE_COL_RE = re.compile(
    r"单价|售价|报价|公开价|总价|金额|price|amount|fob|cif", re.IGNORECASE
)
_TIER3_PROFIT_COL_RE = re.compile(
    r"毛利率|净利率|毛利|利润|营收|acos|tacos|roas|margin|profit|revenue", re.IGNORECASE
)


def _clean_cn_org(raw: str) -> tuple[int, str]:
    """Strip leading Chinese conjunction/label prefixes from an org match."""
    offset = 0
    val = raw
    changed = True
    while changed and len(val) > 5:
        changed = False
        for pref in _CN_ORG_LEAD_STOP:
            if val.startswith(pref) and len(val) - len(pref) >= 4:
                offset += len(pref)
                val = val[len(pref) :]
                changed = True
                break
    return offset, val


def _detect_table_cells(text: str, *, strict_all_prices: bool) -> tuple[list[Span], set[int]]:
    """Return sensitive cells and the end offsets of their Markdown/TSV/CSV header cells."""
    lines = text.splitlines(keepends=True)
    if len(lines) < 2:
        return [], set()

    spans: list[Span] = []
    header_ends: set[int] = set()
    line_starts: list[int] = []
    pos = 0
    for ln in lines:
        line_starts.append(pos)
        pos += len(ln)

    def _classify_header(cell: str) -> str | None:
        c = cell.strip().strip("*`\"' ")
        if not c or len(c) > 32:
            return None
        # A comma-separated list of filled fields isn't a header for the next line.
        if any(rx.search(c) for rx in (_COST_FLOOR_RE, _STRICT_PRICE_RE, _STRICT_PROFIT_RE)):
            return None
        if _TIER1_COST_COL_RE.search(c):
            return COST_FLOOR
        if _TIER1_SALARY_COL_RE.search(c):
            return SALARY
        if _TIER1_BANK_COL_RE.search(c):
            return BANK_ACCOUNT
        if re.fullmatch(_PARTY_CODE_LABEL, c):
            return UNLISTED_ORG
        if strict_all_prices:
            if _TIER3_PROFIT_COL_RE.search(c):
                return STRICT_PROFIT
            if _TIER3_PRICE_COL_RE.search(c):
                return STRICT_PRICE
        return None

    def _parse_csv_logical_row(
        start: int,
    ) -> tuple[list[tuple[int, int, str]], int, bool]:
        """Parse one RFC-4180 CSV logical row starting at `start`, allowing quoted newlines.

        Returns `(cells, next_pos, closed)` where each cell carries absolute offsets in `text`.
        """
        n_text = len(text)
        cur = start
        cells: list[tuple[int, int, str]] = []
        closed = True
        while cur <= n_text:
            field_start = cur
            ws = cur
            while ws < n_text and text[ws] in (" ", "\t"):
                ws += 1
            if ws < n_text and text[ws] == '"':
                cur = ws + 1
                found_close = False
                while cur < n_text:
                    if text[cur] == '"':
                        if cur + 1 < n_text and text[cur + 1] == '"':
                            cur += 2
                            continue
                        cur += 1
                        found_close = True
                        break
                    cur += 1
                if not found_close:
                    closed = False
                    field_end = n_text
                    cells.append((field_start, field_end, text[field_start:field_end]))
                    return cells, n_text, closed
                while cur < n_text and text[cur] not in (",", "\r", "\n"):
                    cur += 1
                field_end = cur
            else:
                while cur < n_text and text[cur] not in (",", "\r", "\n"):
                    cur += 1
                field_end = cur
            cells.append((field_start, field_end, text[field_start:field_end]))
            if cur < n_text and text[cur] == ",":
                cur += 1
                if cur == n_text or text[cur] in ("\r", "\n"):
                    cells.append((cur, cur, ""))
                    break
            else:
                break

        if cur < n_text and text[cur] == "\r":
            cur += 1
        if cur < n_text and text[cur] == "\n":
            cur += 1
        return cells, cur, closed

    def _emit_row_spans(
        row_cells: list[tuple[int, int, str]],
        active_cols: dict[int, str],
        base: int = 0,
    ) -> None:
        for col_idx, et in active_cols.items():
            if col_idx >= len(row_cells):
                continue
            cs, ce, ctxt = row_cells[col_idx]
            inner = ctxt.strip().strip('"').strip()
            if not inner or inner.startswith("[REDACTED_") or inner.startswith("[["):
                continue
            if et == UNLISTED_ORG:
                if not re.fullmatch(_PARTY_CODE_VALUE, inner, re.IGNORECASE):
                    continue
            elif not re.search(r"\d", inner):
                continue
            lead = 0
            trail = 0
            while lead < len(ctxt) and ctxt[lead] in ' \t\r\n"':
                lead += 1
            while trail < len(ctxt) - lead and ctxt[len(ctxt) - 1 - trail] in ' \t\r\n"':
                trail += 1
            s_abs = base + cs + lead
            e_abs = base + ce - trail
            if e_abs > s_abs:
                spans.append(Span(et, s_abs, e_abs, 1.0))

    def _split_row_with_offsets(line: str, sep: str) -> list[tuple[int, int, str]]:
        stripped = line.rstrip("\r\n")
        if sep == "|":
            cells: list[tuple[int, int, str]] = []
            parts = stripped.split("|")
            cur = 0
            for idx, part in enumerate(parts):
                p_start = cur
                p_end = cur + len(part)
                cur = p_end + 1
                if (idx == 0 and not part.strip()) or (idx == len(parts) - 1 and not part.strip()):
                    continue
                cells.append((p_start, p_end, part))
            return cells
        cells = []
        cur = 0
        for part in stripped.split(sep):
            p_start = cur
            p_end = cur + len(part)
            cur = p_end + len(sep)
            cells.append((p_start, p_end, part))
        return cells

    i = 0
    n = len(lines)
    while i < n - 1:
        raw_hdr = lines[i].rstrip("\r\n")
        sep: str | None = None
        if raw_hdr.count("|") >= 2:
            sep = "|"
        elif "\t" in raw_hdr:
            sep = "\t"
        elif "," in raw_hdr or raw_hdr.lstrip(" \t").startswith('"'):
            sep = ","
        if sep is None:
            i += 1
            continue

        if sep == ",":
            hdr_cells, next_pos, hdr_closed = _parse_csv_logical_row(line_starts[i])
            if not hdr_closed or len(hdr_cells) < 2:
                i += 1
                continue
            if any(
                len(txt.strip().strip('"')) > 40 or any(p in txt for p in ("。", "！", "？"))
                for _, _, txt in hdr_cells
            ):
                i += 1
                continue
            col_types = {idx: _classify_header(txt) for idx, (_, _, txt) in enumerate(hdr_cells)}
            active_cols = {idx: et for idx, et in col_types.items() if et is not None}
            if not active_cols:
                i += 1
                continue

            cur_pos = next_pos
            n_text = len(text)
            while cur_pos < n_text:
                line_end = text.find("\n", cur_pos)
                peek = text[cur_pos : (n_text if line_end == -1 else line_end)]
                if not peek.strip():
                    break
                row_cells, row_next, row_closed = _parse_csv_logical_row(cur_pos)
                if not row_closed or len(row_cells) < 2:
                    break
                _emit_row_spans(row_cells, active_cols, base=0)
                cur_pos = row_next

            if cur_pos > next_pos:
                header_ends.update(hdr_cells[col][1] for col in active_cols)

            # Advance physical line index past consumed CSV rows
            next_i = i + 1
            while next_i < n and line_starts[next_i] < cur_pos:
                next_i += 1
            i = max(i + 1, next_i)
            continue

        hdr_cells = _split_row_with_offsets(lines[i], sep)
        if len(hdr_cells) < 2:
            i += 1
            continue
        col_types = {idx: _classify_header(txt) for idx, (_, _, txt) in enumerate(hdr_cells)}
        active_cols = {idx: et for idx, et in col_types.items() if et is not None}
        if not active_cols:
            i += 1
            continue

        row_idx = i + 1
        # Skip markdown separator row `|---|---|`
        if sep == "|" and row_idx < n and re.fullmatch(r"[\s|:\-]+", lines[row_idx].strip()):
            row_idx += 1

        first_row = row_idx
        while row_idx < n:
            row_line = lines[row_idx]
            if not row_line.strip():
                break
            if sep not in row_line:
                break
            row_cells = _split_row_with_offsets(row_line, sep)
            if len(row_cells) < 2:
                break
            _emit_row_spans(row_cells, active_cols, base=line_starts[row_idx])
            row_idx += 1
        if row_idx > first_row:
            header_ends.update(line_starts[i] + hdr_cells[col][1] for col in active_cols)
        i = max(i + 1, row_idx)

    return spans, header_ends


def detect_cn_enterprise(
    text: str,
    *,
    entities: list[str] | None = None,
    strict_all_prices: bool = False,
) -> list[Span]:
    """Run Chinese & Enterprise three-tier deterministic/context detectors."""
    if not text:
        return []

    ordered: list[Span] = []

    # Tier 1: Statutory tax/credit code, bank accounts, BOM cost/floor price, salary
    for m in _USCC_RE.finditer(text):
        if _valid_uscc(m.group(1)):
            ordered.append(Span(CN_USCC, m.start(1), m.end(1), 1.0))

    for m in _BANK_CONTEXT_RE.finditer(text):
        digits = re.sub(r"[\s\-]", "", m.group(1))
        if 12 <= len(digits) <= 25:
            ordered.append(Span(BANK_ACCOUNT, m.start(1), m.end(1), 1.0))

    cells, header_ends = _detect_table_cells(text, strict_all_prices=strict_all_prices)

    def add_fields(pattern: re.Pattern[str], kind: str) -> None:
        for m in pattern.finditer(text):
            # A header label must not bind the next column or the first row's OE.
            if header_ends and not header_ends.isdisjoint(range(m.start(), m.start(1))):
                continue
            ordered.append(Span(kind, m.start(1), m.end(1), 1.0))

    add_fields(_COST_FLOOR_RE, COST_FLOOR)
    add_fields(_SALARY_RE, SALARY)
    ordered += cells

    # Tier 2: Unlisted CN/EN company names, stores, landlines, detailed addresses, CN context names
    add_fields(_PARTY_CODE_RE, UNLISTED_ORG)

    for m in _CN_ORG_RE.finditer(text):
        raw = m.group(1)
        off, clean = _clean_cn_org(raw)
        if len(clean) >= 4 and clean not in _PUBLIC_ORGS:
            ordered.append(Span(UNLISTED_ORG, m.start(1) + off, m.end(1), 1.0))

    for m in _EN_ORG_RE.finditer(text):
        ordered.append(Span(UNLISTED_ORG, m.start(1), m.end(1), 1.0))

    for m in _STORE_NAMED_RE.finditer(text):
        grp_idx = 1 if m.group(1) else (2 if m.group(2) else 3)
        val = (m.group(grp_idx) or "").strip()
        if len(val) >= 2:
            ordered.append(Span(STORE_NAME, m.start(grp_idx), m.end(grp_idx), 1.0))

    for m in _STORE_FLAGSHIP_RE.finditer(text):
        val = m.group(1).strip()
        if len(val) >= 4:
            lead = len(m.group(1)) - len(m.group(1).lstrip())
            ordered.append(Span(STORE_NAME, m.start(1) + lead, m.start(1) + lead + len(val), 1.0))

    for m in _CN_LANDLINE_RE.finditer(text):
        ordered.append(Span(CN_LANDLINE, m.start(), m.end(), 1.0))

    for m in _CN_ADDR_RE.finditer(text):
        val = m.group(1).strip()
        if len(val) >= 8:
            ordered.append(Span(CN_ADDRESS, m.start(1), m.end(1), 1.0))

    for rx in (_ZH_TITLE_NAME_RE, _ZH_NICK_NAME_RE, _ZH_CUE_NAME_RE):
        for m in rx.finditer(text):
            candidate = m.group(1)
            if rx is _ZH_TITLE_NAME_RE:
                # Include title when surname is single char (e.g. "王总")
                if len(candidate) == 1:
                    ordered.append(Span(PERSON, m.start(0), m.end(0), 1.0))
                elif candidate not in CN_NON_PERSON_WORDS and not any(
                    ch in _ZH_NOT_GIVEN for ch in candidate[1:]
                ):
                    ordered.append(Span(PERSON, m.start(1), m.end(1), 1.0))
                continue
            if candidate in CN_NON_PERSON_WORDS:
                continue
            if rx is _ZH_CUE_NAME_RE and any(ch in _ZH_NOT_GIVEN for ch in candidate[1:]):
                continue
            ordered.append(Span(PERSON, m.start(1), m.end(1), 1.0))

    # Tier 3: Only emitted when strict_all_prices=True
    if strict_all_prices:
        add_fields(_STRICT_PROFIT_RE, STRICT_PROFIT)
        add_fields(_STRICT_PRICE_RE, STRICT_PRICE)
        add_fields(_STRICT_CURRENCY_RE, STRICT_PRICE)

    if entities:
        allow = set(entities)
        if strict_all_prices:
            allow |= {STRICT_PRICE, STRICT_PROFIT}
        ordered = [s for s in ordered if s.entity_type in allow]

    # Prefer longer spans first within equal priority order; keep deterministic ordering
    accepted: list[Span] = []
    for span in ordered:
        if any(overlaps(span, prev) for prev in accepted):
            continue
        accepted.append(span)
    return accepted
