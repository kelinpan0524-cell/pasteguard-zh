"""Import and clean Excel (.xlsx/.xlsm), CSV, or TSV files into a private wordlist JSON.

Uses only the Python standard library, enforces zip-bomb and XML DTD guards,
writes atomically with mode 0600, and prints only aggregate counts (never raw terms).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

WORDLIST_CATEGORIES: tuple[str, ...] = (
    "extra_suppliers",
    "extra_customers",
    "extra_orgs",
    "extra_stores",
    "extra_people",
    "keep",
)
MAX_IMPORT_BYTES = 5 * 1024 * 1024
MAX_XLSX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024
MAX_IMPORT_ROWS = 20_000
MIN_TERM_LEN = 2
MAX_TERM_LEN = 120

_NOISE_TERMS = frozenset(
    {
        "无", "暂无", "未知", "其他", "其它", "合计", "总计", "小计", "空", "待定", "待补充", "测试",
        "true", "false", "n/a", "na", "none", "null", "nil", "-", "--", "—",
    }
)
_NUMERIC_LIKE_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$")
_ALIAS_SPLIT_RE = re.compile(r"[,，;；/\r\n]+")
_COL_REF_RE = re.compile(r"^([A-Z]+)")
_XML_UNSAFE_RE = re.compile(br"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)

_NAME_HINTS: dict[str, tuple[str, ...]] = {
    "extra_suppliers": (
        "供应商全称", "供应商名称", "供应商名", "供应商", "厂商名称", "供方名称",
        "suppliername", "vendorname", "supplier", "vendor",
        "公司全称", "公司名称", "companyname", "company", "名称", "name",
    ),
    "extra_customers": (
        "客户全称", "客户名称", "标准客户", "客户名", "客户",
        "customername", "clientname", "customer", "client",
        "公司全称", "公司名称", "companyname", "company", "名称", "name",
    ),
    "extra_orgs": (
        "组织全称", "组织名称", "机构名称", "企业名称", "公司全称", "公司名称",
        "organizationname", "orgname", "companyname", "organization", "org", "company", "名称", "name",
    ),
    "extra_stores": (
        "店铺全称", "店铺名称", "店铺名", "店铺", "品牌名称", "品牌名", "品牌",
        "storename", "shopname", "brandname", "store", "shop", "brand", "名称", "name",
    ),
    "extra_people": (
        "员工姓名", "人员姓名", "联系人姓名", "姓名", "联系人",
        "employeename", "personname", "contactname", "fullname", "person", "employee", "contact", "name",
    ),
    "keep": (
        "防误杀白名单", "白名单", "保留词", "词条", "保留",
        "allowlist", "whitelist", "keep", "term", "名称", "name",
    ),
}
_ALIAS_HINTS = ("简称", "别名", "代号", "缩写", "shortname", "aliases", "alias", "short", "nickname")


def clean_term(raw: Any) -> tuple[str | None, str | None]:
    if raw is None or isinstance(raw, bool):
        return None, "empty"
    if isinstance(raw, (int, float)):
        return None, "numeric_only"
    if not isinstance(raw, str):
        return None, "invalid_type"
    s = " ".join(raw.strip().split())
    if not s:
        return None, "empty"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        return None, "control_char"
    if len(s) < MIN_TERM_LEN:
        return None, "too_short"
    if len(s) > MAX_TERM_LEN:
        return None, "too_long"
    if s.isdigit() or _NUMERIC_LIKE_RE.fullmatch(s):
        return None, "numeric_only"
    if s.lower() in _NOISE_TERMS:
        return None, "noise_term"
    return s, None


def _parse_xml_safe(data: bytes) -> ET.Element:
    if _XML_UNSAFE_RE.search(data):
        raise ValueError("Rejected XML containing DOCTYPE or ENTITY declarations.")
    return ET.fromstring(data)


def _col_index(ref: str) -> int:
    m = _COL_REF_RE.match(ref)
    if not m:
        return 0
    idx = 0
    for ch in m.group(1):
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _read_xlsx_rows(raw_bytes: bytes) -> list[list[str]]:
    if len(raw_bytes) > MAX_IMPORT_BYTES:
        raise ValueError("Input file exceeds 5 MB limit.")
    rows: list[list[str]] = []
    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
        total_uncompressed = sum(info.file_size for info in zf.infolist())
        if total_uncompressed > MAX_XLSX_UNCOMPRESSED_BYTES:
            raise ValueError("XLSX uncompressed size exceeds 50 MB safety limit.")

        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            root = _parse_xml_safe(zf.read("xl/sharedStrings.xml"))
            ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
            for si in root.findall(f"{ns}si"):
                shared_strings.append("".join(t.text or "" for t in si.iter(f"{ns}t")))

        sheets = sorted(n for n in zf.namelist() if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n))
        if not sheets:
            raise ValueError("XLSX archive contains no worksheet XML.")
        ws_root = _parse_xml_safe(zf.read(sheets[0]))
        ns = ws_root.tag.split("}")[0] + "}" if ws_root.tag.startswith("{") else ""
        for row_el in ws_root.iter(f"{ns}row"):
            cells: dict[int, str] = {}
            for c_el in row_el.findall(f"{ns}c"):
                col = _col_index(c_el.attrib.get("r", "A1"))
                ctype = c_el.attrib.get("t", "")
                val = ""
                if ctype == "inlineStr":
                    val = "".join(t.text or "" for t in c_el.iter(f"{ns}t"))
                else:
                    v_el = c_el.find(f"{ns}v")
                    if v_el is not None and v_el.text is not None:
                        if ctype == "s":
                            sidx = int(v_el.text)
                            val = shared_strings[sidx] if 0 <= sidx < len(shared_strings) else ""
                        else:
                            val = v_el.text
                cells[col] = val
            if cells:
                width = max(cells) + 1
                rows.append([cells.get(i, "") for i in range(width)])
            if len(rows) > MAX_IMPORT_ROWS + 1:
                raise ValueError(f"Row count exceeds {MAX_IMPORT_ROWS} limit.")
    return rows


def _read_tabular_rows(path: Path) -> list[list[str]]:
    raw = path.read_bytes()
    if len(raw) > MAX_IMPORT_BYTES:
        raise ValueError("Input file exceeds 5 MB limit.")
    ext = path.suffix.lower()
    if ext in (".xlsx", ".xlsm"):
        return _read_xlsx_rows(raw)
    if ext not in (".csv", ".tsv"):
        raise ValueError(f"Unsupported file extension: {ext}")

    text: str | None = None
    for enc in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        raise ValueError("Failed to decode CSV/TSV as UTF-8 or GB18030.")
    delimiter = "\t" if ext == ".tsv" else ","
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    rows: list[list[str]] = []
    for row in reader:
        rows.append(row)
        if len(rows) > MAX_IMPORT_ROWS + 1:
            raise ValueError(f"Row count exceeds {MAX_IMPORT_ROWS} limit.")
    return rows


def _find_col(headers: list[str], hints: tuple[str, ...]) -> int | None:
    # Strip parenthetical notes and whitespace/separators, then match hints in priority order
    # so category-specific headers (e.g. "Customer Name") beat generic ones (e.g. "Name")
    # and real company names containing "客户" are never misread as headers.
    norm = [
        re.sub(r"[\s_-]+", "", re.sub(r"[（(][^）)]*[）)]", "", raw)).lower()
        for raw in headers
    ]
    for hint in hints:
        hl = hint.lower()
        for idx, col in enumerate(norm):
            if col == hl:
                return idx
    return None


def _empty_doc() -> dict[str, Any]:
    return {
        "extra_orgs": [],
        "extra_customers": [],
        "extra_suppliers": [],
        "extra_stores": [],
        "extra_people": [],
        "aliases": {},
        "keep": [],
        "keep_regex": [],
    }


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    created_dir = not path.parent.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    if created_dir:
        os.chmod(path.parent, 0o700)
    payload = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            view = memoryview(payload)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def import_file(
    input_path: str | Path,
    output_path: str | Path,
    *,
    category: str,
    no_header: bool = False,
) -> dict[str, Any]:
    if category not in WORDLIST_CATEGORIES:
        raise ValueError(f"Invalid category; expected one of: {', '.join(WORDLIST_CATEGORIES)}")
    rows = _read_tabular_rows(Path(input_path))
    if not rows:
        raise ValueError("Input table is empty.")

    headers = rows[0]
    name_col = None if no_header else _find_col(headers, _NAME_HINTS[category])
    if name_col is None:
        # Headerless mode or no header matched: treat row 0 as data so real terms are never dropped.
        name_col = 0
        data_rows = rows
        alias_col = None
    else:
        data_rows = rows[1:]
        alias_col = _find_col(headers, _ALIAS_HINTS) if category != "keep" else None

    out = Path(output_path)
    doc = _empty_doc()
    if out.is_file():
        loaded = json.loads(out.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError("Existing wordlist JSON root must be an object.")
        doc.update(loaded)
    bucket = doc.setdefault(category, [])
    seen = {t for t in bucket if isinstance(t, str)}
    aliases = doc.setdefault("aliases", {})

    added = 0
    aliases_added = 0
    skipped = 0
    for row in data_rows:
        raw_name = row[name_col] if name_col < len(row) else ""
        term, reason = clean_term(raw_name)
        if not term:
            if reason != "empty":
                skipped += 1
            continue
        if term not in seen:
            seen.add(term)
            bucket.append(term)
            added += 1
        if alias_col is not None and alias_col < len(row):
            raw_alias = row[alias_col] or ""
            alias_bucket = aliases.setdefault(term, [])
            seen_a = set(alias_bucket)
            for part in _ALIAS_SPLIT_RE.split(raw_alias):
                a_term, _ = clean_term(part)
                if a_term and a_term != term and a_term not in seen_a:
                    seen_a.add(a_term)
                    alias_bucket.append(a_term)
                    aliases_added += 1
            if not alias_bucket:
                aliases.pop(term, None)

    _atomic_write_json(out, doc)
    return {
        "ok": True,
        "category": category,
        "added": added,
        "aliases_added": aliases_added,
        "skipped": skipped,
        "total_in_category": len(bucket),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Clean and import XLSX/CSV/TSV into a private PasteGuard-ZH wordlist JSON.")
    parser.add_argument("--input", required=True, help="Source .xlsx, .xlsm, .csv, or .tsv file.")
    parser.add_argument("--output", required=True, help="Target wordlist JSON path outside git repo (mode 0600).")
    parser.add_argument("--category", required=True, choices=WORDLIST_CATEGORIES)
    parser.add_argument("--no-header", action="store_true", help="Treat the first row as data in column 1.")
    args = parser.parse_args(argv)
    print(json.dumps(import_file(args.input, args.output, category=args.category, no_header=args.no_header), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
