"""Synthetic unit tests for tools/wordlist utilities."""

from __future__ import annotations

import io
import json
import stat
import sys
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compile_wordlist as cw
import import_wordlist as iw
import verify_loopback as vl


def _build_synthetic_xlsx(rows: list[list[str]], *, inject_doctype: bool = False) -> bytes:
    buf = io.BytesIO()
    ss_items: list[str] = []
    ss_index: dict[str, int] = {}

    def _intern(s: str) -> int:
        if s not in ss_index:
            ss_index[s] = len(ss_items)
            ss_items.append(s)
        return ss_index[s]

    sheet_rows = []
    for r_i, row in enumerate(rows, start=1):
        cells = []
        for c_i, val in enumerate(row):
            col = chr(ord("A") + c_i)
            cells.append(f'<c r="{col}{r_i}" t="s"><v>{_intern(val)}</v></c>')
        sheet_rows.append(f'<row r="{r_i}">{"".join(cells)}</row>')

    prefix = '<!DOCTYPE sst [<!ENTITY xxe "bad">]>' if inject_doctype else ""
    shared_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>{prefix}'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        + "".join(f"<si><t>{s}</t></si>" for s in ss_items)
        + "</sst>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows)}</sheetData></worksheet>'
    )
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/sharedStrings.xml", shared_xml.encode("utf-8"))
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml.encode("utf-8"))
    return buf.getvalue()


def test_compile_rejects_single_string_keep_regex() -> None:
    with pytest.raises(ValueError, match="list of strings"):
        cw.merge_wordlists({"keep_regex": "DEMO-\\d+"})


def test_compile_smart_case_boundaries_keep_precedence_and_empty_regex() -> None:
    wl = cw.merge_wordlists(
        {
            "extra_customers": ["SYNACME", "ALT", "示例客户甲有限公司", "CTRL"],
            "extra_suppliers": ["示例供应商丙"],
            "aliases": {"示例客户甲有限公司": ["甲客户简称"]},
            "keep": ["ctrl", "CTRL"],
            "keep_regex": [r"\b20\d{4}-\d{4}\b"],
        },
        {"extra_customers": ["SYNACME"]},
    )
    deny = cw.build_denylist_entries(wl)
    by_pat = {d["pattern"]: d for d in deny}
    assert by_pat[r"(?<![A-Za-z0-9])SYNACME(?![A-Za-z0-9])"]["case_insensitive"] is True
    assert by_pat[r"(?<![A-Za-z0-9])ALT(?![A-Za-z0-9])"]["case_insensitive"] is False
    assert "CTRL" not in {d["pattern"] for d in deny} and r"(?<![A-Za-z0-9])CTRL(?![A-Za-z0-9])" not in by_pat
    assert by_pat["示例客户甲有限公司"]["regex"] is False
    assert by_pat["甲客户简称"]["type"] == "CUSTOMER_NAME"

    allow = cw.build_allowlist_entries(wl)
    assert {"pattern": r"\b20\d{4}-\d{4}\b", "regex": True} in allow

    with pytest.raises(ValueError, match="empty string"):
        cw.validate_regex_entries([{"pattern": ".*", "regex": True}])


def test_compile_write_and_inode_preserving_sync(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    wl1 = tmp_path / "base.json"
    wl1.write_text(json.dumps({"extra_customers": ["示例客户甲有限公司"]}, ensure_ascii=False), encoding="utf-8")
    cfg_path = tmp_path / "config.yaml"

    rc = cw.main(["--wordlist", str(wl1), "--output", str(cfg_path), "--placeholder-instruction"])
    assert rc == 0
    assert "示例客户甲有限公司" not in capsys.readouterr().out
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600
    orig_inode = cfg_path.stat().st_ino
    assert "placeholder_instruction: true" in cfg_path.read_text(encoding="utf-8")
    assert '\n    - "mcp"\n' in cfg_path.read_text(encoding="utf-8")

    pytest.importorskip("yaml")
    wl2 = tmp_path / "extra.json"
    wl2.write_text(json.dumps({"extra_suppliers": ["示例供应商乙有限公司"]}, ensure_ascii=False), encoding="utf-8")
    rc2 = cw.main(["--wordlist", str(wl1), "--wordlist", str(wl2), "--sync-config", str(cfg_path)])
    assert rc2 == 0
    assert "示例供应商乙有限公司" not in capsys.readouterr().out
    assert cfg_path.stat().st_ino == orig_inode
    assert "示例供应商乙有限公司" in cfg_path.read_text(encoding="utf-8")


def test_compile_p1_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("yaml")
    # 1) Reject Python-only regex syntax incompatible with JS RegExp (with JS runtime and pure-Python fallback).
    bad_patterns = [r"(?i)DEMO-\d+", r"(?P<id>DEMO)", r"DEMO-\d++", r"(?>DEMO|TEST)-\d+", r"a{1,3}+"]
    for pat in bad_patterns:
        with pytest.raises(ValueError, match="JavaScript RegExp") as exc_pat:
            cw.validate_regex_entries([{"pattern": pat, "regex": True}])
        assert pat not in str(exc_pat.value)
    # Valid JS regexes including escaped literal '+' followed by '+' and char class '++' stay allowed.
    cw.validate_regex_entries([
        {"pattern": r"foo\++", "regex": True},
        {"pattern": r"[a++]+", "regex": True},
        {"pattern": r"(?<![A-Za-z0-9])SYNACME(?![A-Za-z0-9])", "regex": True},
    ])
    # Pure-Python fallback (without bun/node on PATH) still rejects possessive & atomic groups.
    with monkeypatch.context() as mp:
        mp.setattr(cw.shutil, "which", lambda _name: None)
        for pat in bad_patterns:
            with pytest.raises(ValueError, match="Python-only"):
                cw.validate_regex_entries([{"pattern": pat, "regex": True}])
    # Direct JS engine check (when bun/node is installed) rejects possessive & atomic groups too.
    if cw.shutil.which("bun") or cw.shutil.which("node"):
        for pat in (r"DEMO-\d++", r"(?>DEMO|TEST)-\d+"):
            with pytest.raises(ValueError, match="JavaScript RegExp"):
                cw._validate_js_regexes([pat])

    # 2) Redact private terms when existing config.yaml has broken YAML syntax.
    wl = tmp_path / "wl.json"
    wl.write_text(json.dumps({"extra_customers": ["示例甲"]}, ensure_ascii=False), encoding="utf-8")
    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text("masking:\n  denylist: ['PRIVATE_MARKER_999\n", encoding="utf-8")
    with pytest.raises(ValueError) as exc_info:
        cw.sync_existing_config(bad_cfg, [wl])
    assert "PRIVATE_MARKER_999" not in str(exc_info.value)

    # 3) Do not chmod an already-existing shared directory.
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o755)
    cw.write_new_config([wl], shared / "cfg.yaml")
    assert stat.S_IMODE(shared.stat().st_mode) == 0o755
    iw.import_file(
        _write_tmp_csv(tmp_path / "h.csv", "示例客户乙\n示例客户丙\n"),
        shared / "out.json",
        category="extra_customers",
    )
    assert stat.S_IMODE(shared.stat().st_mode) == 0o755
    # Headerless multi-row import keeps row 0.
    imported = json.loads((shared / "out.json").read_text(encoding="utf-8"))
    assert imported["extra_customers"] == ["示例客户乙", "示例客户丙"]

    # 3b) Multi-word English headers (ID,Customer Name,Alias) & specific-before-generic priority & --no-header.
    en_csv = _write_tmp_csv(
        tmp_path / "en_customers.csv",
        "ID,Name,Customer Name,Alias\n1,Ignored Row,示例英文客户甲,AlphaCo\n2,Ignored Row 2,示例英文客户乙,BetaCo\n",
    )
    en_out = tmp_path / "en_out.json"
    en_res = iw.import_file(en_csv, en_out, category="extra_customers")
    assert en_res["added"] == 2 and en_res["aliases_added"] == 2
    en_doc = json.loads(en_out.read_text(encoding="utf-8"))
    assert en_doc["extra_customers"] == ["示例英文客户甲", "示例英文客户乙"]
    assert en_doc["aliases"] == {"示例英文客户甲": ["AlphaCo"], "示例英文客户乙": ["BetaCo"]}
    assert "ID" not in en_doc["extra_customers"]

    no_hdr_csv = _write_tmp_csv(tmp_path / "no_hdr.csv", "Customer Name\n示例无表头客户\n")
    no_hdr_out = tmp_path / "no_hdr.json"
    iw.main(["--input", str(no_hdr_csv), "--output", str(no_hdr_out), "--category", "extra_customers", "--no-header"])
    assert json.loads(no_hdr_out.read_text(encoding="utf-8"))["extra_customers"] == ["Customer Name", "示例无表头客户"]

    # 4) Reject non-object existing wordlist JSON instead of wiping it.
    arr_json = tmp_path / "arr.json"
    arr_json.write_text('["KEEP_ME"]', encoding="utf-8")
    with pytest.raises(ValueError, match="must be an object"):
        iw.import_file(_write_tmp_csv(tmp_path / "c.csv", "客户名称\n示例新客户\n"), arr_json, category="extra_customers")
    assert json.loads(arr_json.read_text(encoding="utf-8")) == ["KEEP_ME"]

    # 5) Roll back in-place sync if disk fills during write.
    cfg = shared / "cfg.yaml"
    orig_bytes = cfg.read_bytes()
    orig_inode = cfg.stat().st_ino
    real_write_all = cw._write_all
    calls = {"count": 0}

    def flaky_write(fd: int, payload: bytes, *, truncate: bool = False) -> None:
        calls["count"] += 1
        if calls["count"] == 3:
            raise OSError("No space left on device")
        real_write_all(fd, payload, truncate=truncate)

    monkeypatch.setattr(cw, "_write_all", flaky_write)
    with pytest.raises(OSError, match="No space"):
        cw.sync_existing_config(cfg, [wl])
    assert cfg.read_bytes() == orig_bytes
    assert cfg.stat().st_ino == orig_inode


def _write_tmp_csv(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def test_import_csv_gb18030_xlsx_and_guards(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    csv_file = tmp_path / "customers.csv"
    csv_file.write_bytes(
        "客户全称,简称\n示例客户甲有限公司,甲客户/示例甲\n无,\n12345,\nA,\n".encode("gb18030")
    )
    out_json = tmp_path / "wl.json"
    rc = iw.main(["--input", str(csv_file), "--output", str(out_json), "--category", "extra_customers"])
    assert rc == 0
    stdout = capsys.readouterr().out
    assert "示例客户甲有限公司" not in stdout
    summary = json.loads(stdout)
    assert summary["added"] == 1 and summary["aliases_added"] == 2 and summary["skipped"] == 3
    assert stat.S_IMODE(out_json.stat().st_mode) == 0o600

    xlsx_file = tmp_path / "suppliers.xlsx"
    xlsx_file.write_bytes(_build_synthetic_xlsx([["供应商全称", "别名"], ["示例供应商丙有限公司", "丙厂;示例丙"]]))
    iw.import_file(xlsx_file, out_json, category="extra_suppliers")
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["extra_suppliers"] == ["示例供应商丙有限公司"]
    assert data["aliases"]["示例供应商丙有限公司"] == ["丙厂", "示例丙"]

    xxe_xlsx = tmp_path / "bad.xlsx"
    xxe_xlsx.write_bytes(_build_synthetic_xlsx([["供应商全称"], ["示例供应商丁"]], inject_doctype=True))
    with pytest.raises(ValueError, match="DOCTYPE|ENTITY"):
        iw.import_file(xxe_xlsx, out_json, category="extra_suppliers")


def test_verify_loopback_pass_leak_and_non_loopback_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    assert not any(isinstance(h, vl.urllib.request.ProxyHandler) for h in vl._OPENER.handlers)
    with pytest.raises(ValueError, match="non-loopback"):
        vl.validate_loopback_url("http://example.com:3100")

    leak_mode = {"active": False}

    class FakeProxy(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _send(self, code: int, obj: dict[str, object]) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send(200, {"status": "healthy"})
            elif self.path == "/api/policy":
                self._send(200, {"strict_all_prices": False})
            else:
                self._send(404, {"error": "not_found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if self.path == "/anthropic/v1/messages/count_tokens":
                self._send(400, {"error": "invalid_request"})
                return
            if leak_mode["active"]:
                self._send(200, {"masked": vl.SYNTHETIC_SAMPLE, "context": {}})
                return
            strict = self.headers.get("X-PasteGuard-Strict-Prices") == "1"
            masked = "示例采购单 DEMO-2026-001：数量 38 件，采购底价：[[COST_FLOOR_111111]]，公开售价：[[STRICT_PRICE_222222]]，电话 [[PHONE_NUMBER_333333]]，型号 SKU-9001。" if strict else "示例采购单 DEMO-2026-001：数量 38 件，采购底价：[[COST_FLOOR_111111]]，公开售价：56 元，电话 [[PHONE_NUMBER_333333]]，型号 SKU-9001。"
            self._send(200, {"masked": masked, "context": {"[[COST_FLOOR_111111]]": "38 元"}})

    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeProxy)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        origin = f"http://127.0.0.1:{port}"
        res_ok = vl.run_probe(origin)
        assert res_ok["ok"] is True
        leak_mode["active"] = True
        res_fail = vl.run_probe(origin)
        assert res_fail["ok"] is False
    finally:
        server.shutdown()
        server.server_close()
