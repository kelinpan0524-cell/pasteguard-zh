"""Tests for pasteguard-zh Chinese enterprise three-tier detector & AstrLink Guard ONNX backend."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from detector import astrlink_layer, semantic_backend
from detector.app import app
from detector.cn_enterprise import detect_cn_enterprise
from detector.entities import (
    BANK_ACCOUNT,
    CN_ADDRESS,
    CN_LANDLINE,
    CN_RESIDENT_ID,
    CN_USCC,
    COST_FLOOR,
    EMAIL_ADDRESS,
    LOCATION,
    PERSON,
    PHONE_NUMBER,
    SALARY,
    STORE_NAME,
    STRICT_PRICE,
    STRICT_PROFIT,
    UNLISTED_ORG,
)


def _by_type(text: str, spans) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for s in spans:
        out.setdefault(s.entity_type, []).append(text[s.start : s.end])
    return out


def test_cn_enterprise_three_tier_balanced_vs_strict():
    text = (
        "客户名称：星澜精密机械有限公司，英文名 Apex Example Co., Ltd.，"
        "电商店铺：AlphaStore-US，座机 0512-88881234，"
        "工厂地址在江苏省苏州市工业园区星湖街199号3栋，"
        "税号 91350100M000100Y43，对公账号 6222021307012345678，"
        "BOM成本约为 72元，核定底价控制在 16.8美元，采购进价调整至 45.5元/件，"
        "月薪调整为 18,500元；对外公开售价 29.99美元，毛利率 28.5%，"
        "亏损品毛利率 -28.5%，ACOS 18.2%，报销金额 680元。"
        "联系人：张伟，王总反馈毛利低、车间成本高，税务机关国家税务总局。"
    )
    # 1. Default balanced mode (strict_all_prices=False)
    balanced = _by_type(text, detect_cn_enterprise(text, strict_all_prices=False))
    assert "91350100M000100Y43" in balanced[CN_USCC]
    assert "6222021307012345678" in balanced[BANK_ACCOUNT]
    assert any("72" in v for v in balanced[COST_FLOOR])
    assert any("16.8" in v for v in balanced[COST_FLOOR])
    assert any("45.5" in v for v in balanced[COST_FLOOR])
    assert any("18,500" in v for v in balanced[SALARY])

    assert "星澜精密机械有限公司" in balanced[UNLISTED_ORG]
    assert "Apex Example Co., Ltd." in balanced[UNLISTED_ORG]
    assert "国家税务总局" not in balanced[UNLISTED_ORG]
    assert "AlphaStore-US" in balanced[STORE_NAME]
    assert "0512-88881234" in balanced[CN_LANDLINE]
    assert any("星湖街199号" in v for v in balanced[CN_ADDRESS])
    assert "张伟" in balanced[PERSON]
    assert "王总" in balanced[PERSON]
    # Business words must never be misclassified as person names
    assert all(p not in ("毛利", "车间", "成本") for p in balanced.get(PERSON, []))

    # Tier-3 public prices & operating ratios stay pass-through when strict=False
    assert STRICT_PRICE not in balanced
    assert STRICT_PROFIT not in balanced

    # 2. Strict all-prices mode (strict_all_prices=True) including negative margins
    strict = _by_type(text, detect_cn_enterprise(text, strict_all_prices=True))
    assert any("29.99" in v for v in strict[STRICT_PRICE])
    assert any("680" in v for v in strict[STRICT_PRICE])
    assert any("28.5%" in v for v in strict[STRICT_PROFIT])
    assert any("-28.5%" in v for v in strict[STRICT_PROFIT])
    assert any("18.2%" in v for v in strict[STRICT_PROFIT])


def test_cn_enterprise_structured_tables_markdown_and_csv_variants():
    # Markdown table
    table = (
        "| 料号 | 采购进价 | 公开售价 | 毛利率 | 月薪 |\n"
        "| --- | --- | --- | --- | --- |\n"
        "| PART-2026-001 | 48.5 | 99.0 | -12.5% | 16000 |\n"
    )
    bal = _by_type(table, detect_cn_enterprise(table, strict_all_prices=False))
    assert "48.5" in bal[COST_FLOOR]
    assert "16000" in bal[SALARY]
    assert STRICT_PRICE not in bal
    assert STRICT_PROFIT not in bal

    st = _by_type(table, detect_cn_enterprise(table, strict_all_prices=True))
    assert "48.5" in st[COST_FLOOR]
    assert "16000" in st[SALARY]
    assert "99.0" in st[STRICT_PRICE]
    assert "-12.5%" in st[STRICT_PROFIT]

    # 2-column CSV
    csv_two_col = "品名,采购进价\n示例轴承,18.50\n"
    bal_2 = _by_type(csv_two_col, detect_cn_enterprise(csv_two_col, strict_all_prices=False))
    assert "18.50" in bal_2[COST_FLOOR]

    # Quoted CSV cells with embedded commas (spaced or unspaced) and multiline quoted fields
    csv_quoted = (
        "品名,备注,采购进价\n"
        '示例衬套,"加厚,含税",27.80\n'
        '示例连杆, "镀锌,含税", 31.40\n'
        '示例垫片,"第一行说明\n第二行,含税",18.50\n'
    )
    bal_q = _by_type(csv_quoted, detect_cn_enterprise(csv_quoted, strict_all_prices=False))
    assert "27.80" in bal_q[COST_FLOOR]
    assert "31.40" in bal_q[COST_FLOOR]
    assert "18.50" in bal_q[COST_FLOOR]

    # Multiline quoted CSV header in first column and second column (CRLF & LF)
    csv_multiline_hdr_first = '"采购进价\r\n（元）",商品名称\r\n18.50,示例垫片\r\n'
    bal_h1 = _by_type(
        csv_multiline_hdr_first,
        detect_cn_enterprise(csv_multiline_hdr_first, strict_all_prices=False),
    )
    assert "18.50" in bal_h1[COST_FLOOR]

    csv_multiline_hdr_second = '商品名称,"采购进价\n（元）"\n示例垫片,22.90\n'
    bal_h2 = _by_type(
        csv_multiline_hdr_second,
        detect_cn_enterprise(csv_multiline_hdr_second, strict_all_prices=False),
    )
    assert "22.90" in bal_h2[COST_FLOOR]


def test_astrlink_local_dir_sha256_verification(tmp_path: Path):
    # Tampered config.json must fail SHA-256 verification by default
    for _, name, _ in astrlink_layer.PINNED_FILES:
        (tmp_path / name).write_bytes(b"tampered")
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        astrlink_layer.ensure_model_files(str(tmp_path))


def test_astrlink_guard_live_onnx_and_unicode_token_windowing(monkeypatch, tmp_path: Path):
    cache_dir = Path.home() / ".cache" / "pasteguard-zh" / "astrlink-guard"
    if not (cache_dir / "model_int8.onnx").is_file():
        pytest.skip("AstrLink Guard ONNX cache not preloaded in this environment")

    monkeypatch.setenv("DETECTOR_BACKEND", "astrlink")
    monkeypatch.setenv("DETECTOR_MODEL", str(cache_dir))
    monkeypatch.setattr(semantic_backend, "_backend", None)

    with TestClient(app) as tc:
        hz = tc.get("/health")
        assert hz.status_code == 200
        assert hz.json()["backend"] == "astrlink"

        text = (
            "Hi Sarah Miller，请联系张伟（身份证 110101199003071233，手机 13812345678，"
            "邮箱 zhangwei@example.com），他在上海市浦东新区张江路888号，"
            "BOM成本 72元，公开售价 18.5美元，毛利 28.5%。"
        )
        r = tc.post(
            "/analyze", json={"text": text, "score_threshold": 0.7, "strict_all_prices": False}
        )
        assert r.status_code == 200, r.text
        ents = r.json()
        by_t: dict[str, list[str]] = {}
        for e in ents:
            by_t.setdefault(e["entity_type"], []).append(text[e["start"] : e["end"]])

        assert "110101199003071233" in by_t[CN_RESIDENT_ID]
        assert "zhangwei@example.com" in by_t[EMAIL_ADDRESS]
        assert "13812345678" in by_t[PHONE_NUMBER]
        assert any("72" in v for v in by_t[COST_FLOOR])
        assert "张伟" in by_t[PERSON]
        assert "Sarah Miller" in by_t[PERSON]
        assert "Hi" not in by_t[PERSON]
        assert any("张江路888号" in v for v in (by_t.get(CN_ADDRESS, []) + by_t.get(LOCATION, [])))
        assert STRICT_PRICE not in by_t

        # Regression: Unicode ligature expansion (>510 tokens in <360 chars) keeps tail entities
        expanded_text = ("ﷺ " * 165) + "请联系 Sarah Miller 邮箱 fake.person@example.test"
        tail_spans = astrlink_layer.detect_astrlink(expanded_text, score_threshold=0.7)
        tail_by_t = _by_type(expanded_text, tail_spans)
        assert "fake.person@example.test" in tail_by_t.get(EMAIL_ADDRESS, [])
        assert any("Sarah" in v for v in tail_by_t.get(PERSON, []))

        r_strict = tc.post(
            "/analyze", json={"text": text, "score_threshold": 0.7, "strict_all_prices": True}
        )
        assert r_strict.status_code == 200
        strict_types = {e["entity_type"] for e in r_strict.json()}
        assert STRICT_PRICE in strict_types
        assert STRICT_PROFIT in strict_types

    # Verify tampered copy of real model dir (only config.json modified) is rejected
    tampered_dir = tmp_path / "tampered_model"
    tampered_dir.mkdir()
    for _, name, _ in astrlink_layer.PINNED_FILES:
        shutil.copy2(cache_dir / name, tampered_dir / name)
    (tampered_dir / "config.json").write_text('{"id2label": {}}', encoding="utf-8")
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        astrlink_layer.ensure_model_files(str(tampered_dir))

    # Clean up global backend reference
    monkeypatch.setattr(semantic_backend, "_backend", None)
    assert astrlink_layer.DEFAULT_MODEL == "QuantumNous/astrlink-guard"
