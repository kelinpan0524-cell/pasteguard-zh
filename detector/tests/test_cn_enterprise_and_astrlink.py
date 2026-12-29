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


@pytest.mark.parametrize(
    ("text", "kind", "value"),
    [
        ("¥123.45/件", STRICT_PRICE, "¥123.45/件"),
        ("单价人民币123.45元", STRICT_PRICE, "人民币123.45元"),
        ("采购价：人民币 87.65 元/件", COST_FLOOR, "人民币 87.65 元/件"),
        ("成本￥ 70.09/套", COST_FLOOR, "￥ 70.09/套"),
        ("毛利率：-12.50％", STRICT_PROFIT, "-12.50％"),
        ("客户内部代号：DEMO_A-07", UNLISTED_ORG, "DEMO_A-07"),
        ("客户代号 TEST-0001", UNLISTED_ORG, "TEST-0001"),
        ("供应商编号=SUP-0002", UNLISTED_ORG, "SUP-0002"),
        ("客户内部代号：星海-007", UNLISTED_ORG, "星海-007"),
        ("客户内部代号：星海，OE号 TEST-0001", UNLISTED_ORG, "星海"),
        ("客户代号：样例A01", UNLISTED_ORG, "样例A01"),
        ("供应商编号：TEST.X-07。", UNLISTED_ORG, "TEST.X-07"),
        ("采购价（含税）人民币￥78.20/件", COST_FLOOR, "人民币￥78.20/件"),
        ("成本\n125元", COST_FLOOR, "125元"),
        ("毛利率(%)：−0.5", STRICT_PROFIT, "−0.5"),
        ("单价 38.50元/小时", STRICT_PRICE, "38.50元/小时"),
        ("单价 ¥123.45 / 型号 TEST-1", STRICT_PRICE, "¥123.45"),
        ("请核算,成本\n125元", COST_FLOOR, "125元"),
    ],
)
def test_quote_fields_return_complete_values_by_tier(text, kind, value):
    expected = {kind: [value]}
    balanced = {} if kind in (STRICT_PRICE, STRICT_PROFIT) else expected
    assert _by_type(text, detect_cn_enterprise(text)) == balanced
    assert _by_type(text, detect_cn_enterprise(text, strict_all_prices=True)) == expected


def test_quote_fields_do_not_claim_oe_models_or_other_labels():
    text = "OE型号 TEST-0001，料号 SUP-0002，客户代号 TEST-0001，单价¥123.45/件采购价88元"
    spans = detect_cn_enterprise(text, strict_all_prices=True)
    assert _by_type(text, spans) == {
        UNLISTED_ORG: ["TEST-0001"],
        STRICT_PRICE: ["¥123.45/件"],
        COST_FLOOR: ["88元"],
    }
    assert all(s.start >= text.index("客户代号") for s in spans)
    assert detect_cn_enterprise(text, entities=[PERSON]) == []
    empty = "客户代号：[[UNLISTED_ORG_1]]，供应商编号待定，OE号 12345-TEST"
    assert detect_cn_enterprise(empty) == []
    models = "OE编号：XZCNY-123，型号：RMB-0090，料号 USD100X，客户代号 OE型号 TEST-0001"
    assert detect_cn_enterprise(models, strict_all_prices=True) == []
    assert detect_cn_enterprise("客户代号：待定，供应商编号：未填写") == []


def test_year_in_cost_header_keeps_amounts_protected() -> None:
    text = "型号,成本 2025年度（元）\nA12,318.65\nB13,42.56"
    for strict in (False, True):
        spans = detect_cn_enterprise(text, strict_all_prices=strict)
        assert {"318.65", "42.56"} <= set(_by_type(text, spans)[COST_FLOOR])


def test_quote_inline_fields_are_not_table_headers():
    text = "采购价 85,成本 75,毛利率 8%\nOE号 12345-TEST,型号 TEST-0002,工艺 2级"
    assert _by_type(text, detect_cn_enterprise(text, strict_all_prices=True)) == {
        COST_FLOOR: ["85", "75"],
        STRICT_PROFIT: ["8%"],
    }
    table = "客户代号\tMODEL\t采购价\nTEST-0001\t12345-TEST\t80.90"
    assert _by_type(table, detect_cn_enterprise(table)) == {
        UNLISTED_ORG: ["TEST-0001"],
        COST_FLOOR: ["80.90"],
    }
    mixed = "采购价 84.10,成本\n12345-TEST,75.20"
    assert _by_type(mixed, detect_cn_enterprise(mixed)) == {COST_FLOOR: ["84.10", "75.20"]}


@pytest.mark.parametrize("sep", [",", "\t", "|"])
def test_quote_columns_do_not_bind_last_header_to_first_oe_number(sep):
    text = sep.join(["OE型号", "客户内部代号", "供应商编号", "采购价", "成本", "毛利率"]) + "\n"
    text += sep.join(["12345-TEST", "TEST-0001", "SUP-0002", "84.10", "75.20", "10.5%"])
    expected = {UNLISTED_ORG: ["TEST-0001", "SUP-0002"], COST_FLOOR: ["84.10", "75.20"]}
    assert _by_type(text, detect_cn_enterprise(text)) == expected
    assert _by_type(text, detect_cn_enterprise(text, strict_all_prices=True)) == {
        **expected,
        STRICT_PROFIT: ["10.5%"],
    }


@pytest.mark.parametrize(
    ("text", "strict", "expected"),
    [
        ("采购价：17/出厂价：39", False, {COST_FLOOR: ["17", "39"]}),
        ("售价：17/报价：39", True, {STRICT_PRICE: ["17", "39"]}),
        ("采购价 USD\n39", False, {COST_FLOOR: ["USD\n39"]}),
        ("备注,成本\n39元,待核", False, {COST_FLOOR: ["39元"]}),
        ("采购价：17/出厂价 39", False, {COST_FLOOR: ["17", "39"]}),
        ("售价：17／报价39", True, {STRICT_PRICE: ["17", "39"]}),
        ("OE型号,成本\n170015,39", False, {COST_FLOOR: ["39"]}),
        ("OE号,成本\n17-TEST,39", True, {COST_FLOOR: ["39"]}),
        ("OE号,采购价 USD\n170015,39", False, {COST_FLOOR: ["39"]}),
        ("OE号,成本\n123USD-A,39", False, {COST_FLOOR: ["39"]}),
        ("OE号,成本\n123USD-A,39", True, {COST_FLOOR: ["39"]}),
        ("OE号,成本\n123USD,39", True, {COST_FLOOR: ["39"]}),
        ("17USD-FOB", True, {STRICT_PRICE: ["17USD"]}),
        ("价格区间 17USD-39USD", True, {STRICT_PRICE: ["17USD", "-39USD"]}),
        ("客户编号,备注\nAB,样例\n型号,售价\nX1,39", False, {UNLISTED_ORG: ["AB"]}),
        ("客户编号,备注\nAB,成本待核\nCD,待核", False, {UNLISTED_ORG: ["AB", "CD"]}),
    ],
)
def test_quote_regression_amount_boundaries(text, strict, expected):
    assert _by_type(text, detect_cn_enterprise(text, strict_all_prices=strict)) == expected


@pytest.mark.parametrize(
    ("text", "strict", "expected"),
    [
        ("采购价：7/出厂价\n8", False, {COST_FLOOR: ["7", "8"]}),
        ("备注,采购价 USD\n8,待核", False, {COST_FLOOR: ["USD\n8"]}),
        ("备注,成本\n8,待核", False, {COST_FLOOR: ["8"]}),
        ("售价：7/报价\n8", True, {STRICT_PRICE: ["7", "8"]}),
        ("¥\n8", True, {STRICT_PRICE: ["¥\n8"]}),
        ("8\r\n元", True, {STRICT_PRICE: ["8\r\n元"]}),
        ("毛利率-\n8\n%", True, {STRICT_PROFIT: ["-\n8\n%"]}),
        ("采购价 7/自定义字段\n8", False, {COST_FLOOR: ["7"]}),
        ("售价 7/对外报价\r\n8", True, {STRICT_PRICE: ["7", "8"]}),
        ("采购价 7/月薪\n8", False, {COST_FLOOR: ["7"], SALARY: ["8"]}),
        ("售价 7/报价\n8/单价\n9", True, {STRICT_PRICE: ["7", "8", "9"]}),
        ("备注,售价\n8,待核", True, {STRICT_PRICE: ["8"]}),
        ("零件型号,采购价 USD\n123456,9", False, {COST_FLOOR: ["9"]}),
        ("产品型号,成本\n123456,9", False, {COST_FLOOR: ["9"]}),
        ("OE号,成本\n12345/TEST,9", False, {COST_FLOOR: ["9"]}),
        ("OE号,成本\n123 456,9", False, {COST_FLOOR: ["9"]}),
        ("项目,成本\n8,待核", False, {COST_FLOOR: ["8"]}),
        ("备注,成本\n8-FOB,待核", False, {COST_FLOOR: ["8"]}),
        ("备注,成本\n8USD-FOB,待核", False, {COST_FLOOR: ["8USD"]}),
        ("OE,成本\nAB-123USD,9", True, {COST_FLOOR: ["9"]}),
        ("OE,备注\nAB-123USD,样例", True, {}),
        ("OE,备注\nX1,样例\n备注,成本\n8,待核", False, {COST_FLOOR: ["8"]}),
        (
            "客户编号,备注\nAB,样例\n备注,采购价 USD\n8,待核",
            False,
            {UNLISTED_ORG: ["AB"], COST_FLOOR: ["USD\n8"]},
        ),
        ("客户编号,备注\nAB,成本\nCD,待核", False, {UNLISTED_ORG: ["AB", "CD"]}),
        (
            "客户编号,备注\nAB,样例\n品种,售价\nX1,9",
            True,
            {UNLISTED_ORG: ["AB"], STRICT_PRICE: ["9"]},
        ),
        (
            "客户编号,备注\nAB,样例\n零件型号,成本\nX1,9",
            False,
            {UNLISTED_ORG: ["AB"], COST_FLOOR: ["9"]},
        ),
        (
            "客户编号,备注\nAB,样例\n物料名称,成本\n样件,9",
            False,
            {UNLISTED_ORG: ["AB"], COST_FLOOR: ["9"]},
        ),
    ],
)
def test_quote_wrapped_values(text, strict, expected):
    assert _by_type(text, detect_cn_enterprise(text, strict_all_prices=strict)) == expected


@pytest.mark.parametrize("heading", ["零件型号,出厂价", "名称,成本（元）", "部件规格,采购价 USD"])
def test_quote_adjacent_headers_with_compound_labels(heading):
    text = f"客户编号,备注\nAB,样例\n{heading}\nX1,9"
    assert _by_type(text, detect_cn_enterprise(text)) == {UNLISTED_ORG: ["AB"], COST_FLOOR: ["9"]}


@pytest.mark.parametrize(
    "text",
    [
        "绩效奖金 8%",
        "奖金 85%",
        "奖金 8.5%",
        "奖金 18,500%",
        "薪资 8 ％",
        "工资 5个百分点",
        "奖金(%)：8",
        "薪资（％）：12",
        "bonus 8%",
        "salary 3.5%",
        "成本 8%",
        "BOM成本 12.5%",
        "采购成本 85%",
        "成本(%)：8",
    ],
)
def test_salary_and_cost_do_not_capture_percentage_ratios(text):
    assert detect_cn_enterprise(text, strict_all_prices=False) == []


def test_salary_still_captures_amounts_beside_percentages():
    text = "月薪调整为 18,500元，年终奖 5万（占总薪资 8%），基本工资 6500，bonus $1,200"
    found = _by_type(text, detect_cn_enterprise(text, strict_all_prices=False))
    assert found[SALARY] == ["18,500元", "5万", "6500", "$1,200"]


@pytest.mark.parametrize("sep", [",", "\t", "|"])
@pytest.mark.parametrize(
    ("heading", "kind"),
    [("物料,成本", COST_FLOOR), ("序号,采购价", COST_FLOOR), ("产品,毛利率", STRICT_PROFIT)],
)
def test_quote_new_schema_with_unrecognized_first_column(sep, heading, kind):
    text = f"客户编号,备注\nAB,样例\n{heading}\nX1,9".replace(",", sep)
    if sep == "|":
        text = "\n".join(f"|{row}|" for row in text.splitlines())
    assert _by_type(text, detect_cn_enterprise(text, strict_all_prices=True)) == {
        UNLISTED_ORG: ["AB"],
        kind: ["9"],
    }


@pytest.mark.parametrize("sep", [",", "\t", "|"])
@pytest.mark.parametrize("model", ["X1", "170015", "17-TEST"])
def test_quote_regression_adjacent_headers_reset_customer_column(sep, model):
    text = f"客户编号,备注\nAB,样例\n型号,成本\n{model},39".replace(",", sep)
    if sep == "|":
        text = "\n".join(f"|{row}|" for row in text.splitlines())
    expected = {UNLISTED_ORG: ["AB"], COST_FLOOR: ["39"]}
    for strict in (False, True):
        assert _by_type(text, detect_cn_enterprise(text, strict_all_prices=strict)) == expected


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

        # Regression: detect_astrlink_batch matches detect_astrlink from a cold window cache
        astrlink_layer._clear_window_cache()
        batch_inputs = [text, "", expanded_text, text]
        batch_spans = astrlink_layer.detect_astrlink_batch(batch_inputs, score_threshold=0.7)
        assert len(batch_spans) == len(batch_inputs)
        assert batch_spans[1] == []
        assert batch_spans[0] == astrlink_layer.detect_astrlink(text, score_threshold=0.7)
        assert batch_spans[2] == tail_spans
        assert batch_spans[3] == batch_spans[0]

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


def test_bank_context_regex_linear_on_repeated_spaces_and_preserves_separators():
    import time

    for sample in [
        "卡号6222021234567890123",
        "卡号   6222021234567890123",
        "卡号 :  6222021234567890123",
        "银行账号：6222 0212 3456 7890 123",
        "Bank Account = 6222-0212-3456-7890",
    ]:
        by_t = _by_type(sample, detect_cn_enterprise(sample))
        assert BANK_ACCOUNT in by_t

    adversarial = "卡号" + (" " * 10000) + "x"
    t0 = time.perf_counter()
    assert detect_cn_enterprise(adversarial) == []
    assert (time.perf_counter() - t0) < 0.1
