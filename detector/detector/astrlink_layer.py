"""AstrLink Guard ONNX semantic backend (Chinese + English, 35MB int8, Apache-2.0).

Uses `QuantumNous/astrlink-guard` (Multilingual-MiniLM-L12-H384 int8 ONNX),
providing ~6-15ms CPU inference with zero PyTorch dependency and strong
Chinese/English person, address, phone, email, payment card, and secret recall.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import urllib.request
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from .entities import (
    COMMON_SECRET,
    CREDIT_CARD,
    EMAIL_ADDRESS,
    IP_ADDRESS,
    LOCATION,
    PERSON,
    PHONE_NUMBER,
    Span,
    overlaps,
)

DEFAULT_MODEL = "QuantumNous/astrlink-guard"
PINNED_REVISION = "7216b6a3b897ef903d4b1ba367ae6fb95b0fa5e4"
MODEL_INFERENCE_CACHE_SIZE = 4096

# Pinned file manifest with SHA-256 verification (matches QuantumNous/astrlink-guard v0.1.3)
PINNED_FILES: tuple[tuple[str, str, str], ...] = (
    (
        "int8/model_int8.onnx",
        "model_int8.onnx",
        "0a070d3113615e33ba3b84d6bd486f663a377c04c4b056e7381732179f51832a",
    ),
    (
        "int8/model_int8.onnx_data",
        "model_int8.onnx_data",
        "0ba34216ceead01e0ae2dfd8e46d52b67e7aee80b04f722d9b758613a91c0067",
    ),
    (
        "int8/tokenizer.json",
        "tokenizer.json",
        "0cf3b235ef125658015a6c8026a5fe6f28088bf825101a990ec18a10200feef4",
    ),
    (
        "config.json",
        "config.json",
        "2c20003590d642e273c03c4c7c82d9849fa75f64bf29a71ec0a0c9a20ba4a150",
    ),
)

# Map AstrLink Guard BIO entity classes to PasteGuard canonical entity types.
# Deliberately skip noisy generic `url`, `private_date`, and bare `account`
# (deterministic rules handle bank accounts & structured IDs accurately).
_LABEL_MAP: dict[str, str] = {
    "private_person": PERSON,
    "private_address": LOCATION,
    "phone": PHONE_NUMBER,
    "email": EMAIL_ADDRESS,
    "payment_card": CREDIT_CARD,
    "ip_address": IP_ADDRESS,
    "common_secret": COMMON_SECRET,
}

_PER_TYPE_FLOOR: dict[str, float] = {
    PERSON: 0.72,
    LOCATION: 0.75,
    PHONE_NUMBER: 0.80,
    EMAIL_ADDRESS: 0.80,
    CREDIT_CARD: 0.85,
    IP_ADDRESS: 0.85,
    COMMON_SECRET: 0.88,
}

# Common Chinese/English business & prose words that should never be flagged as PERSON.
CN_NON_PERSON_WORDS = frozenset(
    {
        "毛利",
        "毛利率",
        "毛重",
        "毛坯",
        "成本",
        "车间",
        "白名单",
        "黑名单",
        "金额",
        "金融",
        "方案",
        "方法",
        "方式",
        "方向",
        "文件",
        "文本",
        "文档",
        "文字",
        "文章",
        "文案",
        "程序",
        "程度",
        "管理",
        "项目",
        "产品",
        "客户",
        "供应商",
        "本公司",
        "单位",
        "单元",
        "安全",
        "安装",
        "安排",
        "时间",
        "时候",
        "周期",
        "周末",
        "周一",
        "周二",
        "周三",
        "周四",
        "周五",
        "周六",
        "周日",
        "高度",
        "高效",
        "高级",
        "高速",
        "王国",
        "王者",
        "黄河",
        "黄色",
        "白色",
        "蓝色",
        "红色",
        "黑色",
        "马上",
        "叶子",
        "石头",
        "江湖",
        "余额",
        "钱包",
        "雷达",
        "常量",
        "常用",
        "常见",
        "向量",
        "全部",
        "全局",
        "全面",
        "明天",
        "明确",
        "明白",
        "任何",
        "任务",
        "任意",
        "简单",
        "简介",
        "范围",
        "许多",
        "许可",
        "包括",
        "包含",
        "关于",
        "关系",
        "关闭",
        "连接",
        "成功",
        "成为",
        "应用",
        "应该",
        "司机",
        "车辆",
        "路径",
        "路由",
        "师傅",
        "老师",
        "老板",
        "小时",
        "小心",
        "小组",
        "关键",
        "关注",
        "关联",
        "成员",
        "成果",
        "成绩",
        "解决",
        "解析",
        "解释",
        "查询",
        "查看",
        "查找",
        "包装",
        "包名",
        "时区",
        "时长",
        "季度",
        "严格",
        "严重",
        "常规",
        "常数",
        "付费",
        "付款",
        "商品",
        "商店",
        "商业",
        "申请",
        "费用",
        "管道",
        "你好",
        "您好",
        "谢谢",
        "收到",
        "确认",
        "测试",
        "报告",
        "报价",
        "底价",
        "进价",
        "单价",
        "售价",
        "薪资",
        "工资",
        "奖金",
        "账号",
        "税号",
        "地址",
        "厂址",
        "电话",
        "手机",
        "邮箱",
        "密码",
        "密钥",
        "合同",
        "订单",
        "库存",
        "图纸",
        "零件",
        "车型",
    }
)

_COMMON_EN_PROSE_WORDS = frozenset(
    {
        "hi",
        "hello",
        "hey",
        "yes",
        "no",
        "ok",
        "okay",
        "thanks",
        "thank",
        "please",
        "generated",
        "required",
        "optional",
        "enabled",
        "disabled",
        "password",
        "secret",
        "token",
        "default",
        "example",
        "placeholder",
        "unknown",
        "redacted",
        "masked",
        "true",
        "false",
        "null",
        "none",
        "string",
        "number",
        "boolean",
        "object",
        "array",
    }
)

_state_lock = threading.Lock()
_cache_lock = threading.Lock()
_window_cache: OrderedDict[tuple[int, ...], tuple[tuple[int, float], ...]] = OrderedDict()
_window_pool: ThreadPoolExecutor | None = None
_session: ort.InferenceSession | None = None
_tokenizer: Tokenizer | None = None
_id2label: dict[int, str] = {}
_input_names: set[str] = set()
_loaded_dir: str | None = None
_special_cls_id: int = 0
_special_sep_id: int = 2
MAX_WINDOW_BODY_TOKENS = 508
# 64-token overlap (~150+ chars) covers every entity boundary while cutting ~14% redundant windows.
WINDOW_TOKEN_STRIDE = 444


def default_cache_dir() -> Path:
    env_dir = (os.environ.get("ASTRLINK_CACHE_DIR") or "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / ".cache" / "pasteguard-zh" / "astrlink-guard"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _verify_pinned_dir(directory: Path) -> None:
    """Verify every pinned model file exists and matches its SHA-256 digest."""
    for _, local_name, expected_sha in PINNED_FILES:
        file_path = directory / local_name
        if not file_path.is_file():
            raise ValueError(
                f"Incomplete AstrLink Guard directory {directory}: missing {local_name}"
            )
        actual = _sha256_file(file_path)
        if actual != expected_sha:
            raise RuntimeError(
                f"SHA-256 mismatch for {file_path}: expected {expected_sha}, got {actual}"
            )


def ensure_model_files(model: str) -> Path:
    """Resolve a local AstrLink Guard directory or download pinned ONNX files to cache."""
    candidate = Path(model).expanduser()
    if candidate.is_dir():
        _verify_pinned_dir(candidate)
        return candidate.resolve()

    if model != DEFAULT_MODEL:
        raise ValueError(
            f"Unsupported AstrLink Guard model {model!r}; "
            f"expected {DEFAULT_MODEL!r} or a local directory"
        )

    cache_dir = default_cache_dir()
    cache_dir.mkdir(parents=True, exist_ok=True)
    hf_base = os.environ.get("HF_ENDPOINT", "https://huggingface.co").rstrip("/")
    base_url = f"{hf_base}/{DEFAULT_MODEL}/resolve/{PINNED_REVISION}"

    for remote_rel, local_name, expected_sha in PINNED_FILES:
        dest = cache_dir / local_name
        if dest.is_file() and dest.stat().st_size > 0 and _sha256_file(dest) == expected_sha:
            continue
        tmp = cache_dir / f".{local_name}.part"
        url = f"{base_url}/{remote_rel}"
        req = urllib.request.Request(url, headers={"User-Agent": "pasteguard-zh/1.0"})
        with urllib.request.urlopen(req, timeout=120) as resp, tmp.open("wb") as out:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                out.write(chunk)
        actual = _sha256_file(tmp)
        if actual != expected_sha:
            tmp.unlink(missing_ok=True)
            raise RuntimeError(
                f"SHA-256 mismatch for {local_name}: expected {expected_sha}, got {actual}"
            )
        tmp.replace(dest)

    return cache_dir.resolve()


def load_model(model: str = DEFAULT_MODEL) -> None:
    global _session, _tokenizer, _id2label, _input_names, _loaded_dir
    global _special_cls_id, _special_sep_id
    with _state_lock:
        model_dir = ensure_model_files(model)
        if _session is not None and _loaded_dir == str(model_dir):
            return
        cfg = json.loads((model_dir / "config.json").read_text(encoding="utf-8"))
        id2label = {int(k): str(v) for k, v in (cfg.get("id2label") or {}).items()}
        tokenizer = Tokenizer.from_file(str(model_dir / "tokenizer.json"))
        # Disable built-in truncation so token-level sliding windows never drop trailing text.
        tokenizer.no_truncation()
        empty_special = tokenizer.encode("", add_special_tokens=True).ids
        cls_id = int(empty_special[0]) if len(empty_special) >= 1 else 0
        sep_id = int(empty_special[-1]) if len(empty_special) >= 2 else 2

        opts = ort.SessionOptions()
        cpu_count = os.cpu_count() or 2
        # Keep 2 intra-op threads for crisp single-window latency while leaving
        # cores free for parallel multi-window and batch execution.
        opts.intra_op_num_threads = max(1, min(2, cpu_count))
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        session = ort.InferenceSession(
            str(model_dir / "model_int8.onnx"),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        _session = session
        _tokenizer = tokenizer
        _id2label = id2label
        _input_names = {inp.name for inp in session.get_inputs()}
        _special_cls_id = cls_id
        _special_sep_id = sep_id
        _loaded_dir = str(model_dir)
        _clear_window_cache()


def _is_valid_entity_text(entity_type: str, raw: str) -> bool:
    clean = raw.strip()
    if not clean:
        return False
    low = clean.lower()
    if entity_type == PERSON:
        if len(clean) < 2:
            return False
        if clean in CN_NON_PERSON_WORDS or low in _COMMON_EN_PROSE_WORDS:
            return False
        if any(clean.startswith(w) and len(clean) == len(w) for w in CN_NON_PERSON_WORDS):
            return False
        if any(ch in clean for ch in ("/", "\\", "{", "}", "[", "]", "=", ":", "@", "`")):
            return False
        # Pure digits/symbols are never a person name
        if not any(ch.isalpha() for ch in clean):
            return False
    elif entity_type == LOCATION:
        if len(clean) < 4:
            return False
        if any(ch in clean for ch in ("{", "}", "[", "]", "`")):
            return False
    elif entity_type == COMMON_SECRET:
        if len(clean) < 8 or low in _COMMON_EN_PROSE_WORDS:
            return False
        # Must look like a secret/token (not plain lowercase words or CJK prose)
        if clean.isalpha() and clean.islower():
            return False
        if any("\u4e00" <= ch <= "\u9fff" for ch in clean):
            return False
    return True


def _token_windows(
    total_tokens: int,
    max_body_tokens: int = MAX_WINDOW_BODY_TOKENS,
    stride: int = WINDOW_TOKEN_STRIDE,
) -> list[tuple[int, int]]:
    """Produce overlapping token index ranges that cover all tokens without silent truncation."""
    if total_tokens <= 0:
        return []
    if total_tokens <= max_body_tokens:
        return [(0, total_tokens)]
    step = max(1, min(stride, max_body_tokens))
    out: list[tuple[int, int]] = []
    pos = 0
    while pos < total_tokens:
        end = min(total_tokens, pos + max_body_tokens)
        out.append((pos, end))
        if end >= total_tokens:
            break
        pos += step
    return out


def _clear_window_cache() -> None:
    with _cache_lock:
        _window_cache.clear()


def _get_window_pool() -> ThreadPoolExecutor:
    global _window_pool
    if _window_pool is not None:
        return _window_pool
    with _state_lock:
        if _window_pool is None:
            cpu_count = os.cpu_count() or 2
            max_workers = max(1, min(6, max(2, cpu_count // 2)))
            _window_pool = ThreadPoolExecutor(
                max_workers=max_workers, thread_name_prefix="astrlink-onnx"
            )
    return _window_pool


def _read_cached_window(body_ids: tuple[int, ...]) -> tuple[tuple[int, float], ...] | None:
    with _cache_lock:
        cached = _window_cache.get(body_ids)
        if cached is not None:
            _window_cache.move_to_end(body_ids)
        return cached


def _write_cached_window(body_ids: tuple[int, ...], preds: tuple[tuple[int, float], ...]) -> None:
    with _cache_lock:
        _window_cache[body_ids] = preds
        _window_cache.move_to_end(body_ids)
        while len(_window_cache) > MODEL_INFERENCE_CACHE_SIZE:
            _window_cache.popitem(last=False)


def _run_token_window_uncached(body_ids: tuple[int, ...]) -> tuple[tuple[int, float], ...]:
    """Run ONNX inference for a <=510-token window and return (pred_id, score) per body token."""
    if _session is None or not body_ids:
        return ()
    ids = [_special_cls_id, *body_ids, _special_sep_id]
    n = len(ids)
    feed: dict[str, Any] = {
        "input_ids": np.array([ids], dtype=np.int64),
        "attention_mask": np.ones((1, n), dtype=np.int64),
    }
    if "token_type_ids" in _input_names:
        feed["token_type_ids"] = np.zeros((1, n), dtype=np.int64)

    logits = np.asarray(_session.run(None, feed)[0])[0]
    shifted = logits - logits.max(axis=-1, keepdims=True)
    exp = np.exp(shifted)
    probs = exp / exp.sum(axis=-1, keepdims=True)
    preds = probs.argmax(axis=-1)
    # Strip [CLS] at index 0 and [SEP] at index -1
    return tuple((int(preds[i]), float(probs[i, int(preds[i])])) for i in range(1, n - 1))


def _infer_token_window(body_ids: tuple[int, ...]) -> tuple[tuple[int, float], ...]:
    """Cached single-window inference helper."""
    if not body_ids:
        return ()
    cached = _read_cached_window(body_ids)
    if cached is not None:
        return cached
    preds = _run_token_window_uncached(body_ids)
    _write_cached_window(body_ids, preds)
    return preds


def _infer_windows_batch(
    windows: list[tuple[int, ...]],
) -> dict[tuple[int, ...], tuple[tuple[int, float], ...]]:
    """Resolve many token windows using cache + flat parallel ONNX execution (zero nesting)."""
    resolved: dict[tuple[int, ...], tuple[tuple[int, float], ...]] = {}
    misses: list[tuple[int, ...]] = []
    seen_misses: set[tuple[int, ...]] = set()

    for body_ids in windows:
        if not body_ids or body_ids in resolved:
            continue
        cached = _read_cached_window(body_ids)
        if cached is not None:
            resolved[body_ids] = cached
        elif body_ids not in seen_misses:
            seen_misses.add(body_ids)
            misses.append(body_ids)

    if len(misses) == 1:
        body_ids = misses[0]
        preds = _run_token_window_uncached(body_ids)
        _write_cached_window(body_ids, preds)
        resolved[body_ids] = preds
    elif len(misses) > 1:
        pool = _get_window_pool()
        batch_preds = pool.map(_run_token_window_uncached, misses)
        for body_ids, preds in zip(misses, batch_preds, strict=True):
            _write_cached_window(body_ids, preds)
            resolved[body_ids] = preds

    return resolved


def _decode_window_spans(
    text: str,
    window_preds: tuple[tuple[int, float], ...],
    window_offsets: list[tuple[int, int]],
) -> list[Span]:
    raw_spans: list[Span] = []
    cur_label: str | None = None
    cur_start = 0
    cur_end = 0
    cur_scores: list[float] = []

    def _flush() -> None:
        nonlocal cur_label, cur_start, cur_end, cur_scores
        if cur_label is None:
            return
        mapped = _LABEL_MAP.get(cur_label)
        if mapped is not None and cur_end > cur_start:
            s, e = cur_start, cur_end
            while s < e and text[s] in " \t\r\n，。、；：\"'()（）[]【】":
                s += 1
            while e > s and text[e - 1] in " \t\r\n，。、；：\"'()（）[]【】":
                e -= 1
            if e > s:
                avg_score = sum(cur_scores) / len(cur_scores)
                if _is_valid_entity_text(mapped, text[s:e]):
                    raw_spans.append(Span(mapped, s, e, float(avg_score)))
        cur_label = None
        cur_start = 0
        cur_end = 0
        cur_scores = []

    for (pred_id, sc), (st, ed) in zip(window_preds, window_offsets, strict=False):
        if st == ed:
            _flush()
            continue
        lab = _id2label.get(pred_id, "O")
        if lab.startswith("B-"):
            _flush()
            cur_label = lab[2:]
            cur_start = int(st)
            cur_end = int(ed)
            cur_scores = [sc]
        elif lab.startswith("I-") and cur_label == lab[2:] and int(st) <= cur_end + 1:
            cur_end = max(cur_end, int(ed))
            cur_scores.append(sc)
        else:
            _flush()
    _flush()
    return raw_spans


def _collect_spans_for_encoding(
    text: str,
    all_ids: list[int],
    all_offsets: list[tuple[int, int]],
    resolved: dict[tuple[int, ...], tuple[tuple[int, float], ...]],
    score_threshold: float,
) -> list[Span]:
    collected: list[Span] = []
    for win_start, win_end in _token_windows(len(all_ids)):
        body_ids = tuple(all_ids[win_start:win_end])
        win_offsets = all_offsets[win_start:win_end]
        win_preds = resolved.get(body_ids, ())
        for sp in _decode_window_spans(text, win_preds, win_offsets):
            floor = max(_PER_TYPE_FLOOR.get(sp.entity_type, 0.72), score_threshold)
            if sp.score < floor:
                continue
            collected.append(sp)

    # Longer span first, then higher score
    collected.sort(key=lambda s: (-s.length, -s.score, s.start))
    accepted: list[Span] = []
    for sp in collected:
        if any(overlaps(sp, prev) for prev in accepted):
            continue
        accepted.append(sp)
    accepted.sort(key=lambda s: (s.start, s.end))
    return accepted


def detect_astrlink(text: str, score_threshold: float = 0.0) -> list[Span]:
    """Run AstrLink Guard across overlapping token windows preserving exact char offsets."""
    if not text or not text.strip():
        return []
    if _session is None or _tokenizer is None:
        load_model()
    if _session is None or _tokenizer is None:
        return []

    enc = _tokenizer.encode(text, add_special_tokens=False)
    all_ids = enc.ids
    all_offsets = enc.offsets
    if not all_ids:
        return []

    windows = [tuple(all_ids[ws:we]) for ws, we in _token_windows(len(all_ids))]
    resolved = _infer_windows_batch(windows)
    return _collect_spans_for_encoding(text, all_ids, all_offsets, resolved, score_threshold)


def detect_astrlink_batch(texts: list[str], score_threshold: float = 0.0) -> list[list[Span]]:
    """Run AstrLink Guard across a batch of texts using Rust batch tokenization + parallel ONNX."""
    if not texts:
        return []
    if _session is None or _tokenizer is None:
        load_model()
    if _session is None or _tokenizer is None:
        return [[] for _ in texts]

    non_empty_indices: list[int] = []
    non_empty_texts: list[str] = []
    for idx, text in enumerate(texts):
        if text and text.strip():
            non_empty_indices.append(idx)
            non_empty_texts.append(text)

    if not non_empty_texts:
        return [[] for _ in texts]

    encodings = _tokenizer.encode_batch(non_empty_texts, add_special_tokens=False)
    all_windows: list[tuple[int, ...]] = []
    for enc in encodings:
        if enc.ids:
            for ws, we in _token_windows(len(enc.ids)):
                all_windows.append(tuple(enc.ids[ws:we]))

    resolved = _infer_windows_batch(all_windows)
    results: list[list[Span]] = [[] for _ in texts]
    for idx, text, enc in zip(non_empty_indices, non_empty_texts, encodings, strict=True):
        if enc.ids:
            results[idx] = _collect_spans_for_encoding(
                text, enc.ids, enc.offsets, resolved, score_threshold
            )
    return results
