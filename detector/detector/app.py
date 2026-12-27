from __future__ import annotations

import logging
import os
import re
from bisect import bisect_left
from contextlib import asynccontextmanager

from fastapi import FastAPI
from pydantic import BaseModel, Field

from .deterministic import detect_deterministic
from .entities import STRICT_PRICE, STRICT_PROFIT, Span
from .merge import merge
from .semantic_backend import (
    backend_info,
    detect_semantic,
    detect_semantic_batch,
    load_semantic_backend,
)

_DEFAULT_DETECT_SEMANTIC = detect_semantic

MAX_BATCH_TEXTS = 128
_QUIET_SUCCESS_PATHS = frozenset({"/health", "/analyze", "/analyze/batch"})
_ACCESS_LOG_ENABLED_VALUES = frozenset({"1", "true", "yes", "on", "all"})
_ACCESS_MSG_RE = re.compile(r'"[A-Z]+\s+([^\s?"]+)(?:\?[^"]*)?\s+HTTP/[^"]+"\s+(\d{3})\b')


def _is_access_log_verbose() -> bool:
    return os.environ.get("DETECTOR_ACCESS_LOG", "").strip().lower() in _ACCESS_LOG_ENABLED_VALUES


class _QuietSuccessAccessLogFilter(logging.Filter):
    """Suppress high-volume 200 OK access log lines for hot detector endpoints.

    Non-200 responses and unexpected paths are always kept so errors remain visible.
    Set DETECTOR_ACCESS_LOG=1 to restore full uvicorn access logging.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        if _is_access_log_verbose():
            return True

        path: str | None = None
        status_code: int | None = None
        args = record.args
        if isinstance(args, tuple) and len(args) >= 5:
            raw_path = args[2]
            raw_status = args[4]
            if isinstance(raw_path, str):
                path = raw_path.split("?", 1)[0]
            if isinstance(raw_status, int):
                status_code = raw_status
            elif isinstance(raw_status, str) and raw_status.isdigit():
                status_code = int(raw_status)
        else:
            match = _ACCESS_MSG_RE.search(record.getMessage())
            if match:
                path = match.group(1)
                status_code = int(match.group(2))

        return not (status_code == 200 and path in _QUIET_SUCCESS_PATHS)


def _install_access_log_filter() -> None:
    access_logger = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, _QuietSuccessAccessLogFilter) for f in access_logger.filters):
        access_logger.addFilter(_QuietSuccessAccessLogFilter())


def _utf16_mapper(text: str):
    """Return a function mapping a Python codepoint offset to a UTF-16 code-unit
    offset. PasteGuard runs in JS and slices the returned offsets as UTF-16
    (`text.slice`), so an astral-plane character (emoji, rare CJK > U+FFFF)
    before a span would otherwise misalign the mask. Identity for all-BMP text.
    """
    astral = [i for i, c in enumerate(text) if ord(c) > 0xFFFF]
    if not astral:
        return lambda pos: pos
    return lambda pos: pos + bisect_left(astral, pos)


class AnalyzeRequest(BaseModel):
    text: str
    phone_regions: list[str] | None = None
    entities: list[str] | None = None
    score_threshold: float = 0.0
    strict_all_prices: bool = False


class AnalyzeBatchRequest(BaseModel):
    texts: list[str] = Field(max_length=MAX_BATCH_TEXTS)
    phone_regions: list[str] | None = None
    entities: list[str] | None = None
    score_threshold: float = 0.0
    strict_all_prices: bool = False


class Entity(BaseModel):
    entity_type: str
    start: int
    end: int
    score: float


def _resolve_effective_entities(
    entities: list[str] | None,
    strict_all_prices: bool,
) -> list[str] | None:
    effective_entities = list(entities) if entities else None
    if effective_entities is not None and strict_all_prices:
        for extra in (STRICT_PRICE, STRICT_PROFIT):
            if extra not in effective_entities:
                effective_entities.append(extra)
    return effective_entities


def _format_merged_entities(
    text: str,
    deterministic: list[Span],
    semantic: list[Span],
    effective_entities: list[str] | None,
) -> list[Entity]:
    spans = merge(deterministic, semantic, effective_entities, 0.0)
    to_u16 = _utf16_mapper(text)
    return [
        Entity(
            entity_type=s.entity_type,
            start=to_u16(s.start),
            end=to_u16(s.end),
            score=round(s.score, 4),
        )
        for s in spans
    ]


def _analyze_single_text(
    text: str,
    phone_regions: list[str] | None,
    effective_entities: list[str] | None,
    score_threshold: float,
    strict_all_prices: bool,
) -> list[Entity]:
    if not text:
        return []
    deterministic = detect_deterministic(
        text,
        phone_regions,
        effective_entities,
        strict_all_prices=strict_all_prices,
    )
    semantic = detect_semantic(text, score_threshold)
    return _format_merged_entities(text, deterministic, semantic, effective_entities)


@asynccontextmanager
async def lifespan(_: FastAPI):
    _install_access_log_filter()
    # Load the selected backend before serving so /health == ready
    # (PasteGuard polls it).
    load_semantic_backend()
    yield


app = FastAPI(title="PasteGuard Detector", version="0.1.0", lifespan=lifespan)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", **backend_info()}


@app.post("/analyze", response_model=list[Entity])
def analyze(req: AnalyzeRequest) -> list[Entity]:
    effective_entities = _resolve_effective_entities(req.entities, req.strict_all_prices)
    return _analyze_single_text(
        req.text,
        req.phone_regions,
        effective_entities,
        req.score_threshold,
        req.strict_all_prices,
    )


@app.post("/analyze/batch", response_model=list[list[Entity]])
def analyze_batch(req: AnalyzeBatchRequest) -> list[list[Entity]]:
    if not req.texts:
        return []
    effective_entities = _resolve_effective_entities(req.entities, req.strict_all_prices)
    unique_texts: list[str] = []
    seen: set[str] = set()
    for text in req.texts:
        if text and text not in seen:
            seen.add(text)
            unique_texts.append(text)

    memo: dict[str, list[Entity]] = {"": []}
    if unique_texts:
        semantic_batch = (
            detect_semantic_batch(unique_texts, req.score_threshold)
            if detect_semantic is _DEFAULT_DETECT_SEMANTIC
            else [detect_semantic(text, req.score_threshold) for text in unique_texts]
        )
        for text, semantic in zip(unique_texts, semantic_batch, strict=True):
            deterministic = detect_deterministic(
                text,
                req.phone_regions,
                effective_entities,
                strict_all_prices=req.strict_all_prices,
            )
            memo[text] = _format_merged_entities(text, deterministic, semantic, effective_entities)

    return [list(memo[text]) for text in req.texts]
