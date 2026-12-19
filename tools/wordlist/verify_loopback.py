"""Synthetic loopback self-check for a running local PasteGuard-ZH proxy.

Strictly targets loopback hosts (127.0.0.1 / localhost / [::1]) and sends only
100% fictional test data. Exits non-zero if masking leaks plaintext or health fails.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

SYNTHETIC_SAMPLE = (
    "示例采购单 DEMO-2026-001：供应商 示例精密制造有限公司，"
    "联系人 张演示，电话 13800138000，数量 38 件，"
    "采购底价：38 元，公开售价：56 元，型号 SKU-9001。"
)
MUST_MASK = ("13800138000", "38 元")
PRESERVE_TOKENS = ("SKU-9001", "38 件")


def validate_loopback_url(base_url: str) -> str:
    parsed = urlsplit(base_url.strip())
    if (
        parsed.scheme not in ("http", "https")
        or parsed.username
        or parsed.password
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Proxy URL must be a plain loopback http(s) origin.")
    host = parsed.hostname or ""
    if host != "localhost":
        try:
            addr = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError("Refusing to send probe traffic to a non-loopback host.") from exc
        if not addr.is_loopback:
            raise ValueError("Refusing to send probe traffic to a non-loopback host.")
    return f"{parsed.scheme}://{parsed.netloc}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _http_json(url: str, *, method: str = "GET", payload: dict[str, Any] | None = None, headers: dict[str, str] | None = None, timeout: float = 15.0) -> tuple[int, Any]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    req_headers = dict(headers or {})
    if data is not None:
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            body = {"raw_status": err.code}
        return err.code, body


def run_probe(base_url: str, *, check_strict: bool = True, check_count_tokens: bool = True) -> dict[str, Any]:
    origin = validate_loopback_url(base_url)
    checks: list[dict[str, Any]] = []

    h_status, h_body = _http_json(f"{origin}/health")
    health_ok = h_status == 200 and isinstance(h_body, dict) and h_body.get("status") == "healthy"
    checks.append({"check": "health", "ok": health_ok, "status": h_status})

    p_status, p_body = _http_json(f"{origin}/api/policy")
    policy_ok = p_status == 200 and isinstance(p_body, dict) and "strict_all_prices" in p_body
    checks.append({"check": "policy", "ok": policy_ok, "status": p_status})

    m1_status, m1 = _http_json(f"{origin}/api/mask", method="POST", payload={"text": SYNTHETIC_SAMPLE})
    m2_status, m2 = _http_json(f"{origin}/api/mask", method="POST", payload={"text": SYNTHETIC_SAMPLE})
    masked1 = m1.get("masked", "") if isinstance(m1, dict) else ""
    masked2 = m2.get("masked", "") if isinstance(m2, dict) else ""
    leaked = [tok for tok in MUST_MASK if tok in masked1]
    dropped = [tok for tok in PRESERVE_TOKENS if tok not in masked1]
    ctx1 = m1.get("context", {}) if isinstance(m1, dict) else {}
    mask_ok = (
        m1_status == 200
        and m2_status == 200
        and isinstance(masked1, str)
        and bool(masked1)
        and not leaked
        and not dropped
        and isinstance(ctx1, dict)
        and len(ctx1) > 0
    )
    checks.append({
        "check": "mask_balanced_synthetic",
        "ok": mask_ok,
        "status": m1_status,
        "leaked_count": len(leaked),
        "dropped_preserve_count": len(dropped),
        "placeholders_equal_across_calls": masked1 == masked2,
        "entity_count": len(ctx1) if isinstance(ctx1, dict) else 0,
    })

    if check_strict:
        s_status, s_body = _http_json(
            f"{origin}/api/mask",
            method="POST",
            payload={"text": SYNTHETIC_SAMPLE},
            headers={"X-PasteGuard-Strict-Prices": "1"},
        )
        s_masked = s_body.get("masked", "") if isinstance(s_body, dict) else ""
        strict_ok = s_status == 200 and "56 元" not in s_masked and "38 元" not in s_masked
        checks.append({"check": "mask_strict_escalation", "ok": strict_ok, "status": s_status})

    if check_count_tokens:
        ct_status, _ = _http_json(
            f"{origin}/anthropic/v1/messages/count_tokens",
            method="POST",
            payload={},
        )
        checks.append({"check": "count_tokens_protected_400", "ok": ct_status == 400, "status": ct_status})

    all_ok = all(item["ok"] for item in checks)
    return {"ok": all_ok, "origin": origin, "checks": checks}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a synthetic loopback privacy check against local PasteGuard-ZH.")
    parser.add_argument("--base-url", default="http://127.0.0.1:3100")
    parser.add_argument("--skip-strict", action="store_true")
    parser.add_argument("--skip-count-tokens", action="store_true")
    args = parser.parse_args(argv)
    report = run_probe(
        args.base_url,
        check_strict=not args.skip_strict,
        check_count_tokens=not args.skip_count_tokens,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
