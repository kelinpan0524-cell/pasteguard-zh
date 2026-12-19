"""Compile external private wordlist JSON files into PasteGuard-ZH config.yaml.

Keeps real customer/supplier/org lists completely outside git repositories.
Only prints category counts; never echoes raw terms.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ALL_SCAN_ROLES = ["user", "tool", "function", "mcp", "assistant", "system", "developer"]
DEFAULT_GENERIC_ALLOWLIST: list[dict[str, Any]] = [
    {"pattern": r"SKU-[A-Za-z0-9_-]{3,}", "regex": True},
    {"pattern": r"\bPART-[A-Za-z0-9_-]{3,}\b", "regex": True},
]
DEFAULT_PII_ENTITIES = [
    "PERSON", "LOCATION", "EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IBAN_CODE",
    "IP_ADDRESS", "VAT_CODE", "CN_RESIDENT_ID", "CN_USCC", "BANK_ACCOUNT", "COST_FLOOR",
    "SALARY", "COMMON_SECRET", "UNLISTED_ORG", "STORE_NAME", "CN_LANDLINE", "CN_ADDRESS",
]
LIST_KEYS = ("extra_orgs", "extra_customers", "extra_suppliers", "extra_stores", "extra_people", "keep")
_REGEX_META_RE = re.compile(r"([.^$*+?{}\[\]\\|()\-])")
_BARE_YAML_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_YAML_RESERVED_KEYS = frozenset(
    {"true", "false", "yes", "no", "on", "off", "y", "n", "null", "none", "~", ".inf", "-.inf", "+.inf", ".nan"}
)


def load_wordlist_json(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Wordlist JSON root must be an object.")
    return data


def _extract_keep_regex_list(wordlist: dict[str, Any]) -> list[str]:
    """Validate keep_regex strictly as list[str] to prevent single-string splitting."""
    raw = wordlist.get("keep_regex")
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("Field 'keep_regex' must be a list of strings, not a single string.")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ValueError("Every entry in 'keep_regex' must be a string.")
        pat = item.strip()
        if pat:
            out.append(pat)
    return out


def merge_wordlists(*wordlists: dict[str, Any]) -> dict[str, Any]:
    """Deduplicate and merge a primary wordlist with incremental private wordlists."""
    merged: dict[str, Any] = {k: [] for k in (*LIST_KEYS, "keep_regex")}
    seen_lists: dict[str, set[str]] = {k: set() for k in (*LIST_KEYS, "keep_regex")}
    merged_aliases: dict[str, list[str]] = {}
    seen_aliases: dict[str, set[str]] = {}

    for wl in wordlists:
        if not isinstance(wl, dict):
            continue
        for key in LIST_KEYS:
            for raw in wl.get(key) or []:
                if not isinstance(raw, str):
                    continue
                val = raw.strip()
                if val and val not in seen_lists[key]:
                    seen_lists[key].add(val)
                    merged[key].append(val)
        for pat in _extract_keep_regex_list(wl):
            if pat not in seen_lists["keep_regex"]:
                seen_lists["keep_regex"].add(pat)
                merged["keep_regex"].append(pat)
        raw_aliases = wl.get("aliases") or {}
        if isinstance(raw_aliases, dict):
            for can_raw, alias_list in raw_aliases.items():
                if not isinstance(can_raw, str):
                    continue
                can = can_raw.strip()
                if not can:
                    continue
                bucket = merged_aliases.setdefault(can, [])
                seen_b = seen_aliases.setdefault(can, set())
                if isinstance(alias_list, list):
                    for a_raw in alias_list:
                        if not isinstance(a_raw, str):
                            continue
                        alias = a_raw.strip()
                        if alias and alias not in seen_b:
                            seen_b.add(alias)
                            bucket.append(alias)
    merged["aliases"] = merged_aliases
    return merged


def _add_term(entries: dict[str, str], raw_term: Any, entity_type: str) -> None:
    if not isinstance(raw_term, str):
        return
    term = raw_term.strip()
    if len(term) >= 2 and term not in entries:
        entries[term] = entity_type


def format_denylist_pattern(raw_term: str) -> tuple[str, bool]:
    """Wrap ASCII terms with alphanumeric word boundaries to avoid substring collisions."""
    term = (raw_term or "").strip()
    if term and term.isascii() and (term[0].isalnum() or term[-1].isalnum()):
        escaped = _REGEX_META_RE.sub(r"\\\1", term)
        prefix = r"(?<![A-Za-z0-9])" if term[0].isalnum() else ""
        suffix = r"(?![A-Za-z0-9])" if term[-1].isalnum() else ""
        return f"{prefix}{escaped}{suffix}", True
    return term, False


def _smart_case_insensitive(raw_term: str) -> bool | None:
    """Case-insensitive for ASCII terms len >= 5; case-sensitive for 2-4 char codes."""
    term = (raw_term or "").strip()
    if not term or not term.isascii():
        return None
    return len(term) >= 5


def _is_runtime_ci(raw_term: str) -> bool:
    return format_denylist_pattern(raw_term)[1] and bool(_smart_case_insensitive(raw_term))


def extract_denylist_terms(wordlist: dict[str, Any]) -> list[tuple[str, str]]:
    terms: dict[str, str] = {}
    sets = {
        key: {t.strip() for t in (wordlist.get(key) or []) if isinstance(t, str) and t.strip()}
        for key in ("extra_orgs", "extra_customers", "extra_suppliers", "extra_stores")
    }
    mapping = (
        ("extra_orgs", "ORG_NAME"),
        ("extra_customers", "CUSTOMER_NAME"),
        ("extra_suppliers", "SUPPLIER_NAME"),
        ("extra_stores", "STORE_NAME"),
        ("extra_people", "PERSON_NAME"),
    )
    for key, etype in mapping:
        for t in wordlist.get(key) or []:
            _add_term(terms, t, etype)

    aliases = wordlist.get("aliases") or {}
    if isinstance(aliases, dict):
        for canonical, alias_list in aliases.items():
            if not isinstance(canonical, str):
                continue
            can = canonical.strip()
            if can in sets["extra_orgs"]:
                etype = "ORG_NAME"
            elif can in sets["extra_suppliers"]:
                etype = "SUPPLIER_NAME"
            elif can in sets["extra_stores"]:
                etype = "STORE_NAME"
            elif can in sets["extra_customers"]:
                etype = "CUSTOMER_NAME"
            else:
                etype = "ORG_NAME"
            _add_term(terms, can, etype)
            if isinstance(alias_list, list):
                for alias in alias_list:
                    _add_term(terms, alias, etype)

    keep_exact = {t.strip() for t in (wordlist.get("keep") or []) if isinstance(t, str) and t.strip()}
    keep_lower_ci = {t.lower() for t in keep_exact if _is_runtime_ci(t)}

    def _is_kept(term: str) -> bool:
        return term in keep_exact or (_is_runtime_ci(term) and term.lower() in keep_lower_ci)

    return sorted(
        ((term, etype) for term, etype in terms.items() if not _is_kept(term)),
        key=lambda kv: (-len(kv[0]), kv[0]),
    )


def build_denylist_entries(wordlist: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for raw_pat, etype in extract_denylist_terms(wordlist):
        pat, is_regex = format_denylist_pattern(raw_pat)
        entry: dict[str, Any] = {"pattern": pat, "type": etype, "regex": is_regex}
        ci = _smart_case_insensitive(raw_pat)
        if ci is not None:
            entry["case_insensitive"] = ci
        out.append(entry)
    return out


def build_allowlist_entries(wordlist: dict[str, Any]) -> list[dict[str, Any]]:
    seen: set[tuple[str, bool]] = set()
    result: list[dict[str, Any]] = []

    for item in DEFAULT_GENERIC_ALLOWLIST:
        key = (str(item["pattern"]), bool(item.get("regex", False)))
        if key not in seen:
            seen.add(key)
            result.append({"pattern": key[0], "regex": key[1]})

    for raw in wordlist.get("keep") or []:
        if isinstance(raw, str):
            pat = raw.strip()
            if pat and (pat, False) not in seen:
                seen.add((pat, False))
                result.append({"pattern": pat, "regex": False})

    for pat in _extract_keep_regex_list(wordlist):
        if (pat, True) not in seen:
            seen.add((pat, True))
            result.append({"pattern": pat, "regex": True})
    return result


_JS_REGEX_CHECK_SCRIPT = (
    "const fs=require('fs');"
    "const pats=JSON.parse(fs.readFileSync(0,'utf8'));"
    "for(const p of pats){const r=new RegExp(p,'g');if(r.test(''))process.exit(2);}"
)


def _has_python_only_regex_syntax(pat: str) -> bool:
    """Detect Python-only regex syntax (atomic groups, possessive quantifiers, inline flags, etc.)."""
    in_class = False
    i = 0
    n = len(pat)
    while i < n:
        ch = pat[i]
        if ch == "\\":
            if not in_class and i + 1 < n and pat[i + 1] in ("A", "Z", "z"):
                return True
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            if i < n and pat[i] == "^":
                i += 1
            if i < n and pat[i] == "]":
                i += 1
            continue
        if ch == "(" and i + 1 < n and pat[i + 1] == "?":
            rest = pat[i + 2 :]
            if rest.startswith((">", "P<", "P=", "#", "(")):
                return True
            if re.match(r"^(?:[aiLmsux]+(?:-[imsx]+)?|-[imsx]+)[:)]", rest):
                return True
        if ch in ("*", "+", "?", "}") and i + 1 < n and pat[i + 1] == "+":
            return True
        i += 1
    return False


def _validate_js_regexes(patterns: list[str]) -> None:
    if not patterns:
        return
    runtime = shutil.which("bun") or shutil.which("node")
    if not runtime:
        return
    proc = subprocess.run(
        [runtime, "-e", _JS_REGEX_CHECK_SCRIPT],
        input=json.dumps(patterns, ensure_ascii=False),
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    if proc.returncode == 2:
        raise ValueError("Regex pattern must not match the empty string.")
    if proc.returncode != 0:
        raise ValueError("Regex pattern is not compatible with JavaScript RegExp.")


def validate_regex_entries(entries: list[dict[str, Any]]) -> None:
    regex_patterns: list[str] = []
    for item in entries:
        if item.get("regex"):
            pat = str(item["pattern"])
            if _has_python_only_regex_syntax(pat):
                raise ValueError("Regex uses Python-only syntax not compatible with JavaScript RegExp.")
            compiled = re.compile(pat)
            if compiled.search("") is not None:
                raise ValueError("Regex pattern must not match the empty string.")
            regex_patterns.append(pat)
    _validate_js_regexes(regex_patterns)


def summarize_counts(wordlist: dict[str, Any], denylist: list[dict[str, Any]], allowlist: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "denylist_count": len(denylist),
        "allowlist_count": len(allowlist),
        "extra_orgs_count": len(wordlist.get("extra_orgs") or []),
        "extra_customers_count": len(wordlist.get("extra_customers") or []),
        "extra_suppliers_count": len(wordlist.get("extra_suppliers") or []),
        "extra_stores_count": len(wordlist.get("extra_stores") or []),
        "extra_people_count": len(wordlist.get("extra_people") or []),
        "aliases_group_count": len(wordlist.get("aliases") or {}),
    }


def build_config_dict(
    wordlist: dict[str, Any],
    *,
    host: str = "127.0.0.1",
    port: int = 3100,
    detector_url: str = "${DETECTOR_URL:-http://127.0.0.1:5002}",
    upstream_base_url: str = "${UPSTREAM_OPENAI_BASE_URL:-https://api.openai.com/v1}",
    upstream_api_key: str = "${UPSTREAM_OPENAI_API_KEY}",
    database_path: str = "./data/pasteguard.db",
    strict_all_prices: bool = False,
    policy_token: str | None = "${PASTEGUARD_POLICY_TOKEN}",
    dashboard_enabled: bool = True,
    placeholder_instruction: bool = False,
) -> tuple[dict[str, Any], dict[str, int]]:
    denylist = build_denylist_entries(wordlist)
    allowlist = build_allowlist_entries(wordlist)
    validate_regex_entries([*denylist, *allowlist])
    server: dict[str, Any] = {"host": host, "port": int(port), "request_timeout": 600}
    if policy_token and policy_token.strip():
        server["policy_token"] = policy_token.strip()
    masking: dict[str, Any] = {
        "show_markers": False,
        "placeholder_mode": "stable_hash",
        "secrets_irreversible": True,
        "non_restorable_types": ["COMMON_SECRET"],
        "mask_tool_descriptions": True,
        "allowlist": allowlist,
        "denylist": denylist,
    }
    if placeholder_instruction:
        masking["placeholder_instruction"] = True
    cfg: dict[str, Any] = {
        "mode": "mask",
        "server": server,
        "providers": {"openai": {"base_url": upstream_base_url, "api_key": upstream_api_key}},
        "masking": masking,
        "pii_detection": {
            "enabled": True,
            "detector_url": detector_url,
            "detector_timeout": 30,
            "phone_regions": ["CN", "US"],
            "score_threshold": 0.7,
            "cache_max_entries": 2048,
            "cache_ttl_seconds": 600,
            "batch_size": 32,
            "strict_all_prices": bool(strict_all_prices),
            "entities": list(DEFAULT_PII_ENTITIES),
            "scan_roles": list(ALL_SCAN_ROLES),
        },
        "secrets_detection": {
            "enabled": True,
            "action": "mask",
            "max_scan_chars": 200000,
            "log_detected_types": True,
            "scan_roles": list(ALL_SCAN_ROLES),
        },
        "logging": {
            "driver": "sqlite",
            "database": database_path,
            "retention_days": 30,
            "log_masked_content": False,
        },
        "dashboard": {"enabled": bool(dashboard_enabled)},
    }
    return cfg, summarize_counts(wordlist, denylist, allowlist)


def _yaml_key(key: Any) -> str:
    if isinstance(key, str) and _BARE_YAML_KEY_RE.fullmatch(key) and key.lower() not in _YAML_RESERVED_KEYS:
        return key
    return json.dumps(str(key), ensure_ascii=False)


def _yaml_scalar(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    return json.dumps(str(val), ensure_ascii=False)


def _dump_kv(key: Any, val: Any, prefix: str, child_indent: int) -> list[str]:
    yk = _yaml_key(key)
    if isinstance(val, dict):
        if not val:
            return [f"{prefix}{yk}: {{}}"]
        return [f"{prefix}{yk}:", *_dump_yaml(val, child_indent)]
    if isinstance(val, list):
        if not val:
            return [f"{prefix}{yk}: []"]
        return [f"{prefix}{yk}:", *_dump_yaml(val, child_indent)]
    return [f"{prefix}{yk}: {_yaml_scalar(val)}"]


def _dump_yaml(obj: Any, indent: int = 0) -> list[str]:
    pad = " " * indent
    lines: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            lines.extend(_dump_kv(k, v, pad, indent + 2))
        return lines
    if isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict) and item:
                items = list(item.items())
                lines.extend(_dump_kv(items[0][0], items[0][1], f"{pad}- ", indent + 4))
                for rk, rv in items[1:]:
                    lines.extend(_dump_kv(rk, rv, f"{pad}  ", indent + 4))
            elif isinstance(item, dict):
                lines.append(f"{pad}- {{}}")
            elif isinstance(item, list):
                lines.append(f"{pad}-" if item else f"{pad}- []")
                if item:
                    lines.extend(_dump_yaml(item, indent + 2))
            else:
                lines.append(f"{pad}- {_yaml_scalar(item)}")
        return lines
    return [f"{pad}{_yaml_scalar(obj)}"]


def render_yaml(cfg: dict[str, Any]) -> str:
    return "# Generated by tools/wordlist/compile_wordlist.py — DO NOT COMMIT\n" + "\n".join(_dump_yaml(cfg)) + "\n"


def _write_all(fd: int, payload: bytes, *, truncate: bool = False) -> None:
    view = memoryview(payload)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write")
        written += n
    if truncate:
        os.ftruncate(fd, len(payload))
    os.fsync(fd)


def write_new_config(
    wordlist_paths: list[str | Path],
    output_path: str | Path,
    **cfg_kwargs: Any,
) -> dict[str, int]:
    merged = merge_wordlists(*(load_wordlist_json(p) for p in wordlist_paths))
    cfg, stats = build_config_dict(merged, **cfg_kwargs)
    payload = render_yaml(cfg).encode("utf-8")
    out = Path(output_path)
    created_dir = not out.parent.exists()
    out.parent.mkdir(parents=True, exist_ok=True)
    if created_dir:
        os.chmod(out.parent, 0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{out.name}.", suffix=".tmp", dir=str(out.parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            _write_all(fd, payload)
        finally:
            os.close(fd)
        os.replace(tmp_path, out)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return stats


def sync_existing_config(
    config_path: str | Path,
    wordlist_paths: list[str | Path],
    *,
    file_mode: int = 0o600,
) -> dict[str, int]:
    """Refresh masking.denylist & allowlist in-place (preserving inode for bind mounts)."""
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError as exc:
        raise RuntimeError("--sync-config requires PyYAML (pip install pyyaml).") from exc

    cfg_file = Path(config_path).expanduser()
    if not cfg_file.is_file():
        raise FileNotFoundError(f"Config file not found: {cfg_file.name}")
    original_bytes = cfg_file.read_bytes()
    try:
        cfg_raw = yaml.safe_load(original_bytes.decode("utf-8"))
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        loc = f" (line {mark.line + 1}, column {mark.column + 1})" if mark is not None else ""
        raise ValueError(f"Failed to parse existing config.yaml ({type(exc).__name__}){loc}; content redacted.") from None
    if not isinstance(cfg_raw, dict):
        raise ValueError("Existing config.yaml root must be a YAML mapping.")

    merged = merge_wordlists(*(load_wordlist_json(p) for p in wordlist_paths))
    denylist = build_denylist_entries(merged)
    allowlist = build_allowlist_entries(merged)
    validate_regex_entries([*denylist, *allowlist])

    masking = cfg_raw.get("masking")
    if not isinstance(masking, dict):
        masking = {}
        cfg_raw["masking"] = masking
    masking["denylist"] = denylist
    masking["allowlist"] = allowlist

    rendered = render_yaml(cfg_raw)
    try:
        reparsed = yaml.safe_load(rendered)
    except yaml.YAMLError as exc:
        raise ValueError(f"Re-rendered YAML failed validation ({type(exc).__name__}); original config preserved.") from None
    if not isinstance(reparsed, dict):
        raise ValueError("Re-rendered YAML failed validation; original config preserved.")

    target = cfg_file.resolve()
    payload = rendered.encode("utf-8")
    sfd, stage_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".stage.tmp", dir=str(target.parent))
    stage_tmp = Path(stage_name)
    bfd, backup_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".bak", dir=str(target.parent))
    backup_path = Path(backup_name)
    keep_backup = False
    try:
        try:
            _write_all(sfd, payload)
        finally:
            os.close(sfd)
        try:
            _write_all(bfd, original_bytes)
        finally:
            os.close(bfd)
        os.chmod(target, file_mode)
        tfd = os.open(str(target), os.O_WRONLY, file_mode)
        try:
            _write_all(tfd, payload, truncate=True)
        except Exception as write_exc:
            try:
                os.lseek(tfd, 0, os.SEEK_SET)
                _write_all(tfd, original_bytes, truncate=True)
            except Exception:
                keep_backup = True
                raise OSError(f"In-place update and rollback failed; backup kept at {backup_path.name}") from write_exc
            raise
        finally:
            os.close(tfd)
    finally:
        stage_tmp.unlink(missing_ok=True)
        if not keep_backup:
            backup_path.unlink(missing_ok=True)
    return summarize_counts(merged, denylist, allowlist)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compile private wordlist JSON files into PasteGuard-ZH config.yaml.")
    parser.add_argument("--wordlist", action="append", required=True, help="Input wordlist JSON path (repeatable).")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", help="Write a new standalone config.yaml (0600).")
    mode.add_argument("--sync-config", help="In-place update masking rules in an existing config.yaml (preserves inode).")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3100)
    parser.add_argument("--detector-url", default="${DETECTOR_URL:-http://127.0.0.1:5002}")
    parser.add_argument("--upstream-base-url", default="${UPSTREAM_OPENAI_BASE_URL:-https://api.openai.com/v1}")
    parser.add_argument("--strict-all-prices", action="store_true")
    parser.add_argument("--placeholder-instruction", action="store_true")
    parser.add_argument("--disable-dashboard", action="store_true")
    args = parser.parse_args(argv)

    if args.sync_config:
        stats = sync_existing_config(args.sync_config, args.wordlist)
        print(json.dumps({"ok": True, "mode": "sync", "stats": stats}, ensure_ascii=False))
    else:
        stats = write_new_config(
            args.wordlist,
            args.output,
            host=args.host,
            port=args.port,
            detector_url=args.detector_url,
            upstream_base_url=args.upstream_base_url,
            strict_all_prices=args.strict_all_prices,
            placeholder_instruction=args.placeholder_instruction,
            dashboard_enabled=not args.disable_dashboard,
        )
        print(json.dumps({"ok": True, "mode": "create", "stats": stats}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
