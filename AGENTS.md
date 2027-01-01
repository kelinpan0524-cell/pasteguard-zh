# PasteGuard-ZH Agent Instructions

## Project

PasteGuard-ZH is a Bun/Hono Chinese-enterprise privacy proxy for LLMs (derived from Apache-2.0 `sgasser/pasteguard`). It masks PII, Chinese business entities, and secrets before forwarding requests to upstream providers, restores non-secret placeholders in responses where supported, and keeps secrets permanently redacted as `[REDACTED_<TYPE>]`.

Primary endpoints:

- `POST /openai/v1/chat/completions`, `POST /openai/v1/responses`
- `POST /anthropic/v1/messages`, `POST /anthropic/v1/messages/count_tokens`
- `POST /codex/responses` (other `/codex/*` routes pass through)
- `POST /api/mask`, `POST /api/privacy/inspect`
- `GET /api/policy`, `POST /api/policy`, `POST /api/policy/reload`
- `GET /health`, `GET /info`
- `GET /dashboard`, `GET /dashboard/privacy` (when `dashboard.enabled: true`)

## Stack

- Runtime: Bun (`bun.lock`), Hono, Zod, Tailwind CSS v4, Biome
- Database: SQLite (`./data/pasteguard.db`) or Postgres (`logging.driver: postgres`)
- Detector (`detector/`): default 35MB `AstrLink Guard` int8 ONNX (`QuantumNous/astrlink-guard`, zero PyTorch, SHA-256 verified) + deterministic checks + Chinese 3-tier business rules (`detector/detector/cn_enterprise.py`), exposing `/analyze` and `/analyze/batch`. Optional `gliner` extra (`uv sync --extra gliner`) or `DETECTOR_BACKEND=none`.

## Commands

TypeScript / Bun:

- `bun run dev` / `bun run start` / `bun run build`
- `bun run cli` (read-only privacy CLI: `bun --no-env-file run cli status|inspect`)
- `bun test`
- `bun run typecheck`
- `bun run typecheck:benchmarks`
- `bun run check` / `bun run format`

Python detector (from `detector/`):

- `uv lock --check`
- `.venv/bin/ruff check .`
- `.venv/bin/ruff format . --check`
- `.venv/bin/pyright`
- `.venv/bin/python -m pytest -q`

## Hard Rules & Workflow

- **Secrets-only irreversible redaction**: only secret types (`SecretEntityTypes` + `COMMON_SECRET`) may be irreversible (`[REDACTED_<TYPE>]`, never written to restore maps); `masking.non_restorable_types` rejects non-secret types at config validation.
- **No real business data or secrets**: never place real customer/supplier names, wordlists, spreadsheets, API keys, or production configs in the repo or tests; use 100% synthetic fixtures.
- Prefer existing route/provider/extractor patterns over new abstractions.
- Add or update tests when changing masking, provider forwarding, logging, config parsing, or public endpoints.
- Run `bun test`, `bun run typecheck`, `bun run typecheck:benchmarks`, and `bun run check` (plus detector checks when touching `detector/`) before handing off code changes.
- Update `README.md` and `docs/` when public endpoints, provider config, or user setup steps change.
- Do not commit tracked `config.yaml` changes.
- Do not create commits or push branches unless the user explicitly asks.

## Architecture Pointers

- `src/index.ts` — route mounting, middleware, startup checks (`PASTEGUARD_HASH_SALT` warning)
- `src/config.ts` — YAML config loading, Zod schema, defaults, policy persistence, hot reload
- `src/routes/` — HTTP handlers (`openai`, `anthropic`, `codex`, `api`, `dashboard`, `privacy-panel`)
- `src/providers/` — upstream clients, header stripping (`forwarded-headers.ts`), stream transformers
- `src/masking/` — placeholder contexts, `stable_hash`, `placeholder-instruction.ts`, provider `extractors/`
- `src/logging/logger.ts` — SQLite / Postgres dashboard logging
- `detector/detector/` — FastAPI `/analyze` & `/analyze/batch`, `cn_enterprise.py`, `astrlink_layer.py`, `semantic_backend.py`
- `tools/wordlist/` — generic repo-external wordlist importer, compiler, and loopback probe (`tools/wordlist/README.md`)
- `docs/mint.json` — Mintlify documentation navigation registry
- `detector/uv.lock` — pinned Python dependencies for Docker and CI (update workflow in `CONTRIBUTING.md`)
