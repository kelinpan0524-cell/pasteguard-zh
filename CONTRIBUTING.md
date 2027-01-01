# Contributing to PasteGuard-ZH

Thank you for considering contributing to PasteGuard-ZH!

## Development Setup

1. Fork and clone the repository
2. Install dependencies: `bun install --frozen-lockfile`
3. Copy config: `cp config.example.yaml config.yaml` (or `config.zh-enterprise.example.yaml`)
4. Start the detector: natively (`cd detector && uv sync --locked && .venv/bin/uvicorn detector.app:app --host 127.0.0.1 --port 5002`) or via Docker (`docker compose up detector -d`)
5. Run dev server: `bun run dev`

## Code Quality

Before submitting a PR, ensure all TypeScript checks and tests pass (matching `.github/workflows/ci.yml`):

```bash
# Type checking passes (app + accuracy benchmarks)
bun run typecheck
bun run typecheck:benchmarks

# Linting and formatting pass
bun run check

# Test suite passes
bun test

# Format code if needed
bun run format
```

## Detector Dependencies

The PII and Chinese business detector in `detector/` is a Python project managed
with [uv](https://docs.astral.sh/uv/). By default, it uses the 35MB
`AstrLink Guard` int8 ONNX runtime (`onnxruntime` + `tokenizers`, **zero PyTorch**).
The CPU-only PyTorch index configured in `detector/pyproject.toml` applies only
when installing the optional `gliner` extra (`uv sync --locked --extra gliner`).

`detector/uv.lock` pins every package version. The Docker image and CI install
from it with `uv sync --locked`, each getting the locked versions for its Python
version and platform. CI tests on Python 3.11 (the minimum in
`detector/pyproject.toml`), 3.12, and 3.14 (the version the Docker image runs;
`onnxruntime` wheels support Python 3.11–3.14).

Use the `uv` version that CI and `docker/Dockerfile` pin (currently `0.13.8`).
To work on and verify the detector locally (Python 3.11–3.14):

```bash
cd detector
uv lock --check
uv sync --locked --extra dev
.venv/bin/ruff check .
.venv/bin/ruff format . --check
.venv/bin/pyright
.venv/bin/python -m pytest -q
```

To change a dependency, edit `detector/pyproject.toml`, run `uv lock` in
`detector/`, and commit both files together. CI and the Docker build fail when
`uv.lock` does not match `pyproject.toml`.

To update locked versions within the ranges in `pyproject.toml`:

```bash
cd detector
uv lock --upgrade-package onnxruntime   # one default package
uv lock --upgrade-package transformers  # one optional gliner package
uv lock --upgrade                       # every package
```

Then run the detector checks from `.github/workflows/ci.yml` and build the image
with `docker build -f docker/Dockerfile -t pasteguard-zh:test .`.

## Pull Request Process

1. Create a feature branch from `main`
2. Make your changes (never commit real business data, wordlists, secrets, or tracked `config.yaml` changes)
3. Ensure all checks pass
4. Submit a PR with a clear description

## Code Style

- Use TypeScript strict mode
- Follow existing code patterns
- Keep functions focused and small
- Add JSDoc comments for public APIs

## Reporting Issues

When reporting issues, please include:
- Steps to reproduce
- Expected behavior
- Actual behavior
- Environment (Bun version, OS)
