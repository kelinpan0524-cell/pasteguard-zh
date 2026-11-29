"""Tests for semantic backend selection and model validation (no downloads)."""

import hashlib
from unittest.mock import Mock

import pytest

import detector.semantic_backend as semantic_backend
from detector.entities import PERSON, Span


@pytest.fixture(autouse=True)
def reset_semantic_backend(monkeypatch):
    monkeypatch.delenv("DETECTOR_BACKEND", raising=False)
    monkeypatch.delenv("DETECTOR_MODEL", raising=False)
    monkeypatch.delenv("DETECTOR_MODEL_PATH", raising=False)
    monkeypatch.delenv("ASTRLINK_ALLOW_UNVERIFIED_LOCAL_MODEL", raising=False)
    monkeypatch.setattr(semantic_backend, "_backend", None)


def _mock_astrlink_loader(monkeypatch):
    load = Mock()
    monkeypatch.setattr(semantic_backend.astrlink_layer, "load_model", load)
    return load


def _valid_local_astrlink(path):
    path.mkdir(parents=True)
    for name in ("model_int8.onnx", "model_int8.onnx_data", "tokenizer.json", "config.json"):
        (path / name).write_text("{}" if name.endswith(".json") else "bin")
    return path


def test_astrlink_is_the_default_backend(monkeypatch):
    load = _mock_astrlink_loader(monkeypatch)

    backend = semantic_backend.load_semantic_backend()

    assert backend.name == "astrlink"
    assert backend.model == "QuantumNous/astrlink-guard"
    load.assert_called_once_with("QuantumNous/astrlink-guard")


def test_none_backend_runs_deterministic_only(monkeypatch):
    monkeypatch.setenv("DETECTOR_BACKEND", "none")

    backend = semantic_backend.load_semantic_backend()

    assert backend.name == "none"
    assert semantic_backend.detect_semantic("hello 张伟") == []


@pytest.mark.parametrize("backend", ["unknown", "openai_privacy_filter"])
def test_unknown_backend_fails_clearly(monkeypatch, backend):
    monkeypatch.setenv("DETECTOR_BACKEND", backend)
    load = _mock_astrlink_loader(monkeypatch)

    with pytest.raises(
        ValueError,
        match=rf"Unknown DETECTOR_BACKEND {backend!r}\. Supported backends: .*astrlink",
    ):
        semantic_backend.load_semantic_backend()

    load.assert_not_called()


def test_selected_backend_loads_once(monkeypatch):
    load = _mock_astrlink_loader(monkeypatch)

    first = semantic_backend.load_semantic_backend()
    second = semantic_backend.load_semantic_backend()

    assert first is second
    load.assert_called_once()


def test_unverified_local_astrlink_model_fails_sha256_by_default(monkeypatch, tmp_path):
    model_path = _valid_local_astrlink(tmp_path / "astrlink-tampered")
    monkeypatch.setenv("DETECTOR_MODEL", str(model_path))
    load = _mock_astrlink_loader(monkeypatch)

    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        semantic_backend.load_semantic_backend()

    load.assert_not_called()


def test_valid_local_astrlink_model_is_resolved_and_loaded(monkeypatch, tmp_path):
    model_path = _valid_local_astrlink(tmp_path / "astrlink-local")
    pinned = tuple(
        (
            remote,
            local,
            hashlib.sha256((model_path / local).read_bytes()).hexdigest(),
        )
        for remote, local, _ in semantic_backend.astrlink_layer.PINNED_FILES
    )
    monkeypatch.setattr(semantic_backend.astrlink_layer, "PINNED_FILES", pinned)
    monkeypatch.setenv("DETECTOR_MODEL", str(model_path))
    load = _mock_astrlink_loader(monkeypatch)

    backend = semantic_backend.load_semantic_backend()

    assert backend.model == str(model_path.resolve())
    load.assert_called_once_with(str(model_path.resolve()))


def test_local_astrlink_model_allows_explicit_unverified_opt_out(monkeypatch, tmp_path):
    model_path = _valid_local_astrlink(tmp_path / "astrlink-dev")
    monkeypatch.setenv("DETECTOR_MODEL", str(model_path))
    monkeypatch.setenv("ASTRLINK_ALLOW_UNVERIFIED_LOCAL_MODEL", "1")
    load = _mock_astrlink_loader(monkeypatch)

    backend = semantic_backend.load_semantic_backend()

    assert backend.model == str(model_path.resolve())
    load.assert_called_once_with(str(model_path.resolve()))


def test_incomplete_local_astrlink_model_fails_before_loading(monkeypatch, tmp_path):
    bad = tmp_path / "broken-astrlink"
    bad.mkdir(parents=True)
    monkeypatch.setenv("DETECTOR_MODEL", str(bad))
    load = _mock_astrlink_loader(monkeypatch)

    with pytest.raises(ValueError, match="Incomplete AstrLink Guard directory"):
        semantic_backend.load_semantic_backend()

    load.assert_not_called()


def test_backend_info_and_detect_semantic(monkeypatch):
    load = _mock_astrlink_loader(monkeypatch)
    expected = [Span(PERSON, 0, 2, 0.99)]
    detect = Mock(return_value=expected)
    monkeypatch.setattr(semantic_backend.astrlink_layer, "detect_astrlink", detect)

    assert semantic_backend.detect_semantic("张伟", 0.7) == expected
    load.assert_called_once()
    detect.assert_called_once_with("张伟", 0.7)
    assert semantic_backend.backend_info() == {
        "backend": "astrlink",
        "model": "QuantumNous/astrlink-guard",
    }
