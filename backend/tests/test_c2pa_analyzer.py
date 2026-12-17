import json
import sys
from types import SimpleNamespace
import pytest
try:
    from app.forensic_engine import c2pa_analyzer as m
except ModuleNotFoundError:
    import c2pa_analyzer as m


def sample(state):
    return {"active_manifest": "id", "validation_state": state,
            "validation_results": {"activeManifest": {"failure": [{"code": "example"}]}},
            "manifests": {"id": {"title": "test", "assertions": [{"label": "c2pa.actions.v2", "data": {"actions": [{"action": "c2pa.created", "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}}], "ingredients": [{"title": "source.jpg", "relationship": "parentOf"}]}}}

@pytest.mark.parametrize("state,expected", [("Trusted", "sdk_reports_trusted"), ("Valid", "sdk_reports_valid"), ("Invalid", "sdk_reports_invalid"), (None, "validation_inconclusive")])
def test_states(state, expected):
    out = m.summarize_store(sample(state))
    assert out["status"] == expected
    assert out["validation_results"] == sample(state)["validation_results"]
    assert out["active_manifest_claims"]["ai_generation_verdict"] == "not_determined"
    assert out["active_manifest_claims"]["actions"][0]["action"] == "c2pa.created"
    assert out["active_manifest_claims"]["ingredients"][0]["title"] == "source.jpg"
    json.dumps(out, allow_nan=False)


def test_missing_active_manifest():
    assert m.summarize_store({"validation_state": "Trusted", "manifests": {}})["status"] == "inconclusive_manifest_structure"


def test_disabled(monkeypatch):
    monkeypatch.delenv("TRACELENS_ENABLE_C2PA", raising=False)
    assert m.analyze_c2pa("missing.jpg", "JPEG")["status"] == "disabled_by_operator"


def test_pdf_unsupported():
    assert m.analyze_c2pa("missing.pdf", "PDF", enabled=True)["status"] == "unsupported_file_type"


def test_version_mismatch(tmp_path, monkeypatch):
    p = tmp_path / "a.jpg"; p.write_bytes(b"test")
    monkeypatch.setattr(m, "version", lambda _: "0.0.0")
    assert m.analyze_c2pa(p, "JPEG", enabled=True)["status"] == "sdk_version_mismatch"


@pytest.mark.parametrize("mode,expected", [("missing", "no_readable_manifest"), ("signed", "sdk_reports_valid"), ("error", "reader_error")])
def test_reader_contract(tmp_path, monkeypatch, mode, expected):
    p = tmp_path / "a.jpg"; p.write_bytes(b"test")
    monkeypatch.setattr(m, "version", lambda _: m.SDK_VERSION)
    class Context:
        @classmethod
        def from_dict(cls, settings):
            assert settings["core"]["allowed_network_hosts"] == []
            assert settings["verify"]["remote_manifest_fetch"] is False
            assert settings["verify"]["ocsp_fetch"] is False
            assert settings["verify"]["verify_trust"] is True
            return cls()
        def __enter__(self): return self
        def __exit__(self, *args): pass
    class Reader(Context):
        @classmethod
        def try_create(cls, mime, stream, context):
            assert mime == "image/jpeg" and stream.read() == b"test"
            if mode == "error": raise RuntimeError("mock")
            return None if mode == "missing" else cls()
        def json(self): return json.dumps(sample("Valid"))
    monkeypatch.setitem(sys.modules, "c2pa", SimpleNamespace(Context=Context, Reader=Reader))
    result = m.analyze_c2pa(p, "JPEG", enabled=True)
    assert result["status"] == expected
    if mode == "missing": assert result["manifest_present"] is None
