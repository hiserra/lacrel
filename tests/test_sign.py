"""sign_manifest turns every sigstore failure into EvidenceError, offline."""
import sys

import pytest

from lacrel.errors import EvidenceError
from lacrel.sign import sign_manifest


def test_missing_sigstore_extra_raises_evidence_error(tmp_path, monkeypatch):
    (tmp_path / "manifest.json").write_bytes(b"{}\n")
    for mod in list(sys.modules):
        if mod == "sigstore" or mod.startswith("sigstore."):
            monkeypatch.setitem(sys.modules, mod, None)
    monkeypatch.setitem(sys.modules, "sigstore", None)
    with pytest.raises(EvidenceError, match=r"lacrel\[sigstore\]"):
        sign_manifest(tmp_path, "ci@example.invalid", "https://issuer.invalid")
    assert not (tmp_path / "signature.bundle").exists()


def test_signing_failures_become_evidence_errors(tmp_path, monkeypatch):
    sigstore_errors = pytest.importorskip("sigstore.errors")
    sigstore_models = pytest.importorskip("sigstore.models")
    sigstore_oidc = pytest.importorskip("sigstore.oidc")

    (tmp_path / "manifest.json").write_bytes(b"{}\n")
    monkeypatch.setattr(
        sigstore_models.ClientTrustConfig, "production", classmethod(lambda cls: object()),
    )
    for exc in (
        sigstore_oidc.IssuerError("no ambient credential"),  # not a sigstore.errors.Error
        sigstore_oidc.ExpiredIdentity("token expired"),      # not a sigstore.errors.Error
        sigstore_errors.NetworkError(),
    ):
        def fail(error=exc):
            raise error

        monkeypatch.setattr(sigstore_oidc, "detect_credential", fail)
        with pytest.raises(EvidenceError, match="^signing failed"):
            sign_manifest(tmp_path, "ci@example.invalid", "https://issuer.invalid")
        assert not (tmp_path / "signature.bundle").exists()
