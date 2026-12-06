"""sign_manifest turns every sigstore failure into EvidenceError, offline."""
import pytest
import sigstore.errors
import sigstore.models
import sigstore.oidc

from lacrel.errors import EvidenceError
from lacrel.sign import sign_manifest


@pytest.mark.parametrize("exc", [
    sigstore.oidc.IssuerError("no ambient credential"),   # not a sigstore.errors.Error
    sigstore.oidc.ExpiredIdentity("token expired"),       # not a sigstore.errors.Error
    sigstore.errors.NetworkError(),
])
def test_signing_failures_become_evidence_errors(tmp_path, monkeypatch, exc):
    (tmp_path / "manifest.json").write_bytes(b"{}\n")
    monkeypatch.setattr(sigstore.models.ClientTrustConfig, "production", classmethod(lambda cls: object()))

    def fail():
        raise exc
    monkeypatch.setattr(sigstore.oidc, "detect_credential", fail)
    with pytest.raises(EvidenceError, match="^signing failed"):
        sign_manifest(tmp_path, "ci@example.invalid", "https://issuer.invalid")
    assert not (tmp_path / "signature.bundle").exists()
