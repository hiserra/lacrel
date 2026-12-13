"""Sigstore keyless signature over manifest.json -> signature.bundle.

The signer identity lands in the public Rekor log permanently. Sign with a
role identity or a CI workflow identity, never a personal address.
"""
from pathlib import Path

from .errors import EvidenceError


def sign_manifest(pkg: Path, identity: str, issuer: str) -> Path:
    # Imported here so collect and unsigned package work without sigstore installed.
    try:
        from sigstore.errors import Error as SigstoreError
        from sigstore.models import ClientTrustConfig
        from sigstore.oidc import ExpiredIdentity, IdentityToken, Issuer, IssuerError, detect_credential
        from sigstore.sign import SigningContext
        from sigstore.verify import Verifier, policy
    except ModuleNotFoundError as exc:
        raise EvidenceError(
            "sigstore signing requires the optional extra: pip install 'lacrel[sigstore]'"
        ) from exc

    data = (pkg / "manifest.json").read_bytes()
    bundle_path = pkg / "signature.bundle"
    try:
        config = ClientTrustConfig.production()
        ambient = detect_credential()
        token = (IdentityToken(ambient) if ambient
                 else Issuer(config.signing_config.get_oidc_url()).identity_token())
        with SigningContext.from_trust_config(config).signer(token) as signer:
            bundle = signer.sign_artifact(data)
        # README.txt already names identity and issuer and is inside the signed
        # manifest, so a mismatch here means the package must be rebuilt.
        Verifier.production().verify_artifact(
            data, bundle, policy.Identity(identity=identity, issuer=issuer))
    # IssuerError and ExpiredIdentity are not sigstore.errors.Error subclasses.
    except (SigstoreError, IssuerError, ExpiredIdentity) as exc:
        raise EvidenceError(f"signing failed: {exc}") from exc
    bundle_path.write_text(bundle.to_json(), encoding="utf-8")
    return bundle_path
