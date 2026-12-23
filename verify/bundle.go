package main

import (
	_ "embed"
	"fmt"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// publicGoodRoot is the Sigstore public-good trusted root, embedded at build
// time (refresh with: go run ./internal/refreshroot). --trusted-root
// overrides it. A root is never read from the package: a package cannot
// vouch for itself.
//
//go:embed trusted_root.json
var publicGoodRoot []byte

func loadTrustedRoot(path string) (root.TrustedMaterial, error) {
	var (
		tr  *root.TrustedRoot
		err error
	)
	if path == "" {
		tr, err = root.NewTrustedRootFromJSON(publicGoodRoot)
	} else {
		tr, err = root.NewTrustedRootFromPath(path)
	}
	if err != nil {
		return nil, unreadable("--trusted-root", err.Error())
	}
	return tr, nil
}

// verifyEntity checks a Sigstore signature over an artifact digest, offline:
// one transparency log entry, one observer timestamp, and an exact
// certificate identity and issuer.
func verifyEntity(e verify.SignedEntity, tm root.TrustedMaterial, digest []byte, issuer, identity string) error {
	v, err := verify.NewVerifier(tm, verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))
	if err != nil {
		return err
	}
	id, err := verify.NewShortCertificateIdentity(issuer, "", identity, "")
	if err != nil {
		return err
	}
	_, err = v.Verify(e, verify.NewPolicy(verify.WithArtifactDigest("sha256", digest), verify.WithCertificateIdentity(id)))
	return err
}

// checkBundle loads a Sigstore bundle file and verifies it.
func checkBundle(path string, digest []byte, tm root.TrustedMaterial, issuer, identity string) error {
	b, err := bundle.LoadJSONFromPath(path)
	if err != nil {
		return fmt.Errorf("unreadable bundle (%w)", err)
	}
	return verifyEntity(b, tm, digest, issuer, identity)
}
