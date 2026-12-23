package main

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/sigstore/timestamp-authority/v2/pkg/verification"
)

// tsaRoots is the TSA certificate chain given with --tsa-root.
type tsaRoots struct {
	roots, intermediates []*x509.Certificate
}

// loadTSARoots reads PEM certificates. Self-signed ones are roots, the
// rest intermediates. Any problem is exit 2.
func loadTSARoots(path, pkgPath string) (*tsaRoots, error) {
	if inside(pkgPath, path) {
		return nil, unreadable("--tsa-root", "inside the package (a package cannot supply its own trust root)")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, unreadable("--tsa-root", err.Error())
	}
	tr := &tsaRoots{}
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, unreadable("--tsa-root", fmt.Sprintf("PEM block %q is not a CERTIFICATE", block.Type))
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, unreadable("--tsa-root", err.Error())
		}
		if bytes.Equal(cert.RawSubject, cert.RawIssuer) && cert.CheckSignatureFrom(cert) == nil {
			tr.roots = append(tr.roots, cert)
		} else {
			tr.intermediates = append(tr.intermediates, cert)
		}
	}
	if len(tr.roots) == 0 {
		return nil, unreadable("--tsa-root", "no self-signed root certificate")
	}
	return tr, nil
}

// checkToken verifies a DER RFC 3161 TimeStampResp offline: its chain to
// the TSA roots (as of the token's own time), its signature, and that its
// messageImprint is the SHA-256 of artifact. It returns the token's time.
func checkToken(token, artifact []byte, tr *tsaRoots) (time.Time, error) {
	ts, err := verification.VerifyTimestampResponse(token, bytes.NewReader(artifact),
		verification.VerifyOpts{Roots: tr.roots, Intermediates: tr.intermediates})
	if err != nil {
		return time.Time{}, err
	}
	if ts.HashAlgorithm != crypto.SHA256 {
		return time.Time{}, errors.New("imprint is not SHA-256")
	}
	return ts.Time, nil
}
