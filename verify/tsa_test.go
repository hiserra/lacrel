package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
)

// testTSA is an in-memory time-stamp authority: a root, an intermediate and
// a leaf with the critical timestamping EKU RFC 3161 requires.
type testTSA struct {
	signer   crypto.Signer
	chain    []*x509.Certificate // leaf, intermediate, root
	rootsPEM string              // intermediate and root, as --tsa-root takes them
}

func newTestTSA(t *testing.T) *testTSA {
	t.Helper()
	now := time.Now()
	genKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	create := func(tmpl, parent *x509.Certificate, pub crypto.PublicKey, priv crypto.Signer) *x509.Certificate {
		tmpl.SerialNumber = big.NewInt(now.UnixNano())
		tmpl.NotBefore = now.Add(-time.Hour)
		tmpl.NotAfter = now.Add(24 * time.Hour)
		if parent == nil {
			parent = tmpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	rootKey, subKey, leafKey := genKey(), genKey(), genKey()
	root := create(&x509.Certificate{
		Subject: pkix.Name{CommonName: "Test TSA Root"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}, nil, rootKey.Public(), rootKey)
	sub := create(&x509.Certificate{
		Subject: pkix.Name{CommonName: "Test TSA Intermediate"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}, root, subKey.Public(), rootKey)
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	if err != nil {
		t.Fatal(err)
	}
	leaf := create(&x509.Certificate{
		Subject: pkix.Name{CommonName: "Test TSA"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku}},
	}, sub, leafKey.Public(), subKey)
	var roots strings.Builder
	for _, c := range []*x509.Certificate{sub, root} {
		roots.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return &testTSA{signer: leafKey, chain: []*x509.Certificate{leaf, sub, root}, rootsPEM: roots.String()}
}

// stampWith returns a DER TimeStampResp over data, hashed with h, dated at.
func (a *testTSA) stampWith(t *testing.T, data []byte, at time.Time, h crypto.Hash, withCert bool) []byte {
	t.Helper()
	hh := h.New()
	hh.Write(data)
	ts := timestamp.Timestamp{
		HashAlgorithm:     h,
		HashedMessage:     hh.Sum(nil),
		Time:              at,
		Policy:            asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2}, // a classical-key TSA policy
		AddTSACertificate: withCert,
	}
	resp, err := ts.CreateResponseWithOpts(a.chain[0], a.signer, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (a *testTSA) stamp(t *testing.T, data []byte, at time.Time, h crypto.Hash) []byte {
	t.Helper()
	return a.stampWith(t, data, at, h, true)
}

func (a *testTSA) rootsFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tsa.pem")
	if err := os.WriteFile(path, []byte(a.rootsPEM), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func (a *testTSA) roots(t *testing.T) *tsaRoots {
	t.Helper()
	tr, err := loadTSARoots(a.rootsFile(t), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestCheckTokenOK(t *testing.T) {
	a := newTestTSA(t)
	at := time.Now().UTC().Truncate(time.Second)
	data := []byte(`{"payload_b64":"x"}`)
	got, err := checkToken(a.stamp(t, data, at, crypto.SHA256), data, a.roots(t))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(at) {
		t.Errorf("time %v, want %v", got, at)
	}
}

func TestCheckTokenWrongData(t *testing.T) {
	a := newTestTSA(t)
	data := []byte("envelope")
	_, err := checkToken(a.stamp(t, data, time.Now(), crypto.SHA256), []byte("envelopex"), a.roots(t))
	if err == nil || !strings.Contains(err.Error(), "hashed messages don't match") {
		t.Errorf("got %v", err)
	}
}

func TestCheckTokenWrongRoot(t *testing.T) {
	a, other := newTestTSA(t), newTestTSA(t)
	data := []byte("envelope")
	if _, err := checkToken(a.stamp(t, data, time.Now(), crypto.SHA256), data, other.roots(t)); err == nil {
		t.Error("token from another TSA accepted")
	}
}

func TestCheckTokenNotSHA256(t *testing.T) {
	a := newTestTSA(t)
	data := []byte("envelope")
	_, err := checkToken(a.stamp(t, data, time.Now(), crypto.SHA384), data, a.roots(t))
	if err == nil || !strings.Contains(err.Error(), "imprint is not SHA-256") {
		t.Errorf("got %v", err)
	}
}

func TestCheckTokenNoTSACertificate(t *testing.T) {
	a := newTestTSA(t)
	data := []byte("envelope")
	if _, err := checkToken(a.stampWith(t, data, time.Now(), crypto.SHA256, false), data, a.roots(t)); err == nil {
		t.Error("token without its TSA certificate accepted")
	}
}

func TestCheckTokenGarbage(t *testing.T) {
	a := newTestTSA(t)
	if _, err := checkToken([]byte("not a token"), []byte("x"), a.roots(t)); err == nil {
		t.Error("garbage accepted")
	}
}

func TestLoadTSARootsUnreadable(t *testing.T) {
	a := newTestTSA(t)
	write := func(s string) string {
		path := filepath.Join(t.TempDir(), "tsa.pem")
		if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	onlySub := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.chain[1].Raw}))
	pkg := copyPackage(t, northGolden(t))
	inPkg := filepath.Join(pkg, "tsa.pem")
	if err := os.WriteFile(inPkg, []byte(a.rootsPEM), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"missing":           filepath.Join(t.TempDir(), "nope.pem"),
		"empty":             write(""),
		"only intermediate": write(onlySub),
		"not a certificate": write(strings.ReplaceAll(a.rootsPEM, "CERTIFICATE", "PUBLIC KEY")),
		"inside package":    inPkg,
	}
	for name, path := range cases {
		_, err := loadTSARoots(path, pkg)
		var f *failure
		if !errors.As(err, &f) || f.code != 2 || f.file != "--tsa-root" {
			t.Errorf("%s: got %v, want exit-2 failure on --tsa-root", name, err)
		}
	}
}
