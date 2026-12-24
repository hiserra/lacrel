package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newKey makes a test key for alg and returns it with its PUBLIC KEY PEM.
func newKey(t *testing.T, alg string) (crypto.Signer, string) {
	t.Helper()
	var key crypto.Signer
	var err error
	switch alg {
	case algP384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case algMLDSA87:
		key, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		t.Fatalf("newKey: unknown algorithm %s", alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key, publicPEM(t, key.Public())
}

func publicPEM(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// sign signs message the way the signer does for alg.
func sign(t *testing.T, alg string, key crypto.Signer, message []byte) []byte {
	t.Helper()
	var sig []byte
	var err error
	switch alg {
	case algP384:
		h := sha512.Sum384(message)
		sig, err = ecdsa.SignASN1(rand.Reader, key.(*ecdsa.PrivateKey), h[:])
	case algMLDSA87:
		sig, err = key.(*mldsa.PrivateKey).SignDeterministic(message, &mldsa.Options{})
	}
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// writeKeyList writes {"keys": entries} to a temp file and returns its path.
func writeKeyList(t *testing.T, entries ...map[string]any) string {
	t.Helper()
	if entries == nil {
		entries = []map[string]any{}
	}
	data, err := json.Marshal(map[string]any{"keys": entries})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func keyListEntry(kid, alg, pemText string) map[string]any {
	return map[string]any{
		"kid": kid, "algorithm": alg, "public_key_pem": pemText,
		"valid_from": "2026-01-01T00:00:00Z", "valid_until": nil, "revoked_at": nil,
	}
}

func TestVerifySignatureRoundTrip(t *testing.T) {
	message := []byte("eyJhIjoiYiJ9")
	for _, alg := range []string{algP384, algMLDSA87} {
		key, pemText := newKey(t, alg)
		sig := sign(t, alg, key, message)
		pub, err := parsePublicKey(alg, pemText)
		if err != nil {
			t.Fatalf("%s: parse: %v", alg, err)
		}
		if err := verifySignature(alg, pub, message, sig); err != nil {
			t.Errorf("%s: good signature: %v", alg, err)
		}
		flipped := []byte("eyJhIjoiYiJ8")
		if err := verifySignature(alg, pub, flipped, sig); err == nil {
			t.Errorf("%s: changed message verified", alg)
		}
	}
}

func TestMLDSAContextMustBeEmpty(t *testing.T) {
	key, pemText := newKey(t, algMLDSA87)
	message := []byte("eyJhIjoiYiJ9")
	sig, err := key.(*mldsa.PrivateKey).SignDeterministic(message, &mldsa.Options{Context: "lacrel"})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := parsePublicKey(algMLDSA87, pemText)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySignature(algMLDSA87, pub, message, sig); err == nil {
		t.Error("signature with a non-empty context verified")
	}
}

func TestParsePublicKeyRejectsWrongType(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mldsa65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	_, p384PEM := newKey(t, algP384)
	_, mldsaPEM := newKey(t, algMLDSA87)
	certPEM := strings.Replace(p384PEM, "PUBLIC KEY", "CERTIFICATE", 2)
	cases := map[string][2]string{
		"P-256 as P-384":     {algP384, publicPEM(t, p256.Public())},
		"ML-DSA-65 as 87":    {algMLDSA87, publicPEM(t, mldsa65.Public())},
		"P-384 as ML-DSA":    {algMLDSA87, p384PEM},
		"ML-DSA as P-384":    {algP384, mldsaPEM},
		"CERTIFICATE block":  {algP384, certPEM},
		"two PEM blocks":     {algP384, p384PEM + p384PEM},
		"empty":              {algP384, ""},
		"unknown algorithm":  {"RSA_SIGN_PSS_2048_SHA256", p384PEM},
		"text after the PEM": {algP384, p384PEM + "trailing"},
	}
	for name, c := range cases {
		if _, err := parsePublicKey(c[0], c[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKeyValidAtBoundaries(t *testing.T) {
	T := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	until := T.Add(time.Hour)
	k := &keyEntry{ValidFrom: T, ValidUntil: &until}
	for _, c := range []struct {
		at   time.Time
		want bool
	}{
		{T.Add(-time.Nanosecond), false},
		{T, true},
		{until.Add(-time.Nanosecond), true},
		{until, false},
	} {
		if got := k.validAt(c.at); got != c.want {
			t.Errorf("window: validAt(%v) = %v, want %v", c.at, got, c.want)
		}
	}

	revoked := T.Add(10 * time.Minute)
	k = &keyEntry{ValidFrom: T, ValidUntil: &until, RevokedAt: &revoked}
	if !k.validAt(revoked.Add(-time.Nanosecond)) {
		t.Error("revoked: valid just before revoked_at")
	}
	if k.validAt(revoked) {
		t.Error("revoked: valid at revoked_at")
	}

	k = &keyEntry{ValidFrom: T}
	if !k.validAt(T.AddDate(100, 0, 0)) {
		t.Error("open-ended key not valid later")
	}
}

func TestLoadKeyListUnreadable(t *testing.T) {
	_, p384PEM := newKey(t, algP384)
	good := keyListEntry("k1", algP384, p384PEM)
	with := func(k string, v any) map[string]any {
		e := map[string]any{}
		for key, val := range good {
			e[key] = val
		}
		e[k] = v
		return e
	}
	noValidFrom := with("kid", "k1")
	delete(noValidFrom, "valid_from")
	raw := func(s string) string {
		path := filepath.Join(t.TempDir(), "keys.json")
		if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pkg := copyPackage(t, northGolden(t))
	inPkg := filepath.Join(pkg, "keys.json")
	if err := os.WriteFile(inPkg, []byte(`{"keys":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := map[string]string{
		"missing file":     filepath.Join(t.TempDir(), "nope.json"),
		"unknown member":   writeKeyList(t, with("extra", 1)),
		"wrong-case top":   raw(`{"Keys":[]}`),
		"duplicate kid":    writeKeyList(t, good, with("valid_from", "2026-02-01T00:00:00Z")),
		"unknown alg":      writeKeyList(t, with("algorithm", "RSA_SIGN_PSS_2048_SHA256")),
		"bad PEM":          writeKeyList(t, with("public_key_pem", "not a key")),
		"no valid_from":    writeKeyList(t, noValidFrom),
		"duplicate key":    raw(`{"keys":[],"keys":[]}`),
		"bad time":         writeKeyList(t, with("valid_from", "yesterday")),
		"inside package":   inPkg,
		"not json":         raw(`{`),
		"keys not a list":  raw(`{"keys":{}}`),
		"no keys member":   raw(`{}`),
		"null keys member": raw(`{"keys":null}`),
		"kid with escape":  writeKeyList(t, with("kid", "p384\x1b[2J")),
		"kid with newline": writeKeyList(t, with("kid", "p384\nOK forged: 0 files")),
		"kid with bidi":    writeKeyList(t, with("kid", "p384\u202e")),
	}
	for name, path := range cases {
		_, err := loadKeyList("--signing-keys", path, pkg)
		var f *failure
		if !errors.As(err, &f) || f.code != 2 || f.file != "--signing-keys" {
			t.Errorf("%s: got %v, want exit-2 failure on --signing-keys", name, err)
		}
	}
}

func TestLoadKeyListOK(t *testing.T) {
	_, p384PEM := newKey(t, algP384)
	_, mldsaPEM := newKey(t, algMLDSA87)
	revoked := keyListEntry("m1", algMLDSA87, mldsaPEM)
	revoked["valid_until"] = "2027-01-01T00:00:00Z"
	revoked["revoked_at"] = "2026-06-01T00:00:00+02:00"
	path := writeKeyList(t, keyListEntry("p1", algP384, p384PEM), revoked)
	kl, err := loadKeyList("--signing-keys", path, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(kl.keys) != 2 || kl.byKid["p1"] == nil || kl.byKid["m1"] == nil {
		t.Fatalf("keys %v", kl.byKid)
	}
	if _, ok := kl.byKid["p1"].pub.(*ecdsa.PublicKey); !ok {
		t.Errorf("p1 pub %T", kl.byKid["p1"].pub)
	}
	if _, ok := kl.byKid["m1"].pub.(*mldsa.PublicKey); !ok {
		t.Errorf("m1 pub %T", kl.byKid["m1"].pub)
	}
	if r := kl.byKid["m1"].RevokedAt; r == nil || !r.Equal(time.Date(2026, 5, 31, 22, 0, 0, 0, time.UTC)) {
		t.Errorf("m1 revoked_at %v", r)
	}
}
