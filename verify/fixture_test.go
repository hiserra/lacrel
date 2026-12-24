package main

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Test kids, one per algorithm.
var testKid = map[string]string{algP384: "p384-test", algMLDSA87: "mldsa87-test"}

// signedOpts shapes a detached file. Zero values give a valid file.
type signedOpts struct {
	purpose          string   // default from the file name
	algs             []string // envelope entries; default {algP384, algMLDSA87}
	listAlgs         []string // keys in the key list; default algs
	mutate           func(*envelope)
	mutateAfterStamp bool           // run mutate after the token is made
	payload          map[string]any // added to or replacing payload fields
	keyWindow        func(alg string) (from time.Time, until, revoked *time.Time)
}

// testSigner holds one key per algorithm, its key list and a test TSA,
// so several detached files can share them.
type testSigner struct {
	keys     map[string]crypto.Signer
	tsa      *testTSA
	now      time.Time
	keysFile string
	tsaFile  string
}

func (o signedOpts) envelopeAlgs() []string {
	if o.algs == nil {
		return []string{algP384, algMLDSA87}
	}
	return o.algs
}

func newTestSigner(t *testing.T, o signedOpts) *testSigner {
	t.Helper()
	s := &testSigner{keys: map[string]crypto.Signer{}, tsa: newTestTSA(t), now: time.Now().UTC().Truncate(time.Second)}
	listAlgs := o.listAlgs
	if listAlgs == nil {
		listAlgs = o.envelopeAlgs()
	}
	var entries []map[string]any
	for _, alg := range listAlgs {
		key, pemText := newKey(t, alg)
		s.keys[alg] = key
		from, until, revoked := s.now.Add(-time.Hour), (*time.Time)(nil), (*time.Time)(nil)
		if o.keyWindow != nil {
			from, until, revoked = o.keyWindow(alg)
		}
		e := keyListEntry(testKid[alg], alg, pemText)
		e["valid_from"] = from.Format(time.RFC3339Nano)
		if until != nil {
			e["valid_until"] = until.Format(time.RFC3339Nano)
		}
		if revoked != nil {
			e["revoked_at"] = revoked.Format(time.RFC3339Nano)
		}
		entries = append(entries, e)
	}
	s.keysFile = writeKeyList(t, entries...)
	s.tsaFile = s.tsa.rootsFile(t)
	return s
}

// write signs a detached file called name into pkg.
func (s *testSigner) write(t *testing.T, pkg, name string, o signedOpts) {
	t.Helper()
	manifestBytes, err := os.ReadFile(filepath.Join(pkg, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Package string `json:"package"`
	}
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		t.Fatal(err)
	}
	purpose := o.purpose
	if purpose == "" {
		purpose = map[string]string{"signature.json": "package-signature", "notary-receipt.json": "notary-receipt"}[name]
	}
	digest := sha256.Sum256(manifestBytes)
	fields := map[string]any{"purpose": purpose, "manifest_sha256": hex.EncodeToString(digest[:]), "package": m.Package}
	for k, v := range o.payload {
		fields[k] = v
	}
	payloadJSON, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	e := &envelope{Spec: envelopeSpec, PayloadB64: base64.RawURLEncoding.EncodeToString(payloadJSON)}
	for _, alg := range o.envelopeAlgs() {
		key := s.keys[alg]
		if key == nil { // an algorithm with no key in the list
			key, _ = newKey(t, alg)
		}
		sig := sign(t, alg, key, []byte(e.PayloadB64))
		e.Signatures = append(e.Signatures, sigEntry{Algorithm: alg, KeyID: testKid[alg], SignatureB64: base64.StdEncoding.EncodeToString(sig)})
	}
	if o.mutate != nil && !o.mutateAfterStamp {
		o.mutate(e)
	}
	e.TSATokenB64 = base64.StdEncoding.EncodeToString(s.tsa.stamp(t, e.canonicalWithoutToken(), s.now, crypto.SHA256))
	if o.mutate != nil && o.mutateAfterStamp {
		o.mutate(e)
	}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, name), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// signedPackage copies the north golden package and writes one detached
// file into it. It returns the package, the key list and the TSA root.
func signedPackage(t *testing.T, name string, o signedOpts) (pkg, keysFile, tsaFile string) {
	t.Helper()
	pkg = copyPackage(t, northGolden(t))
	s := newTestSigner(t, o)
	s.write(t, pkg, name, o)
	return pkg, s.keysFile, s.tsaFile
}
