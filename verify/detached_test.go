package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validEnvelope = `{"spec":"lacrel-signature-v1","payload_b64":"eyJhIjoiYiJ9",` +
	`"signatures":[{"algorithm":"EC_SIGN_P384_SHA384","key_id":"k1","signature_b64":"AAEC"}],` +
	`"tsa_token_b64":"AA=="}`

func TestCanonicalMatchesRFC8785(t *testing.T) {
	e := &envelope{
		Spec:       "lacrel-signature-v1",
		PayloadB64: "eyJhIjoiYiJ9",
		Signatures: []sigEntry{{
			Algorithm:    "EC_SIGN_P384_SHA384",
			KeyID:        "k\u00e9y\"\\\u001f</>\u2028\u007f",
			SignatureB64: "AAEC+/8=",
		}},
		TSATokenB64: "AA==",
	}
	// Python rfc8785.dumps of the same envelope without tsa_token_b64.
	want, err := hex.DecodeString("7b227061796c6f61645f623634223a2265794a68496a6f6959694a39222c227369676e617475726573223a5b7b22616c676f726974686d223a2245435f5349474e5f503338345f534841333834222c226b65795f6964223a226bc3a9795c225c5c5c75303031663c2f3ee280a87f222c227369676e61747572655f623634223a22414145432b2f383d227d5d2c2273706563223a226c616372656c2d7369676e61747572652d7631227d")
	if err != nil {
		t.Fatal(err)
	}
	if got := e.canonicalWithoutToken(); !bytes.Equal(got, want) {
		t.Errorf("got  %s\nwant %s", got, want)
	}

	e.Signatures[0].KeyID = "\b\f\n\r\t\u0001"
	got := string(e.canonicalWithoutToken())
	if !strings.Contains(got, `"key_id":"\b\f\n\r\t\u0001"`) {
		t.Errorf("control escapes: %s", got)
	}
}

func TestParseEnvelopeRejects(t *testing.T) {
	cases := map[string]string{
		"empty object":       `{}`,
		"unknown member":     strings.Replace(validEnvelope, `"spec"`, `"extra":1,"spec"`, 1),
		"wrong-case key":     strings.Replace(validEnvelope, `"spec"`, `"Spec"`, 1),
		"duplicate key":      strings.Replace(validEnvelope, `{"spec":"lacrel-signature-v1",`, `{"spec":"lacrel-signature-v1","spec":"lacrel-signature-v1",`, 1),
		"other spec":         strings.Replace(validEnvelope, `lacrel-signature-v1`, `lacrel-signature-v2`, 1),
		"no signatures":      strings.Replace(validEnvelope, `[{"algorithm":"EC_SIGN_P384_SHA384","key_id":"k1","signature_b64":"AAEC"}]`, `[]`, 1),
		"entry missing kid":  strings.Replace(validEnvelope, `"key_id":"k1",`, ``, 1),
		"empty payload":      strings.Replace(validEnvelope, `"eyJhIjoiYiJ9"`, `""`, 1),
		"no tsa token":       strings.Replace(validEnvelope, `,"tsa_token_b64":"AA=="`, ``, 1),
		"null tsa token":     strings.Replace(validEnvelope, `"AA=="`, `null`, 1),
		"array":              `[]`,
		"truncated":          `{`,
		"entry unknown key":  strings.Replace(validEnvelope, `"key_id":"k1",`, `"key_id":"k1","kid":"k1",`, 1),
		"signatures is null": strings.Replace(validEnvelope, `[{"algorithm":"EC_SIGN_P384_SHA384","key_id":"k1","signature_b64":"AAEC"}]`, `null`, 1),
	}
	if _, err := parseEnvelope([]byte(validEnvelope)); err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}
	for name, data := range cases {
		if _, err := parseEnvelope([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseEnvelopeAcceptsWhitespace(t *testing.T) {
	pretty := strings.NewReplacer(`{"`, "{\r\n  \"", `","`, "\",\r\n  \"", `":`, `" : `).Replace(validEnvelope)
	a, err := parseEnvelope([]byte(validEnvelope))
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseEnvelope([]byte(pretty))
	if err != nil {
		t.Fatalf("pretty envelope: %v\n%s", err, pretty)
	}
	if !bytes.Equal(a.canonicalWithoutToken(), b.canonicalWithoutToken()) {
		t.Error("canonical form depends on whitespace")
	}
}

func TestDecodePayload(t *testing.T) {
	raw := []byte(`{"purpose":"package-signature","manifest_sha256":"ab","package":"p","witnessed_at":"x"}`)
	for _, enc := range []*base64.Encoding{base64.URLEncoding, base64.RawURLEncoding} {
		p, err := decodePayload(enc.EncodeToString(raw))
		if err != nil {
			t.Fatal(err)
		}
		if p.Purpose != "package-signature" || p.ManifestSHA256 != "ab" || p.Package != "p" {
			t.Errorf("got %+v", p)
		}
	}

	// Standard base64 (with + or /) is not base64url.
	std := base64.StdEncoding.EncodeToString([]byte(`{"purpose":">>>???"}`))
	if !strings.ContainsAny(std, "+/") {
		t.Fatalf("test payload %q has no + or /", std)
	}
	bad := map[string]string{
		"standard alphabet": std,
		"array":             base64.RawURLEncoding.EncodeToString([]byte(`[]`)),
		"null":              base64.RawURLEncoding.EncodeToString([]byte(`null`)),
		"number purpose":    base64.RawURLEncoding.EncodeToString([]byte(`{"purpose":1}`)),
		"duplicate purpose": base64.RawURLEncoding.EncodeToString([]byte(`{"purpose":"a","purpose":"b"}`)),
		"not base64":        "!!!",
	}
	for name, b64 := range bad {
		if _, err := decodePayload(b64); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func signingArgs(keys, tsa, pkg string) []string {
	return []string{"--signing-keys", keys, "--tsa-root", tsa, pkg}
}

// expectFail runs the verifier and wants exit code with every part in stderr.
func expectFail(t *testing.T, code int, args []string, parts ...string) {
	t.Helper()
	got, out, errOut := runCLI(args...)
	if got != code {
		t.Errorf("exit %d, want %d; stdout %q stderr %q", got, code, out, errOut)
		return
	}
	for _, p := range parts {
		if !strings.Contains(errOut, p) {
			t.Errorf("stderr %q does not contain %q", errOut, p)
		}
	}
}

func TestDetachedSignatureOK(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "signature.json", signedOpts{})
	code, out, errOut := runCLI(signingArgs(keys, tsa, pkg)...)
	if code != 0 || !strings.Contains(out, ", signed by p384-test + mldsa87-test at 20") || !strings.HasSuffix(strings.TrimSpace(out), "Z") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestDetachedReceiptOK(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "notary-receipt.json", signedOpts{})
	code, out, errOut := runCLI("--notary-keys", keys, "--tsa-root", tsa, pkg)
	if code != 0 || !strings.Contains(out, ", witnessed by p384-test + mldsa87-test at ") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestDetachedBothFiles(t *testing.T) {
	pkg := copyPackage(t, northGolden(t))
	s := newTestSigner(t, signedOpts{})
	s.write(t, pkg, "signature.json", signedOpts{})
	s.write(t, pkg, "notary-receipt.json", signedOpts{})
	code, out, errOut := runCLI("--signing-keys", s.keysFile, "--notary-keys", s.keysFile, "--tsa-root", s.tsaFile, pkg)
	signed, witnessed := strings.Index(out, "signed by p384-test"), strings.Index(out, "witnessed by p384-test")
	if code != 0 || signed < 0 || witnessed < signed {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestDetachedInputsRequired(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "signature.json", signedOpts{})
	expectFail(t, 1, []string{"--tsa-root", tsa, pkg}, "signature.json: --signing-keys is required")
	expectFail(t, 1, []string{"--signing-keys", keys, pkg}, "signature.json: --tsa-root is required")
	receipt, keys2, tsa2 := signedPackage(t, "notary-receipt.json", signedOpts{})
	expectFail(t, 1, signingArgs(keys2, tsa2, receipt), "notary-receipt.json: --notary-keys is required")
}

func TestDetachedInputsInsidePackage(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "signature.json", signedOpts{})
	// A file the package already holds, so "nothing added" still passes.
	in := filepath.Join(pkg, ".", "raw", "..", "events.jsonl")
	expectFail(t, 2, signingArgs(in, tsa, pkg), "--signing-keys: inside the package")
	expectFail(t, 2, signingArgs(keys, in, pkg), "--tsa-root: inside the package")
}

func TestDetachedTokenImprint(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "signature.json", signedOpts{
		mutateAfterStamp: true,
		mutate:           func(e *envelope) { e.Signatures = e.Signatures[:1] },
	})
	expectFail(t, 1, signingArgs(keys, tsa, pkg), "signature.json: tsa_token_b64:", "don't match")
}

func TestDetachedTokenOtherTSA(t *testing.T) {
	pkg, keys, _ := signedPackage(t, "signature.json", signedOpts{})
	other := newTestTSA(t).rootsFile(t)
	expectFail(t, 1, signingArgs(keys, other, pkg), "signature.json: tsa_token_b64:")
}

func TestDetachedUnknownAlgorithm(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "signature.json", signedOpts{mutate: func(e *envelope) {
		e.Signatures = append(e.Signatures, sigEntry{Algorithm: "PQ_SIGN_SLH_DSA", KeyID: "slh", SignatureB64: "AAAA"})
	}})
	expectFail(t, 1, signingArgs(keys, tsa, pkg), "signature.json: unknown algorithm PQ_SIGN_SLH_DSA")
}

func TestDetachedKeyNotListed(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "signature.json", signedOpts{mutate: func(e *envelope) { e.Signatures[0].KeyID = "nobody" }})
	expectFail(t, 1, signingArgs(keys, tsa, pkg), "key_id nobody is not in the key list")
}

func TestDetachedKeyAlgorithmMismatch(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "signature.json", signedOpts{mutate: func(e *envelope) { e.Signatures[0].KeyID = "mldsa87-test" }})
	expectFail(t, 1, signingArgs(keys, tsa, pkg), "key_id mldsa87-test is a PQ_SIGN_ML_DSA_87 key, entry says EC_SIGN_P384_SHA384")
}

// window returns a keyWindow that gives alg [from, until) and revoked, and
// every other key the default [now-1h, open).
func window(now time.Time, alg string, from time.Duration, until, revoked *time.Duration) func(string) (time.Time, *time.Time, *time.Time) {
	at := func(d *time.Duration) *time.Time {
		if d == nil {
			return nil
		}
		v := now.Add(*d)
		return &v
	}
	return func(a string) (time.Time, *time.Time, *time.Time) {
		if a != alg {
			return now.Add(-time.Hour), nil, nil
		}
		return now.Add(from), at(until), at(revoked)
	}
}

func dur(d time.Duration) *time.Duration { return &d }

// The signer's clock is "now" truncated to the second; the window helper
// uses the same value, read through a signer made first.
func signedWithWindow(t *testing.T, o signedOpts, alg string, from time.Duration, until, revoked *time.Duration) (string, string, string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	o.keyWindow = window(now, alg, from, until, revoked)
	pkg := copyPackage(t, northGolden(t))
	s := newTestSigner(t, o)
	s.now = now
	s.write(t, pkg, "signature.json", o)
	return pkg, s.keysFile, s.tsaFile
}

func TestDetachedKeyExpired(t *testing.T) {
	pkg, keys, tsa := signedWithWindow(t, signedOpts{}, algP384, -2*time.Hour, dur(-time.Hour), nil)
	expectFail(t, 1, signingArgs(keys, tsa, pkg), "key_id p384-test was not valid at ")
}

func TestDetachedKeyRevoked(t *testing.T) {
	pkg, keys, tsa := signedWithWindow(t, signedOpts{}, algP384, -2*time.Hour, nil, dur(-time.Minute))
	expectFail(t, 1, signingArgs(keys, tsa, pkg), "key_id p384-test was not valid at ")
}

func TestDetachedOldKeyStillValid(t *testing.T) {
	pkg, keys, tsa := signedWithWindow(t, signedOpts{}, algP384, -2*time.Hour, dur(time.Second), nil)
	if code, out, errOut := runCLI(signingArgs(keys, tsa, pkg)...); code != 0 {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestDetachedBadSignature(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "signature.json", signedOpts{mutate: func(e *envelope) {
		sig, _ := base64.StdEncoding.DecodeString(e.Signatures[1].SignatureB64)
		sig[10] ^= 1
		e.Signatures[1].SignatureB64 = base64.StdEncoding.EncodeToString(sig)
	}})
	expectFail(t, 1, signingArgs(keys, tsa, pkg), "signature.json: signature by mldsa87-test does not verify")
}

func TestDetachedDowngrade(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "signature.json", signedOpts{algs: []string{algP384}, listAlgs: []string{algP384, algMLDSA87}})
	expectFail(t, 1, signingArgs(keys, tsa, pkg), "no PQ_SIGN_ML_DSA_87 signature, but key mldsa87-test was valid at ")
}

func TestDetachedDowngradeRetiredKeyOK(t *testing.T) {
	o := signedOpts{algs: []string{algP384}, listAlgs: []string{algP384, algMLDSA87}}
	pkg, keys, tsa := signedWithWindow(t, o, algMLDSA87, -2*time.Hour, dur(-time.Hour), nil)
	if code, out, errOut := runCLI(signingArgs(keys, tsa, pkg)...); code != 0 {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestDetachedPurposeSwap(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "signature.json", signedOpts{purpose: "notary-receipt"})
	expectFail(t, 1, signingArgs(keys, tsa, pkg), `signature.json: purpose "notary-receipt" is not "package-signature"`)
}

func TestDetachedManifestDigest(t *testing.T) {
	other := sha256.Sum256([]byte("other"))
	pkg, keys, tsa := signedPackage(t, "signature.json", signedOpts{payload: map[string]any{"manifest_sha256": hex.EncodeToString(other[:])}})
	expectFail(t, 1, signingArgs(keys, tsa, pkg), "signature.json: manifest_sha256 does not match manifest.json")

	pkg = copyPackage(t, northGolden(t))
	data, err := os.ReadFile(filepath.Join(pkg, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	right := sha256.Sum256(data)
	s := newTestSigner(t, signedOpts{})
	s.write(t, pkg, "signature.json", signedOpts{payload: map[string]any{"manifest_sha256": strings.ToUpper(hex.EncodeToString(right[:]))}})
	expectFail(t, 1, signingArgs(s.keysFile, s.tsaFile, pkg), "manifest_sha256 does not match manifest.json")
}

func TestDetachedPackageName(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "signature.json", signedOpts{payload: map[string]any{"package": "other"}})
	expectFail(t, 1, signingArgs(keys, tsa, pkg), `signature.json: package "other" does not match manifest.json`)
}

func TestDetachedReformattedEnvelope(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "signature.json", signedOpts{})
	path := filepath.Join(pkg, "signature.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	pretty, err := json.Marshal(v, jsontext.WithIndent("  "))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.ReplaceAll(pretty, []byte("\n"), []byte("\r\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := runCLI(signingArgs(keys, tsa, pkg)...); code != 0 {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestDetachedNotAnEnvelope(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "signature.json", signedOpts{})
	path := filepath.Join(pkg, "signature.json")
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	expectFail(t, 1, signingArgs(keys, tsa, pkg), "signature.json: not a lacrel-signature-v1 envelope")
	if err := os.WriteFile(path, bytes.Repeat([]byte(" "), 300<<10), 0o644); err != nil {
		t.Fatal(err)
	}
	expectFail(t, 1, signingArgs(keys, tsa, pkg), "signature.json: not a lacrel-signature-v1 envelope: over 256 KiB")
}

func TestDetachedKeyListUnreadable(t *testing.T) {
	pkg, _, tsa := signedPackage(t, "signature.json", signedOpts{})
	expectFail(t, 2, signingArgs(filepath.Join(t.TempDir(), "nope.json"), tsa, pkg), "--signing-keys:")
}

func TestRequireSignatureAcceptsSignatureJSON(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "signature.json", signedOpts{})
	if code, out, errOut := runCLI(append([]string{"--require-signature"}, signingArgs(keys, tsa, pkg)...)...); code != 0 {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	expectFail(t, 1, []string{"--require-signature", northGolden(t)}, "--require-signature: no signature.bundle or signature.json")
}

func TestRequireNotaryReceipt(t *testing.T) {
	pkg, keys, tsa := signedPackage(t, "notary-receipt.json", signedOpts{})
	if code, out, errOut := runCLI("--require-notary-receipt", "--notary-keys", keys, "--tsa-root", tsa, pkg); code != 0 {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	expectFail(t, 1, []string{"--require-notary-receipt", northGolden(t)}, "--require-notary-receipt: no notary-receipt.json")
}
