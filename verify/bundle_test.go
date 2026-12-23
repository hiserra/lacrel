package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
)

const (
	testIdentity = "ci@example.test"
	testIssuer   = "https://issuer.example.test"
)

func TestVerifyEntity(t *testing.T) {
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(`{"package":"test"}`)
	entity, err := vs.Sign(testIdentity, testIssuer, data)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if err := verifyEntity(entity, vs, digest[:], testIssuer, testIdentity); err != nil {
		t.Errorf("good signature: %v", err)
	}
	if err := verifyEntity(entity, vs, digest[:], testIssuer, "someone@example.test"); err == nil {
		t.Error("wrong identity accepted")
	}
	other := sha256.Sum256([]byte("other bytes"))
	if err := verifyEntity(entity, vs, other[:], testIssuer, testIdentity); err == nil {
		t.Error("wrong artifact accepted")
	}
}

func TestCheckBundleRealFile(t *testing.T) {
	tr, err := root.NewTrustedRootFromPath("testdata/sigstore/scaffolding.json")
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := hex.DecodeString("bc103b4a84971ef6459b294a2b98568a2bfb72cded09d4acd1e16366a401f95b")
	bundle := "testdata/sigstore/othername.sigstore.json"
	if err := checkBundle(bundle, digest, tr, "http://oidc.local:8080", "foo!oidc.local"); err != nil {
		t.Errorf("real bundle: %v", err)
	}
	if err := checkBundle(bundle, digest, tr, "http://oidc.local:8080", "bar!oidc.local"); err == nil {
		t.Error("wrong identity accepted")
	}
}

func TestEmbeddedRootLoads(t *testing.T) {
	tm, err := loadTrustedRoot("")
	if err != nil {
		t.Fatal(err)
	}
	if len(tm.FulcioCertificateAuthorities()) == 0 {
		t.Error("embedded root has no Fulcio CA")
	}
}

func TestBundleNeedsIdentity(t *testing.T) {
	pkg := copyPackage(t, northGolden(t))
	if err := os.WriteFile(filepath.Join(pkg, "signature.bundle"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI(pkg)
	if code != 1 || !strings.Contains(errOut, "signature.bundle: --identity and --issuer are required") {
		t.Errorf("no flags: exit %d, stderr %q", code, errOut)
	}
	code, _, errOut = runCLI("--identity", testIdentity, "--issuer", testIssuer, pkg)
	if code != 1 || !strings.HasPrefix(errOut, "FAIL signature.bundle:") {
		t.Errorf("bad bundle: exit %d, stderr %q", code, errOut)
	}
}

func TestRequireSignature(t *testing.T) {
	code, _, errOut := runCLI("--require-signature", northGolden(t))
	if code != 1 || !strings.Contains(errOut, "signature.bundle: missing (--require-signature)") {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
}

func TestBadTrustedRoot(t *testing.T) {
	pkg := copyPackage(t, northGolden(t))
	if err := os.WriteFile(filepath.Join(pkg, "signature.bundle"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI("--identity", testIdentity, "--issuer", testIssuer,
		"--trusted-root", filepath.Join(t.TempDir(), "nonexistent.json"), pkg)
	if code != 2 {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
}

func TestPartTwoInputsFailClosed(t *testing.T) {
	for _, name := range []string{"signature.json", "notary-receipt.json"} {
		pkg := copyPackage(t, northGolden(t))
		if err := os.WriteFile(filepath.Join(pkg, name), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, _, errOut := runCLI(pkg)
		if code != 1 || !strings.Contains(errOut, name+": not supported") {
			t.Errorf("%s: exit %d, stderr %q", name, code, errOut)
		}
	}

	pkg := copyPackage(t, northGolden(t))
	path := filepath.Join(pkg, "manifest.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	m["witness_required"] = true
	data, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI(pkg)
	if code != 1 || !strings.Contains(errOut, "witness_required is not supported") {
		t.Errorf("witness_required: exit %d, stderr %q", code, errOut)
	}
}
