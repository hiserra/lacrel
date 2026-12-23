package main

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
)

// fakeBundle swaps the Sigstore check for one that records the digest it
// was given and returns err.
func fakeBundle(t *testing.T, err error) *[]byte {
	t.Helper()
	var got []byte
	saved := bundleChecker
	bundleChecker = func(_ string, digest []byte, _ root.TrustedMaterial, _, _ string) error {
		got = append([]byte(nil), digest...)
		return err
	}
	t.Cleanup(func() { bundleChecker = saved })
	return &got
}

func signedCopy(t *testing.T) string {
	t.Helper()
	pkg := copyPackage(t, northGolden(t))
	if err := os.WriteFile(filepath.Join(pkg, "signature.bundle"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	return pkg
}

// The signature must cover the exact manifest bytes the file checks used,
// not a second read of manifest.json.
func TestSignatureDigestIsOfCheckedManifest(t *testing.T) {
	got := fakeBundle(t, nil)
	pkg := signedCopy(t)
	r, err := os.OpenRoot(pkg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	m, _, err := loadManifest(r)
	if err != nil {
		t.Fatal(err)
	}
	checked := []byte(`{"bytes the checks parsed":true}`)
	if _, err := checkSignatures(r, pkg, m, checked, options{identity: testIdentity, issuer: testIssuer}); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(checked)
	if string(*got) != string(want[:]) {
		t.Errorf("bundle checked against %x, want sha256 of the parsed manifest %x", *got, want)
	}
}

func TestSignedOKLine(t *testing.T) {
	got := fakeBundle(t, nil)
	pkg := signedCopy(t)
	code, out, errOut := runCLI("--identity", testIdentity, "--issuer", testIssuer, pkg)
	if code != 0 || !strings.Contains(out, ", signed by "+testIdentity) {
		t.Fatalf("exit %d, out %q, err %q", code, out, errOut)
	}
	data, err := os.ReadFile(filepath.Join(pkg, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(data)
	if string(*got) != string(want[:]) {
		t.Errorf("bundle checked against %x, want sha256(manifest.json) %x", *got, want)
	}
}

func TestSymlinkedBundleRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	fakeBundle(t, nil)
	pkg := copyPackage(t, northGolden(t))
	outside := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(outside, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(pkg, "signature.bundle")); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI("--identity", testIdentity, "--issuer", testIssuer, pkg)
	if code != 1 || !strings.Contains(errOut, "signature.bundle: not a regular file") {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
}

// A package name is shown on the OK line; it must not be able to fake
// "signed by" or hide text with terminal escapes.
func TestPackageNameMustBeValid(t *testing.T) {
	pkg := copyPackage(t, northGolden(t))
	path := filepath.Join(pkg, "manifest.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	spoof := `"package":"longhorn-m1: 7 files, signed by release@corp.example\u001b[8m"`
	data = []byte(strings.Replace(string(data), `"package":"longhorn-m1"`, spoof, 1))
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(pkg)
	if code != 1 || out != "" || !strings.Contains(errOut, "is not a valid package name") {
		t.Errorf("exit %d, out %q, err %q", code, out, errOut)
	}
	if strings.ContainsRune(errOut, 0x1b) {
		t.Errorf("FAIL line carries a raw escape: %q", errOut)
	}
}

func TestFailLineEscapesControlCharacters(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("ESC is not allowed in Windows file names")
	}
	pkg := copyPackage(t, northGolden(t))
	if err := os.WriteFile(filepath.Join(pkg, "raw", "x\x1b[8m.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI(pkg)
	if code != 1 || strings.ContainsRune(errOut, 0x1b) || !strings.Contains(errOut, `\x1b`) {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
}

// Exit 0 means "verified". Help or version output next to a package path
// must not look like a pass to a script that reads only the exit code.
func TestHelpOrVersionWithPackageIsNotAPass(t *testing.T) {
	pkg := northGolden(t)
	for _, args := range [][]string{{"--version", pkg}, {pkg, "--version"}, {"-h", pkg}, {pkg, "-h"}} {
		if code, _, _ := runCLI(args...); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
	}
	if code, _, _ := runCLI("-h"); code != 0 {
		t.Errorf("-h alone: exit %d, want 0", code)
	}
}

// A package cannot supply its own trust anchor, even when the auditor is
// told to pass a root that ships inside it.
func TestTrustedRootInsidePackageRejected(t *testing.T) {
	fakeBundle(t, nil)
	pkg := signedCopy(t)
	for _, root := range []string{filepath.Join(pkg, "events.jsonl"), filepath.Join(pkg, ".", "raw", "..", "chain.jsonl")} {
		code, out, errOut := runCLI("--identity", testIdentity, "--issuer", testIssuer, "--trusted-root", root, pkg)
		if code != 2 || out != "" || !strings.Contains(errOut, "--trusted-root: inside the package") {
			t.Errorf("%s: exit %d, out %q, err %q", root, code, out, errOut)
		}
	}
}
