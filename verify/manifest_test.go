package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestGoldenManifestsPass(t *testing.T) {
	for _, pkg := range goldenPackages(t) {
		r, err := os.OpenRoot(pkg)
		if err != nil {
			t.Fatal(err)
		}
		m, _, err := loadManifest(r)
		if err != nil {
			t.Fatalf("%s: %v", pkg, err)
		}
		if err := checkFiles(r, m); err != nil {
			t.Errorf("%s: %v", pkg, err)
		}
		r.Close()
	}
}

func TestManifestTamperCases(t *testing.T) {
	cases := tamperCases(t)
	for _, name := range []string{"event-edited", "file-added", "file-removed",
		"manifest-unsafe-path", "manifest-not-json", "manifest-missing"} {
		c, ok := cases[name]
		if !ok {
			t.Fatalf("cases.json has no %s", name)
		}
		code, _, errOut := runCLI(filepath.Join(tamperDir, name))
		if code != c.Exit || !strings.Contains(errOut, c.Reason) {
			t.Errorf("%s: exit %d stderr %q, want exit %d containing %q", name, code, errOut, c.Exit, c.Reason)
		}
	}
}

func TestPackagePathForms(t *testing.T) {
	abs, err := filepath.Abs(northGolden(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, arg := range []string{abs, abs + string(filepath.Separator)} {
		if code, _, errOut := runCLI(arg); code != 0 {
			t.Errorf("%q: exit %d, %s", arg, code, errOut)
		}
	}
	t.Chdir(abs)
	if code, _, errOut := runCLI("."); code != 0 {
		t.Errorf(`".": exit %d, %s`, code, errOut)
	}
}

func TestSubfolderSignatureNameIsHashed(t *testing.T) {
	pkg := copyPackage(t, northGolden(t))
	if err := os.WriteFile(filepath.Join(pkg, "raw", "signature.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI(pkg)
	if code != 1 || !strings.Contains(errOut, "raw/signature.json: not in manifest") {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
}

func TestTopFolderSignatureFilesSkipped(t *testing.T) {
	pkg := copyPackage(t, northGolden(t))
	if err := os.WriteFile(filepath.Join(pkg, "signature.bundle"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(pkg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	m, _, err := loadManifest(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkFiles(r, m); err != nil {
		t.Errorf("checkFiles: %v", err)
	}
}

func TestSymlinkRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	pkg := copyPackage(t, northGolden(t))
	outside := filepath.Join(t.TempDir(), "secret.json")
	if err := os.WriteFile(outside, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(pkg, "raw", "link.json")); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI(pkg)
	if code != 1 || !strings.Contains(errOut, "raw/link.json: not a regular file") {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
}
