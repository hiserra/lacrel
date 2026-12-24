package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Shared fixtures live with the Python tests: the writer produces them and
// every verifier must agree with them.
const (
	goldenDir = "../tests/golden"
	tamperDir = "../tests/tamper"
)

type tamperCase struct {
	Exit   int    `json:"exit"`
	Reason string `json:"reason"`
}

func goldenPackages(t *testing.T) []string {
	t.Helper()
	pkgs, err := filepath.Glob(filepath.Join(goldenDir, "*", "*"))
	if err != nil || len(pkgs) == 0 {
		t.Fatalf("no golden packages under %s (%v)", goldenDir, err)
	}
	return pkgs
}

func tamperCases(t *testing.T) map[string]tamperCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(tamperDir, "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]tamperCase{}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

// runCLI runs the verifier as the binary would and returns exit code, stdout, stderr.
func runCLI(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// copyPackage copies a package folder into a fresh temp dir and returns its path.
func copyPackage(t *testing.T, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), filepath.Base(src))
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func northGolden(t *testing.T) string {
	t.Helper()
	pkgs, _ := filepath.Glob(filepath.Join(goldenDir, "north", "*"))
	if len(pkgs) != 1 {
		t.Fatalf("want one north golden package, got %v", pkgs)
	}
	return pkgs[0]
}

func TestUsage(t *testing.T) {
	if code, _, _ := runCLI(); code != 2 {
		t.Errorf("no args: exit %d, want 2", code)
	}
	if code, _, _ := runCLI("a", "b"); code != 2 {
		t.Errorf("two args: exit %d, want 2", code)
	}
	if code, _, _ := runCLI("--witness-root", "x", "pkg"); code != 2 {
		t.Errorf("witness flag (not defined yet): exit %d, want 2", code)
	}
	code, out, _ := runCLI("--version")
	if code != 0 || strings.TrimSpace(out) != "lacrel-verify dev" {
		t.Errorf("--version: exit %d, out %q", code, out)
	}
}

func TestNotADirectory(t *testing.T) {
	code, _, errOut := runCLI(filepath.Join(t.TempDir(), "nope"))
	if code != 2 || !strings.HasPrefix(errOut, "FAIL ") {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
}
