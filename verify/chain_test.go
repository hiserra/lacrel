package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGoldenAndTamper(t *testing.T) {
	for _, pkg := range goldenPackages(t) {
		code, out, errOut := runCLI(pkg)
		if code != 0 || !strings.HasPrefix(out, "OK longhorn-m1: ") {
			t.Errorf("%s: exit %d, out %q, err %q", pkg, code, out, errOut)
		}
	}
	for name, c := range tamperCases(t) {
		code, _, errOut := runCLI(filepath.Join(tamperDir, name))
		if code != c.Exit || !strings.Contains(errOut, c.Reason) {
			t.Errorf("%s: exit %d stderr %q, want exit %d containing %q", name, code, errOut, c.Exit, c.Reason)
		}
	}
}

func TestGenesis(t *testing.T) {
	if genesis != "bff8aab73642ad6c252f676cbe4d719d54f9566220452eb99e3d32c599973f80" {
		t.Errorf("genesis = %s", genesis)
	}
}

func TestChainLongLine(t *testing.T) {
	line := fmt.Sprintf(`{"event_id":"e1","raw_ref":"raw/test/e1.json","target":"%s"}`, strings.Repeat("x", 100_000))
	pkg := writePackage(t, [][]byte{[]byte(line)})
	if code, _, errOut := runCLI(pkg); code != 0 {
		t.Errorf("exit %d, %s", code, errOut)
	}
}

func TestNoEvents(t *testing.T) {
	pkg := writePackage(t, nil)
	code, _, errOut := runCLI(pkg)
	if code != 1 || !strings.Contains(errOut, "events.jsonl: no events") {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
}

// writePackage builds a consistent package from event lines (no trailing
// newline), using the spec's formulas independently of the code under test.
func writePackage(t *testing.T, lines [][]byte) string {
	t.Helper()
	pkg := t.TempDir()
	put := func(rel string, data []byte) {
		p := filepath.Join(pkg, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sum := sha256.Sum256([]byte("agent-evidence-v0"))
	prev := hex.EncodeToString(sum[:])
	var events, chain []byte
	for _, line := range lines {
		var ev struct {
			EventID string `json:"event_id"`
			RawRef  string `json:"raw_ref"`
		}
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatal(err)
		}
		put(ev.RawRef, []byte("{}\n"))
		h := sha256.Sum256(append([]byte(prev), line...))
		next := hex.EncodeToString(h[:])
		events = append(append(events, line...), '\n')
		chain = append(chain, fmt.Sprintf(`{"event_id":"%s","hash":"%s","prev_hash":"%s"}`+"\n", ev.EventID, next, prev)...)
		prev = next
	}
	put("events.jsonl", events)
	put("chain.jsonl", chain)

	files := map[string]fileEntry{}
	var total int64
	err := filepath.WalkDir(pkg, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(pkg, p)
		h := sha256.Sum256(data)
		files[filepath.ToSlash(rel)] = fileEntry{Bytes: int64(len(data)), SHA256: hex.EncodeToString(h[:])}
		total += int64(len(data))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	m, err := json.Marshal(manifest{Algorithm: "sha256", Files: files, FileCount: int64(len(files)),
		TotalBytes: total, EventCount: int64(len(lines)), ChainTip: prev, Package: "test"})
	if err != nil {
		t.Fatal(err)
	}
	put("manifest.json", m)
	return pkg
}
