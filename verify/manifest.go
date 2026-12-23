package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
)

// excluded are the top-folder paths manifest.json never lists: the manifest
// itself and the signatures added after sealing. The same names in a
// subfolder are ordinary files.
var excluded = []string{"manifest.json", "signature.bundle", "signature.json", "notary-receipt.json"}

type fileEntry struct {
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type manifest struct {
	Algorithm       string               `json:"algorithm"`
	Files           map[string]fileEntry `json:"files"`
	FileCount       int64                `json:"file_count"`
	TotalBytes      int64                `json:"total_bytes"`
	EventCount      int64                `json:"event_count"`
	ChainTip        string               `json:"chain_tip"`
	Package         string               `json:"package"`
	WitnessRequired bool                 `json:"witness_required"`
}

var requiredKeys = []string{"algorithm", "files", "file_count", "total_bytes", "chain_tip", "event_count", "package"}

// packageName is the writer's rule (src/lacrel/package.py). The name is
// printed on the OK line, so nothing else may pass.
var packageName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// loadManifest reads manifest.json once and returns it with the exact bytes
// it was parsed from, so a signature is checked over what was checked.
// Keys match exactly (encoding/json/v2), as in RFC 8785 readers: a key that
// differs only in case is an unknown key, and a duplicate key is an error.
// Anything that stops the verifier from starting is exit 2.
func loadManifest(r *os.Root) (*manifest, []byte, error) {
	data, err := r.ReadFile("manifest.json")
	if err != nil {
		return nil, nil, unreadable("manifest.json", fmt.Sprintf("unreadable (%v)", err))
	}
	var keys map[string]jsontext.Value
	if err := json.Unmarshal(data, &keys); err != nil {
		return nil, nil, unreadable("manifest.json", fmt.Sprintf("unreadable (%v)", err))
	}
	for _, k := range requiredKeys {
		if _, ok := keys[k]; !ok {
			return nil, nil, unreadable("manifest.json", fmt.Sprintf("unreadable (no %q)", k))
		}
	}
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, nil, unreadable("manifest.json", fmt.Sprintf("unreadable (%v)", err))
	}
	if m.Algorithm != "sha256" {
		return nil, nil, fail("manifest.json", fmt.Sprintf("algorithm %s is not sha256", m.Algorithm))
	}
	if !packageName.MatchString(m.Package) {
		return nil, nil, fail("manifest.json", fmt.Sprintf("package %q is not a valid package name", m.Package))
	}
	return &m, data, nil
}

// safePath reports whether a manifest path stays inside the package on
// every OS: slash-separated, relative, no "." or ".." parts, no "\" or ":".
func safePath(p string) bool {
	return p != "." && fs.ValidPath(p) && !strings.ContainsAny(p, `\:`)
}

// checkFiles confirms the tree holds exactly the listed files with the
// listed sizes and hashes. Order: unsafe paths, non-regular files, missing,
// not in manifest, size mismatch, sha256 mismatch; each sorted by path.
func checkFiles(r *os.Root, m *manifest) error {
	listed := slices.Sorted(maps.Keys(m.Files))
	for _, p := range listed {
		if !safePath(p) {
			return fail(p, "unsafe path in manifest")
		}
	}

	present := map[string]bool{}
	err := fs.WalkDir(r.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fail(p, fmt.Sprintf("unreadable (%v)", err))
		}
		switch {
		case p == "." || d.IsDir():
			return nil
		case !d.Type().IsRegular():
			return fail(p, "not a regular file")
		case slices.Contains(excluded, p):
			return nil
		}
		present[p] = true
		return nil
	})
	if err != nil {
		var f *failure
		if errors.As(err, &f) {
			return f
		}
		return fail(".", err.Error())
	}

	for _, p := range listed {
		if !present[p] {
			return fail(p, "missing")
		}
	}
	for _, p := range slices.Sorted(maps.Keys(present)) {
		if _, ok := m.Files[p]; !ok {
			return fail(p, "not in manifest")
		}
	}

	var sizeBad, shaBad []string
	for _, p := range listed {
		size, sum, err := hashFile(r, p)
		if err != nil {
			return fail(p, fmt.Sprintf("unreadable (%v)", err))
		}
		want := m.Files[p]
		if size != want.Bytes {
			sizeBad = append(sizeBad, p)
		}
		if sum != want.SHA256 {
			shaBad = append(shaBad, p)
		}
	}
	if len(sizeBad) > 0 {
		return fail(sizeBad[0], "size mismatch")
	}
	if len(shaBad) > 0 {
		return fail(shaBad[0], "sha256 mismatch")
	}
	return nil
}

// hashFile streams one file, so large files never sit in memory.
func hashFile(r *os.Root, p string) (int64, string, error) {
	f, err := r.Open(p)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}
