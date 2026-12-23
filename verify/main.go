// Command lacrel-verify checks a sealed lacrel evidence package offline.
//
// Exit codes: 0 clean, 1 a check failed, 2 the package or an input could not
// be read. A failure prints one line naming the file and the check.
// The checks are described in docs/spec.md (Verify semantics).
package main

import (
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

// version is set at release build time with -ldflags "-X main.version=...".
var version = "dev"

// failure is a check that did not pass. code is the exit code.
type failure struct {
	code  int
	file  string
	check string
}

func (f *failure) Error() string { return f.file + ": " + f.check }

// fail reports a mismatch (exit 1).
func fail(file, check string) *failure { return &failure{code: 1, file: file, check: check} }

// unreadable reports input the verifier cannot start from (exit 2).
func unreadable(file, check string) *failure { return &failure{code: 2, file: file, check: check} }

type options struct {
	identity         string
	issuer           string
	trustedRoot      string
	requireSignature bool
}

type summary struct {
	pkg    string
	files  int
	events int
	tip    string
	signer string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("lacrel-verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	showVersion := flags.Bool("version", false, "print the version and exit")
	var opts options
	flags.StringVar(&opts.identity, "identity", "", "signer identity `email-or-URI` the signature.bundle certificate must carry")
	flags.StringVar(&opts.issuer, "issuer", "", "OIDC issuer `URL` the signature.bundle certificate must carry")
	flags.StringVar(&opts.trustedRoot, "trusted-root", "", "Sigstore trusted root `file` (default: the embedded public-good root)")
	flags.BoolVar(&opts.requireSignature, "require-signature", false, "fail unless signature.bundle is present and valid")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "usage: lacrel-verify [flags] <package>")
		flags.PrintDefaults()
	}

	// Flags may come before or after the package path. Exit 0 means
	// "verified", so help or version next to anything else is a usage error.
	nargs := len(args)
	var positional []string
	for {
		if err := flags.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) && nargs == 1 {
				return 0
			}
			return 2
		}
		args = flags.Args()
		if len(args) == 0 {
			break
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
	if *showVersion && nargs == 1 {
		fmt.Fprintf(stdout, "lacrel-verify %s\n", version)
		return 0
	}
	if *showVersion || len(positional) != 1 {
		flags.Usage()
		return 2
	}

	s, err := verifyPackage(positional[0], opts)
	if err != nil {
		var f *failure
		if !errors.As(err, &f) {
			f = unreadable(positional[0], err.Error())
		}
		// One line, whatever a library error contains.
		fmt.Fprintf(stderr, "FAIL %s\n", printable(strings.Join(strings.Fields(f.Error()), " ")))
		return f.code
	}
	signed := ""
	if s.signer != "" {
		signed = ", signed by " + s.signer
	}
	fmt.Fprintf(stdout, "OK %s: %d files, %d events, chain tip %s%s\n", s.pkg, s.files, s.events, s.tip, signed)
	return 0
}

// inside reports whether file resolves to a path within dir.
func inside(dir, file string) bool {
	resolve := func(p string) string {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			p = real
		}
		abs, _ := filepath.Abs(p)
		return abs
	}
	rel, err := filepath.Rel(resolve(dir), resolve(file))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// printable escapes characters a terminal would act on (ESC and other
// controls), so a file name in the package cannot rewrite the output line.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			q := strconv.QuoteRune(r)
			b.WriteString(q[1 : len(q)-1])
		}
	}
	return b.String()
}

func verifyPackage(path string, opts options) (*summary, error) {
	if st, err := os.Stat(path); err != nil || !st.IsDir() {
		return nil, unreadable(path, "not a directory")
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, unreadable(path, err.Error())
	}
	defer r.Close()

	m, manifestBytes, err := loadManifest(r)
	if err != nil {
		return nil, err
	}
	if err := checkFiles(r, m); err != nil {
		return nil, err
	}
	tip, events, err := checkChain(r)
	if err != nil {
		return nil, err
	}
	if err := checkTotals(m, tip, len(events)); err != nil {
		return nil, err
	}
	if err := checkRawRefs(m, events); err != nil {
		return nil, err
	}
	signer, err := checkSignatures(r, path, m, manifestBytes, opts)
	if err != nil {
		return nil, err
	}
	return &summary{pkg: m.Package, files: len(m.Files), events: len(events), tip: tip, signer: signer}, nil
}

// bundleChecker is checkBundle; tests replace it to see the digest.
var bundleChecker = checkBundle

// checkSignatures checks signature.bundle over manifestBytes (the bytes the
// other checks parsed) when present, and fails closed on inputs this
// version cannot check yet (detached files, witnessing).
func checkSignatures(r *os.Root, path string, m *manifest, manifestBytes []byte, opts options) (string, error) {
	// Only "does not exist" is absence; any other error counts as present,
	// so the file's own check then fails instead of being skipped.
	present := func(name string) bool { _, err := r.Lstat(name); return !errors.Is(err, fs.ErrNotExist) }
	signer := ""
	switch {
	case present("signature.bundle"):
		if opts.identity == "" || opts.issuer == "" {
			return "", fail("signature.bundle", "--identity and --issuer are required")
		}
		if opts.trustedRoot != "" && inside(path, opts.trustedRoot) {
			return "", unreadable("--trusted-root", "inside the package (a package cannot supply its own trust root)")
		}
		tm, err := loadTrustedRoot(opts.trustedRoot)
		if err != nil {
			return "", err
		}
		digest := sha256.Sum256(manifestBytes)
		// checkFiles already rejected a signature.bundle that is not a regular file.
		if err := bundleChecker(filepath.Join(path, "signature.bundle"), digest[:], tm, opts.issuer, opts.identity); err != nil {
			return "", fail("signature.bundle", err.Error())
		}
		signer = opts.identity
	case opts.requireSignature:
		return "", fail("signature.bundle", "missing (--require-signature)")
	}
	for _, name := range []string{"signature.json", "notary-receipt.json"} {
		if present(name) {
			return "", fail(name, "not supported by this lacrel-verify version")
		}
	}
	if m.WitnessRequired {
		return "", fail("manifest.json", "witness_required is not supported by this lacrel-verify version")
	}
	return signer, nil
}
