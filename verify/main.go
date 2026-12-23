// Command lacrel-verify checks a sealed lacrel evidence package offline.
//
// Exit codes: 0 clean, 1 a check failed, 2 the package or an input could not
// be read. A failure prints one line naming the file and the check.
// The checks are described in docs/spec.md (Verify semantics).
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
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

type summary struct {
	pkg    string
	files  int
	events int
	tip    string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("lacrel-verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	showVersion := flags.Bool("version", false, "print the version and exit")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "usage: lacrel-verify [flags] <package>")
		flags.PrintDefaults()
	}

	// Flags may come before or after the package path.
	var positional []string
	for {
		if err := flags.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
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
	if *showVersion {
		fmt.Fprintf(stdout, "lacrel-verify %s\n", version)
		return 0
	}
	if len(positional) != 1 {
		flags.Usage()
		return 2
	}

	s, err := verifyPackage(positional[0])
	if err != nil {
		var f *failure
		if !errors.As(err, &f) {
			f = unreadable(positional[0], err.Error())
		}
		// One line, whatever a library error contains.
		fmt.Fprintf(stderr, "FAIL %s\n", strings.Join(strings.Fields(f.Error()), " "))
		return f.code
	}
	fmt.Fprintf(stdout, "OK %s: %d files, %d events, chain tip %s\n", s.pkg, s.files, s.events, s.tip)
	return 0
}

func verifyPackage(path string) (*summary, error) {
	if st, err := os.Stat(path); err != nil || !st.IsDir() {
		return nil, unreadable(path, "not a directory")
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, unreadable(path, err.Error())
	}
	defer r.Close()

	m, err := loadManifest(r)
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
	return &summary{pkg: m.Package, files: len(m.Files), events: len(events), tip: tip}, nil
}
