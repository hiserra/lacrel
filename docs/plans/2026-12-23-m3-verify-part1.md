# lacrel M3 part 1: `lacrel-verify` (integrity and Sigstore) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A static Go binary, `lacrel-verify <package>`, that checks a sealed
package offline: every manifest hash, nothing added, the hash chain, the
manifest totals, every `raw_ref`, and `signature.bundle` against a given
identity. Exit 0 clean, 1 mismatch, 2 unreadable. It passes every golden
package and fails every tamper fixture.

**Architecture:** A separate Go module in `verify/`, so Python packaging does
not change. One `package main`, split by job: `main.go` (flags, exit codes,
output), `manifest.go` (manifest load, file hashes, nothing added),
`chain.go` (chain replay, totals, `raw_ref`), `bundle.go` (Sigstore). The
package folder is opened with `os.OpenRoot`, so no manifest path can read
outside it. Tamper fixtures are generated from the `north` golden package by
a Python script and committed beside the golden ones, so any verifier can
use them. Part 2 (later plan) adds `signature.json`, `notary-receipt.json`
and witness checks. Until then those fail closed (exit 1).

**Tech Stack:** Go ≥ 1.27.3 (the floor `sigstore-go` v1.4.2 sets),
`github.com/sigstore/sigstore-go` v1.4.2, Go standard library. Python 3.12
for the fixture generator.

**Spec:** [`docs/spec.md`](../spec.md): Verify semantics, Verify
implementation (Go), Integrity model, Global constraints.

## Global Constraints

- "`verify`: Go, one static binary, no network at verify time." Build with `CGO_ENABLED=0`.
- Go dependencies: "`sigstore-go` and the standard library". Nothing AGPL, BSL, or PolyForm, transitively.
- "The verifier hashes the stored line bytes and never re-serializes JSON." `encoding/json` reads fields only.
- Chain: `H(0) = SHA256("agent-evidence-v0")` as lowercase hex; `H(n) = SHA256(ascii(hex H(n-1)) || line_n)`, where `line_n` is the stored line without its `\n` (`src/lacrel/chain.py`). Entry keys: `event_id`, `hash`, `prev_hash`.
- `manifest.json` leaves out exactly the top-folder paths `manifest.json`, `signature.bundle`, `signature.json`, `notary-receipt.json`; the same names in a subfolder are hashed.
- Exit codes: 0 clean, 1 mismatch, 2 unreadable. A failure prints one line naming the file and the check.
- "Never load a trusted root or key from inside the package."
- Sigstore: `WithTransparencyLog(1)`, `WithObserverTimestamps(1)`, identity `NewShortCertificateIdentity(issuer, "", identity, "")`, artifact `manifest.json`. Public-good `trusted_root.json` embedded at build time; `--trusted-root <file>` overrides it.
- Golden and tamper fixtures are shared: "the Go verifier must pass every clean fixture and fail every tamper fixture."
- Fictional data only. Commits signed off (`-s`).

## Decisions this plan makes (spec is silent)

- **Exit 2** means the verifier could not start: bad usage or unknown flag,
  the package path is not a directory, `manifest.json` missing or not a JSON
  object with `algorithm`, `files`, `file_count`, `total_bytes`,
  `chain_tip`, `event_count`, `package`, or an unreadable `--trusted-root`.
  Every failure after the manifest loads is exit 1.
- **First failure only.** Checks run in a fixed order (Task 2–4) and stop at
  the first failure.
- **Fail closed on part-2 inputs.** A present `signature.json` or
  `notary-receipt.json`, or `"witness_required": true`, is exit 1:
  `<file>: not supported by this lacrel-verify version`. Part-2 flags
  (`--signing-keys`, `--notary-keys`, `--tsa-root`, `--require-notary-receipt`,
  `--require-witness`, `--witness-root`) are not defined yet, so passing one
  is exit 2.
- **Zero events** is exit 1 (`events.jsonl: no events`): `package` never
  seals an empty store, so an empty chain means every event was removed.
- **Manifest paths** must pass `io/fs.ValidPath` and contain no `\` or `:`.
- **Symlinks and other non-regular files** inside the package are exit 1 and
  are never followed.
- **`spec` and `generated_by`** are not checked; `algorithm` must be `sha256`.

## Review Focus

1. A Windows checkout converts fixture line endings (`core.autocrlf`), so every hash fails on Windows. Expected: fixtures keep their bytes. Test: `.gitattributes` marks `tests/golden/**` and `tests/tamper/**` `-text` (Task 1), and CI runs `go test` on `windows-latest` (Task 5).
2. An event line longer than 64 KiB (a large scrubbed record). Expected: verifies normally (`bufio.Scanner`'s default limit must not apply). Test: `TestChainLongLine` (Task 3).
3. The package path given as `.`, with a trailing slash, or relative. Expected: same result as an absolute path. Test: `TestPackagePathForms` (Task 2).
4. A file named `signature.json` in a subfolder, not listed. Expected: exit 1 `raw/signature.json: not in manifest` (only top-folder names are skipped). Test: `TestSubfolderSignatureNameIsHashed` (Task 2).
5. A symlink inside the package that points outside it. Expected: exit 1 `<path>: not a regular file`, target never read. Test: `TestSymlinkRejected` (Task 2, skipped on Windows).

---

## File Structure

- `verify/go.mod`, `verify/go.sum`: module `github.com/hiserra/lacrel/verify`.
- `verify/main.go`: `run`, flags, output, exit codes, `version`.
- `verify/manifest.go`: `loadManifest`, `checkFiles`.
- `verify/chain.go`: `checkChain`, `checkTotals`, `checkRawRefs`.
- `verify/bundle.go`: embedded root, `loadTrustedRoot`, `checkBundle`, `verifyEntity`.
- `verify/trusted_root.json`: public-good root, embedded.
- `verify/internal/refreshroot/main.go`: maintainer tool that rewrites `trusted_root.json` from the Sigstore TUF repo.
- `verify/*_test.go`; `verify/testdata/sigstore/` (copied from `sigstore-go`, with `README.md` attribution).
- `tests/make_tamper.py`, `tests/tamper/<case>/…`, `tests/tamper/cases.json`, `tests/test_tamper.py`, `.gitattributes`.
- Modify: `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `README.md`, `CONTRIBUTING.md`, `docs/spec.md`, `CHANGELOG.md`.

---

### Task 1: Tamper fixtures

**Files:**
- Create: `tests/make_tamper.py`, `tests/tamper/` (generated), `tests/test_tamper.py`, `.gitattributes`

**Interfaces:**
- Produces: `tests/tamper/cases.json`, a JSON object `{"<case>": {"exit": int, "reason": "<substring of the one-line failure>"}}`; one folder `tests/tamper/<case>/` per key, each a full package. `make_tamper.build(dest: Path) -> None` writes the whole set into `dest`.

Source package: `tests/golden/north/longhorn-m1-20261123-8c41af02`. "Reseal"
means: recompute `files`, `file_count`, `total_bytes` from the tree (same
exclusions as `src/lacrel/manifest.py`), keep every other field unless the
case overrides it, write with `lacrel.canonical.event_line`. "Rechain" means
rebuild `chain.jsonl` with `lacrel.chain.build` and set `chain_tip`.

| case | change | exit | reason |
| --- | --- | --- | --- |
| `event-edited` | events.jsonl line 2: `"verdict":"deny"` → `"verdict":"warn"` (same length) | 1 | `events.jsonl: sha256 mismatch` |
| `event-edited-resealed` | same edit, reseal | 1 | `chain.jsonl: entry 2 does not match events.jsonl` |
| `events-reordered-resealed` | swap events lines 1 and 2, reseal | 1 | `chain.jsonl: entry 1 does not match events.jsonl` |
| `event-deleted-resealed` | drop the last events line and last chain line, reseal (keep `chain_tip`, `event_count`) | 1 | `manifest.json: chain_tip does not match chain.jsonl` |
| `chain-event-id-resealed` | chain line 1 `event_id` set to line 2's, reseal | 1 | `chain.jsonl: entry 1 does not match events.jsonl` |
| `file-added` | add `raw/agentgateway/extra.json` (`{}\n`) | 1 | `raw/agentgateway/extra.json: not in manifest` |
| `file-removed` | delete `raw/agentgateway/29366602-c427-5c25-a6d3-650cb3b1671f.json` | 1 | `raw/agentgateway/29366602-c427-5c25-a6d3-650cb3b1671f.json: missing` |
| `raw-ref-dangling-resealed` | events line 1 `raw_ref` → `raw/agentgateway/does-not-exist.json`, rechain, reseal | 1 | `events.jsonl: line 1 raw_ref raw/agentgateway/does-not-exist.json is not in manifest` |
| `manifest-unsafe-path` | add `"../outside.txt": {"bytes":0,"sha256":"e3b0c442…b855"}` to `files`, `file_count` +1 | 1 | `../outside.txt: unsafe path in manifest` |
| `manifest-not-json` | `manifest.json` = `{` | 2 | `manifest.json: unreadable` |
| `manifest-missing` | delete `manifest.json` | 2 | `manifest.json: unreadable` |

- [ ] **Step 1: Write the failing test** `tests/test_tamper.py`:

```python
def test_tamper_fixtures_are_current(tmp_path):
    make_tamper.build(tmp_path / "tamper")
    assert tree_bytes(tmp_path / "tamper") == tree_bytes(TAMPER)

def test_every_case_has_a_folder_and_an_expectation():
    cases = json.loads((TAMPER / "cases.json").read_text())
    assert sorted(cases) == sorted(p.name for p in TAMPER.iterdir() if p.is_dir())
    assert all(c["exit"] in (1, 2) and c["reason"] for c in cases.values())

def test_resealed_cases_pass_the_manifest_check():
    # Proves the reseal worked, so the failure must come from the chain or refs.
    for case in ("event-edited-resealed", "events-reordered-resealed",
                 "chain-event-id-resealed", "raw-ref-dangling-resealed"):
        assert manifest_problems(TAMPER / case) == []
```

`tree_bytes(root)` maps each file's POSIX relative path to its bytes. Each case folder is the package itself (no nested package-name folder).

- [ ] **Step 2: Run** `.venv/bin/pytest tests/test_tamper.py -q`. Expected: FAIL (`ModuleNotFoundError: make_tamper`).
- [ ] **Step 3: Implement** `tests/make_tamper.py` with `build(dest)` and a `__main__` that rebuilds `tests/tamper/` (remove only that folder first). Add `.gitattributes`: `tests/golden/** -text` and `tests/tamper/** -text`. Reseal keeps `generated_by`, so no version pin is needed. Run `python tests/make_tamper.py`.
- [ ] **Step 4: Run** `.venv/bin/pytest -q`. Expected: all pass (147 + 3).
- [ ] **Step 5: Commit** `test: shared tamper fixtures for verifiers`.

### Task 2: Module, CLI and manifest checks

**Files:**
- Create: `verify/go.mod`, `verify/main.go`, `verify/manifest.go`, `verify/main_test.go`, `verify/manifest_test.go`

**Interfaces:**
- Produces:
  - `type failure struct { code int; file, check string }`; `func (f *failure) Error() string` returns `file + ": " + check`. `func fail(file, check string) *failure` (code 1) and `func unreadable(file, check string) *failure` (code 2).
  - `func run(args []string, stdout, stderr io.Writer) int`: parses `args` (without the program name), runs every check in order, prints `FAIL <file>: <check>` to stderr and returns the code, or prints `OK <package>: <file_count> files, <event_count> events, chain tip <tip>` (plus `, signed by <identity>` when a bundle was checked) to stdout and returns 0. `main` is `os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))`.
  - `type manifest struct { Algorithm string; Files map[string]fileEntry; FileCount, TotalBytes, EventCount int64; ChainTip, Package string; WitnessRequired bool }` with JSON tags matching the spec keys (`file_count`, `total_bytes`, `event_count`, `chain_tip`, `witness_required`); `type fileEntry struct { Bytes int64; SHA256 string }`.
  - `func loadManifest(r *os.Root) (*manifest, error)`.
  - `func checkFiles(r *os.Root, m *manifest) error`.
  - `var excluded = []string{"manifest.json", "signature.bundle", "signature.json", "notary-receipt.json"}`.
  - `var version = "dev"` (set by `-ldflags "-X main.version=…"`); `--version` prints `lacrel-verify <version>`.

Check order in this task: open the package root (`os.OpenRoot`; not a directory → `unreadable(<path>, "not a directory")`), load the manifest, `algorithm` == `sha256`, every manifest key valid (`<key>: unsafe path in manifest`), walk the tree (non-regular → `<path>: not a regular file`), then in this order the first of: `<p>: missing`, `<p>: not in manifest`, `<p>: size mismatch`, `<p>: sha256 mismatch` (each group sorted by path). Hash with `io.Copy` into `sha256.New()`; compare lowercase hex.

- [ ] **Step 1: Write the failing tests:**
  - `TestGoldenManifestsPass`: for each `../tests/golden/*/*`, `checkFiles` returns nil.
  - `TestManifestTamperCases`: for `event-edited`, `file-added`, `file-removed`, `manifest-unsafe-path`, `manifest-not-json`, `manifest-missing` from `../tests/tamper/cases.json`, `run([]string{dir})` returns `cases[c].exit` and stderr contains `cases[c].reason`.
  - `TestPackagePathForms`: golden `north` passes as an absolute path, with a trailing slash, and as `.` after `t.Chdir(dir)`.
  - `TestSubfolderSignatureNameIsHashed`: copy golden `north` to `t.TempDir()`, add `raw/signature.json`; exit 1, stderr contains `raw/signature.json: not in manifest`.
  - `TestTopFolderSignatureFilesSkipped`: copy, add an empty top-folder `signature.bundle`; `checkFiles` returns nil.
  - `TestSymlinkRejected` (skip on Windows): copy, add `raw/link.json` → symlink to a file in a second `t.TempDir()`; exit 1, stderr contains `raw/link.json: not a regular file`.
  - `TestUsage`: no args → 2; two args → 2; `--signing-keys x pkg` → 2; `--version` → 0 and stdout `lacrel-verify dev`.
  - Shared helper `copyPackage(t, src) string` in `main_test.go`.
- [ ] **Step 2: Run** `cd verify && go test ./...`. Expected: FAIL (undefined: `run`, `checkFiles`).
- [ ] **Step 3: Implement** `go mod init github.com/hiserra/lacrel/verify`, set `go 1.27.3`, then `main.go` and `manifest.go`.
- [ ] **Step 4: Run** `go vet ./... && go test ./...`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(verify): lacrel-verify module with manifest checks`.

### Task 3: Chain, totals and raw_ref

**Files:**
- Create: `verify/chain.go`, `verify/chain_test.go`
- Modify: `verify/main.go` (call order)

**Interfaces:**
- Consumes: `manifest`, `failure`, `fail`, `run` (Task 2).
- Produces:
  - `type event struct { EventID string \`json:"event_id"\`; RawRef string \`json:"raw_ref"\` }`.
  - `func checkChain(r *os.Root) (tip string, events []event, err error)`.
  - `func checkTotals(m *manifest, tip string, n int) error`.
  - `func checkRawRefs(m *manifest, events []event) error`.

Read both files with `bufio.Reader.ReadBytes('\n')` (no line limit). A line is the bytes before `\n`; a final chunk without `\n` is still a line. Failures, in check order: `events.jsonl: missing` / `chain.jsonl: missing` (absent even though not listed), `events.jsonl: no events`, `events.jsonl: line <n> is not JSON`, `chain.jsonl: line <n> is not JSON`, `chain.jsonl: <a> entries for <b> events`, `chain.jsonl: entry <n> does not match events.jsonl` (hash, `prev_hash` or `event_id` differs). Then `checkTotals`: `manifest.json: file_count <m>, found <n>`, `manifest.json: total_bytes <m>, found <n>`, `manifest.json: chain_tip does not match chain.jsonl`, `manifest.json: event_count <m>, found <n>`. Then `checkRawRefs`: `events.jsonl: line <n> raw_ref <ref> is not in manifest` (also when the ref fails the Task 2 path rule).

- [ ] **Step 1: Write the failing tests:**
  - `TestGoldenAndTamper`: every golden package → `run` returns 0 and stdout starts with `OK longhorn-m1:` (then a space); every case in `cases.json` → its `exit` and `reason`.
  - `TestChainLongLine`: build a package in `t.TempDir()` with one event whose line is 100 000 bytes (pad a `target` string), chain and manifest written by the test with the spec formulas; `run` returns 0.
  - `TestNoEvents`: package with empty `events.jsonl` and `chain.jsonl`, manifest consistent, `chain_tip` = genesis, `event_count` 0 → exit 1, `events.jsonl: no events`.
  - `TestGenesis`: `genesis == "bff8aab73642ad6c252f676cbe4d719d54f9566220452eb99e3d32c599973f80"` (the golden first `prev_hash`).
  - Test helper `writePackage(t, eventLines [][]byte) string` builds a consistent package (chain, manifest) for these tests.
- [ ] **Step 2: Run** `go test ./...`. Expected: FAIL (undefined: `checkChain`; tamper chain cases exit 0).
- [ ] **Step 3: Implement** `chain.go` and wire the calls into `run` after `checkFiles`.
- [ ] **Step 4: Run** `go vet ./... && go test ./...`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(verify): chain replay, manifest totals, raw_ref`.

### Task 4: signature.bundle and fail-closed part-2 inputs

**Files:**
- Create: `verify/bundle.go`, `verify/bundle_test.go`, `verify/trusted_root.json`, `verify/internal/refreshroot/main.go`, `verify/testdata/sigstore/{othername.sigstore.json,scaffolding.json,README.md}`
- Modify: `verify/main.go`, `verify/go.mod`, `verify/go.sum`

**Interfaces:**
- Consumes: `run`, `failure`, `manifest` (Tasks 2–3).
- Produces:
  - Flags: `--identity`, `--issuer`, `--trusted-root <file>`, `--require-signature`.
  - `//go:embed trusted_root.json` into `var publicGoodRoot []byte`.
  - `func loadTrustedRoot(path string) (root.TrustedMaterial, error)`: `path == ""` → `root.NewTrustedRootFromJSON(publicGoodRoot)`, else `root.NewTrustedRootFromPath(path)`. An error is `unreadable("--trusted-root", err.Error())`.
  - `func verifyEntity(e verify.SignedEntity, tm root.TrustedMaterial, digest []byte, issuer, identity string) error`: `verify.NewVerifier(tm, verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))`, policy `verify.WithArtifactDigest("sha256", digest)` + `verify.WithCertificateIdentity(NewShortCertificateIdentity(issuer, "", identity, ""))`.
  - `func checkBundle(path string, digest []byte, tm root.TrustedMaterial, issuer, identity string) error`: `bundle.LoadJSONFromPath`, then `verifyEntity`.

Order after Task 3: `signature.bundle` present → both `--identity` and `--issuer` set, else `signature.bundle: --identity and --issuer are required`; load the trusted root only now (never from the package); `checkBundle` over SHA-256 of `manifest.json`; any error → `signature.bundle: <error>`. `--require-signature` with no `signature.bundle` → `signature.bundle: missing (--require-signature)`. Then `signature.json` or `notary-receipt.json` present → `<file>: not supported by this lacrel-verify version`; `witness_required` true → `manifest.json: witness_required is not supported by this lacrel-verify version`.

`refreshroot`: `tuf.DefaultClient()`, `GetTarget("trusted_root.json")`, write `verify/trusted_root.json`. Run once with `go run ./internal/refreshroot` to create the file (network, maintainer only; never at verify time).

- [ ] **Step 1: Write the failing tests:**
  - `TestVerifyEntity` (`ca.NewVirtualSigstore()`; `vs.Sign("ci@example.test", "https://issuer.example.test", data)`): right digest and identity → nil; wrong identity → error; digest of other bytes → error.
  - `TestCheckBundleRealFile`: `checkBundle("testdata/sigstore/othername.sigstore.json", hex "bc103b4a84971ef6459b294a2b98568a2bfb72cded09d4acd1e16366a401f95b", scaffolding root, "http://oidc.local:8080", "foo!oidc.local")` → nil; identity `bar!oidc.local` → error.
  - `TestEmbeddedRootLoads`: `loadTrustedRoot("")` → no error, at least one Fulcio CA.
  - `TestBundleNeedsIdentity`: copy golden, add `signature.bundle` = `{}`; no flags → exit 1, `signature.bundle: --identity and --issuer are required`; with both flags → exit 1, stderr starts with `FAIL signature.bundle:`.
  - `TestRequireSignature`: golden + `--require-signature` → exit 1, `signature.bundle: missing (--require-signature)`.
  - `TestBadTrustedRoot`: golden + `signature.bundle` + flags + `--trusted-root /nonexistent` → exit 2.
  - `TestPartTwoInputsFailClosed`: copy + `signature.json` → exit 1 `signature.json: not supported`; copy + `notary-receipt.json` → same with that name; manifest with `"witness_required": true` (resealed by the test) → exit 1 `witness_required is not supported`.
- [ ] **Step 2: Run** `go test ./...`. Expected: FAIL (undefined: `verifyEntity`).
- [ ] **Step 3: Implement.** `go get github.com/sigstore/sigstore-go@v1.4.2`. Copy the two testdata files from `$(go env GOMODCACHE)/github.com/sigstore/sigstore-go@v1.4.2/pkg/testing/data/{bundles/othername.sigstore.json,trusted-roots/scaffolding.json}`; `README.md` names the source, version and Apache-2.0 license. Create `trusted_root.json` with `refreshroot`.
- [ ] **Step 4: Run** `go vet ./... && go test ./...` and `CGO_ENABLED=0 go build -o /dev/null .`. Expected: PASS, build succeeds.
- [ ] **Step 5: License check.** `go run github.com/google/go-licenses/v2@latest report ./... 2>/dev/null | cut -d, -f3 | sort | uniq -c` (a maintainer tool, not a dependency; use the v1 path `github.com/google/go-licenses@latest` if v2 does not resolve). Expected: no AGPL, BSL, PolyForm. Paste the summary into the PR.
- [ ] **Step 6: Commit** `feat(verify): signature.bundle check; fail closed on part-2 inputs`.

### Task 5: CI, release binaries, docs

**Files:**
- Modify: `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `README.md`, `CONTRIBUTING.md`, `docs/spec.md`, `CHANGELOG.md`

**Interfaces:**
- Consumes: the `verify/` module (Tasks 2–4), `main.version`.

- [ ] **Step 1: ci.yml job `verify`**: matrix `ubuntu-latest`, `windows-latest`; `actions/setup-go` pinned by full commit SHA with a version comment (as the other actions are), `go-version-file: verify/go.mod`; in `verify/`: `test -z "$(gofmt -l .)"` (ubuntu only), `go vet ./...`, `go test ./...`; on ubuntu also cross-build `CGO_ENABLED=0` for `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`.
- [ ] **Step 2: release.yml job `verify-binaries`** (tags only, `needs: [build, publish]`, `permissions: contents: write, id-token: write`): build the five targets with `-trimpath -ldflags "-s -w -X main.version=${GITHUB_REF_NAME#v}"` as `lacrel-verify_<version>_<os>_<arch>` (`.exe` on Windows); write `SHA256SUMS`; sign every file with `sigstore/gh-action-sigstore-python` pinned by SHA (workflow identity, one `.sigstore.json` per file); `gh release create "$GITHUB_REF_NAME" --verify-tag --title "lacrel $GITHUB_REF_NAME" --notes-file notes.md <files>`, where `notes.md` is the `CHANGELOG.md` text between `## [<version>]` and the next `## [`. No other job's permissions change.
- [ ] **Step 3: Run** `trunk check --no-fix` (actionlint). Expected: no issues.
- [ ] **Step 4: Docs.** `README.md`: a "Verify a package" section (download, check `SHA256SUMS` with its Sigstore bundle, run `lacrel-verify <package> [--identity … --issuer …]`, exit codes, part-2 inputs fail closed). `CONTRIBUTING.md`: Go setup, `go test` in `verify/`, refreshing `trusted_root.json`, regenerating `tests/tamper/` after a format change. `docs/spec.md`: Verify implementation gains the Decisions section's exit-2 list, fail-closed rule and the binary names; Milestones M3 notes part 1 done. `CHANGELOG.md` Unreleased: Added `lacrel-verify`.
- [ ] **Step 5: Run** `.venv/bin/pytest -q`, `cd verify && go test ./...`, `trunk check --no-fix`. Expected: all pass.
- [ ] **Step 6: Commit** `ci: test lacrel-verify, ship signed binaries with each release`.

After merge: add the `verify (ubuntu-latest)` and `verify (windows-latest)` checks to `main`'s required checks (repo setting, owner action).
