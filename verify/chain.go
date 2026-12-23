package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// genesis is H(0) = SHA256("agent-evidence-v0") as lowercase hex. A format
// constant from before the lacrel rename; it never changes.
var genesis = func() string {
	s := sha256.Sum256([]byte("agent-evidence-v0"))
	return hex.EncodeToString(s[:])
}()

type event struct {
	EventID string `json:"event_id"`
	RawRef  string `json:"raw_ref"`
}

type chainEntry struct {
	EventID  string `json:"event_id"`
	Hash     string `json:"hash"`
	PrevHash string `json:"prev_hash"`
}

// readLines returns the stored lines without their "\n". bufio.Reader has
// no line-length limit, unlike bufio.Scanner's 64 KiB default.
func readLines(r *os.Root, name string) ([][]byte, error) {
	f, err := r.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fail(name, "missing")
	}
	if err != nil {
		return nil, fail(name, fmt.Sprintf("unreadable (%v)", err))
	}
	defer f.Close()
	var lines [][]byte
	br := bufio.NewReader(f)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			lines = append(lines, bytes.TrimSuffix(line, []byte("\n")))
		}
		if errors.Is(err, io.EOF) {
			return lines, nil
		}
		if err != nil {
			return nil, fail(name, fmt.Sprintf("unreadable (%v)", err))
		}
	}
}

// checkChain replays H(n) = SHA256(hex(H(n-1)) || line n) over the stored
// event bytes, never re-serialized JSON, and returns the tip and events.
func checkChain(r *os.Root) (string, []event, error) {
	evLines, err := readLines(r, "events.jsonl")
	if err != nil {
		return "", nil, err
	}
	chLines, err := readLines(r, "chain.jsonl")
	if err != nil {
		return "", nil, err
	}
	if len(evLines) == 0 {
		return "", nil, fail("events.jsonl", "no events")
	}
	events := make([]event, len(evLines))
	for i, line := range evLines {
		if json.Unmarshal(line, &events[i]) != nil {
			return "", nil, fail("events.jsonl", fmt.Sprintf("line %d is not JSON", i+1))
		}
	}
	entries := make([]chainEntry, len(chLines))
	for i, line := range chLines {
		if json.Unmarshal(line, &entries[i]) != nil {
			return "", nil, fail("chain.jsonl", fmt.Sprintf("line %d is not JSON", i+1))
		}
	}
	if len(entries) != len(events) {
		return "", nil, fail("chain.jsonl", fmt.Sprintf("%d entries for %d events", len(entries), len(events)))
	}
	prev := genesis
	for i, line := range evLines {
		sum := sha256.Sum256(append([]byte(prev), line...))
		h := hex.EncodeToString(sum[:])
		e := entries[i]
		if e.Hash != h || e.PrevHash != prev || e.EventID != events[i].EventID {
			return "", nil, fail("chain.jsonl", fmt.Sprintf("entry %d does not match events.jsonl", i+1))
		}
		prev = h
	}
	return prev, events, nil
}

// checkTotals compares the manifest's summary fields with what was found.
func checkTotals(m *manifest, tip string, n int) error {
	var total int64
	for _, f := range m.Files {
		total += f.Bytes
	}
	switch {
	case m.FileCount != int64(len(m.Files)):
		return fail("manifest.json", fmt.Sprintf("file_count %d, found %d", m.FileCount, len(m.Files)))
	case m.TotalBytes != total:
		return fail("manifest.json", fmt.Sprintf("total_bytes %d, found %d", m.TotalBytes, total))
	case m.ChainTip != tip:
		return fail("manifest.json", "chain_tip does not match chain.jsonl")
	case m.EventCount != int64(n):
		return fail("manifest.json", fmt.Sprintf("event_count %d, found %d", m.EventCount, n))
	}
	return nil
}

// checkRawRefs confirms every event points at a file the manifest covers.
func checkRawRefs(m *manifest, events []event) error {
	for i, e := range events {
		if _, ok := m.Files[e.RawRef]; !ok || !safePath(e.RawRef) {
			return fail("events.jsonl", fmt.Sprintf("line %d raw_ref %s is not in manifest", i+1, e.RawRef))
		}
	}
	return nil
}
