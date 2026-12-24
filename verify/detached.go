package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// envelopeSpec is the only detached envelope version this verifier reads.
const envelopeSpec = "lacrel-signature-v1"

// sigEntry is one signature in a detached envelope.
type sigEntry struct {
	Algorithm    string `json:"algorithm"`
	KeyID        string `json:"key_id"`
	SignatureB64 string `json:"signature_b64"`
}

// envelope is signature.json or notary-receipt.json (docs/spec.md,
// Integrity model).
type envelope struct {
	Spec        string     `json:"spec"`
	PayloadB64  string     `json:"payload_b64"`
	Signatures  []sigEntry `json:"signatures"`
	TSATokenB64 string     `json:"tsa_token_b64"`
}

// parseEnvelope reads an envelope strictly: exact key names, no unknown or
// duplicate keys, every field present and non-empty.
func parseEnvelope(data []byte) (*envelope, error) {
	var e envelope
	if err := json.Unmarshal(data, &e, json.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	switch {
	case e.Spec != envelopeSpec:
		return nil, fmt.Errorf("spec %q is not %q", e.Spec, envelopeSpec)
	case e.PayloadB64 == "":
		return nil, errors.New("payload_b64 missing")
	case e.TSATokenB64 == "":
		return nil, errors.New("tsa_token_b64 missing")
	case len(e.Signatures) == 0:
		return nil, errors.New("signatures missing")
	}
	for i, s := range e.Signatures {
		if s.Algorithm == "" || s.KeyID == "" || s.SignatureB64 == "" {
			return nil, fmt.Errorf("signatures[%d] needs algorithm, key_id and signature_b64", i)
		}
	}
	return &e, nil
}

// canonicalWithoutToken is the RFC 8785 form of the envelope without
// tsa_token_b64: the bytes the RFC 3161 token covers. Every value is a
// string, so the encoder only needs RFC 8785's key order (fixed here) and
// its string escaping.
func (e *envelope) canonicalWithoutToken() []byte {
	var b bytes.Buffer
	b.WriteString(`{"payload_b64":`)
	jcsString(&b, e.PayloadB64)
	b.WriteString(`,"signatures":[`)
	for i, s := range e.Signatures {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"algorithm":`)
		jcsString(&b, s.Algorithm)
		b.WriteString(`,"key_id":`)
		jcsString(&b, s.KeyID)
		b.WriteString(`,"signature_b64":`)
		jcsString(&b, s.SignatureB64)
		b.WriteByte('}')
	}
	b.WriteString(`],"spec":`)
	jcsString(&b, e.Spec)
	b.WriteByte('}')
	return b.Bytes()
}

// jcsString writes s as RFC 8785 (ECMAScript JSON.stringify) does: escape
// only '"', '\' and characters below U+0020, everything else as UTF-8.
// The JSON decoder has already rejected invalid UTF-8.
func jcsString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				fmt.Fprintf(b, `\u%04x`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
}

// payload holds the fields lacrel-verify checks. Other fields belong to
// the signer and are ignored.
type payload struct {
	Purpose        string `json:"purpose"`
	ManifestSHA256 string `json:"manifest_sha256"`
	Package        string `json:"package"`
}

// decodePayload decodes payload_b64 (base64url, padded or not) and reads it
// as a JSON object. Duplicate keys are an error.
func decodePayload(b64 string) (*payload, error) {
	enc := base64.RawURLEncoding
	if strings.HasSuffix(b64, "=") {
		enc = base64.URLEncoding
	}
	data, err := enc.Strict().DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("payload_b64 is not base64url: %w", err)
	}
	var p *payload
	if err := json.Unmarshal(data, &p); err != nil || p == nil {
		return nil, errors.New("payload is not a JSON object")
	}
	return p, nil
}

// maxEnvelope caps how much of a detached file is read. A real envelope
// (two signatures and a token) is a few KiB.
const maxEnvelope = 256 << 10

// checkDetached checks one detached file in the spec's order: the token's
// chain and imprint, every key at the token's time, every signature, one
// signature per algorithm with a valid key, then the payload. It returns
// the key ids in envelope order and the token's time.
func checkDetached(r *os.Root, name, purpose string, keys *keyList, tsa *tsaRoots, m *manifest, manifestBytes []byte) ([]string, time.Time, error) {
	bad := func(format string, a ...any) error { return fail(name, fmt.Sprintf(format, a...)) }
	f, err := r.Open(name)
	if err != nil {
		return nil, time.Time{}, bad("unreadable (%v)", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxEnvelope+1))
	f.Close()
	if err != nil {
		return nil, time.Time{}, bad("unreadable (%v)", err)
	}
	if len(data) > maxEnvelope {
		return nil, time.Time{}, bad("not a lacrel-signature-v1 envelope: over 256 KiB")
	}
	e, err := parseEnvelope(data)
	if err != nil {
		return nil, time.Time{}, bad("not a lacrel-signature-v1 envelope: %v", err)
	}

	token, err := base64.StdEncoding.Strict().DecodeString(e.TSATokenB64)
	if err != nil {
		return nil, time.Time{}, bad("tsa_token_b64: not base64")
	}
	at, err := checkToken(token, e.canonicalWithoutToken(), tsa)
	if err != nil {
		return nil, time.Time{}, bad("tsa_token_b64: %v", err)
	}
	stamp := at.UTC().Format(time.RFC3339)

	for _, s := range e.Signatures {
		if s.Algorithm != algP384 && s.Algorithm != algMLDSA87 {
			return nil, time.Time{}, bad("unknown algorithm %s", s.Algorithm)
		}
		k := keys.byKid[s.KeyID]
		switch {
		case k == nil:
			return nil, time.Time{}, bad("key_id %s is not in the key list", s.KeyID)
		case k.Algorithm != s.Algorithm:
			return nil, time.Time{}, bad("key_id %s is a %s key, entry says %s", s.KeyID, k.Algorithm, s.Algorithm)
		case !k.validAt(at):
			return nil, time.Time{}, bad("key_id %s was not valid at %s", s.KeyID, stamp)
		}
	}

	signed := map[string]bool{}
	var kids []string
	for _, s := range e.Signatures {
		sig, err := base64.StdEncoding.Strict().DecodeString(s.SignatureB64)
		if err != nil || verifySignature(s.Algorithm, keys.byKid[s.KeyID].pub, []byte(e.PayloadB64), sig) != nil {
			return nil, time.Time{}, bad("signature by %s does not verify", s.KeyID)
		}
		signed[s.Algorithm] = true
		kids = append(kids, s.KeyID)
	}
	// Deleting an entry must not pass: every algorithm with a key valid at
	// the token's time needs a signature.
	for _, k := range keys.keys {
		if k.validAt(at) && !signed[k.Algorithm] {
			return nil, time.Time{}, bad("no %s signature, but key %s was valid at %s", k.Algorithm, k.Kid, stamp)
		}
	}

	p, err := decodePayload(e.PayloadB64)
	if err != nil {
		return nil, time.Time{}, bad("%v", err)
	}
	digest := sha256.Sum256(manifestBytes)
	switch {
	case p.Purpose != purpose:
		return nil, time.Time{}, bad("purpose %q is not %q", p.Purpose, purpose)
	case p.ManifestSHA256 != hex.EncodeToString(digest[:]):
		return nil, time.Time{}, bad("manifest_sha256 does not match manifest.json")
	case p.Package != m.Package:
		return nil, time.Time{}, bad("package %q does not match manifest.json", p.Package)
	}
	return kids, at, nil
}
