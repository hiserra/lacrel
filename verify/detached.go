package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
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
