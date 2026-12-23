package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

const validEnvelope = `{"spec":"lacrel-signature-v1","payload_b64":"eyJhIjoiYiJ9",` +
	`"signatures":[{"algorithm":"EC_SIGN_P384_SHA384","key_id":"k1","signature_b64":"AAEC"}],` +
	`"tsa_token_b64":"AA=="}`

func TestCanonicalMatchesRFC8785(t *testing.T) {
	e := &envelope{
		Spec:       "lacrel-signature-v1",
		PayloadB64: "eyJhIjoiYiJ9",
		Signatures: []sigEntry{{
			Algorithm:    "EC_SIGN_P384_SHA384",
			KeyID:        "k\u00e9y\"\\\u001f</>\u2028\u007f",
			SignatureB64: "AAEC+/8=",
		}},
		TSATokenB64: "AA==",
	}
	// Python rfc8785.dumps of the same envelope without tsa_token_b64.
	want, err := hex.DecodeString("7b227061796c6f61645f623634223a2265794a68496a6f6959694a39222c227369676e617475726573223a5b7b22616c676f726974686d223a2245435f5349474e5f503338345f534841333834222c226b65795f6964223a226bc3a9795c225c5c5c75303031663c2f3ee280a87f222c227369676e61747572655f623634223a22414145432b2f383d227d5d2c2273706563223a226c616372656c2d7369676e61747572652d7631227d")
	if err != nil {
		t.Fatal(err)
	}
	if got := e.canonicalWithoutToken(); !bytes.Equal(got, want) {
		t.Errorf("got  %s\nwant %s", got, want)
	}

	e.Signatures[0].KeyID = "\b\f\n\r\t\u0001"
	got := string(e.canonicalWithoutToken())
	if !strings.Contains(got, `"key_id":"\b\f\n\r\t\u0001"`) {
		t.Errorf("control escapes: %s", got)
	}
}

func TestParseEnvelopeRejects(t *testing.T) {
	cases := map[string]string{
		"empty object":       `{}`,
		"unknown member":     strings.Replace(validEnvelope, `"spec"`, `"extra":1,"spec"`, 1),
		"wrong-case key":     strings.Replace(validEnvelope, `"spec"`, `"Spec"`, 1),
		"duplicate key":      strings.Replace(validEnvelope, `{"spec":"lacrel-signature-v1",`, `{"spec":"lacrel-signature-v1","spec":"lacrel-signature-v1",`, 1),
		"other spec":         strings.Replace(validEnvelope, `lacrel-signature-v1`, `lacrel-signature-v2`, 1),
		"no signatures":      strings.Replace(validEnvelope, `[{"algorithm":"EC_SIGN_P384_SHA384","key_id":"k1","signature_b64":"AAEC"}]`, `[]`, 1),
		"entry missing kid":  strings.Replace(validEnvelope, `"key_id":"k1",`, ``, 1),
		"empty payload":      strings.Replace(validEnvelope, `"eyJhIjoiYiJ9"`, `""`, 1),
		"no tsa token":       strings.Replace(validEnvelope, `,"tsa_token_b64":"AA=="`, ``, 1),
		"null tsa token":     strings.Replace(validEnvelope, `"AA=="`, `null`, 1),
		"array":              `[]`,
		"truncated":          `{`,
		"entry unknown key":  strings.Replace(validEnvelope, `"key_id":"k1",`, `"key_id":"k1","kid":"k1",`, 1),
		"signatures is null": strings.Replace(validEnvelope, `[{"algorithm":"EC_SIGN_P384_SHA384","key_id":"k1","signature_b64":"AAEC"}]`, `null`, 1),
	}
	if _, err := parseEnvelope([]byte(validEnvelope)); err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}
	for name, data := range cases {
		if _, err := parseEnvelope([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseEnvelopeAcceptsWhitespace(t *testing.T) {
	pretty := strings.NewReplacer(`{"`, "{\r\n  \"", `","`, "\",\r\n  \"", `":`, `" : `).Replace(validEnvelope)
	a, err := parseEnvelope([]byte(validEnvelope))
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseEnvelope([]byte(pretty))
	if err != nil {
		t.Fatalf("pretty envelope: %v\n%s", err, pretty)
	}
	if !bytes.Equal(a.canonicalWithoutToken(), b.canonicalWithoutToken()) {
		t.Error("canonical form depends on whitespace")
	}
}

func TestDecodePayload(t *testing.T) {
	raw := []byte(`{"purpose":"package-signature","manifest_sha256":"ab","package":"p","witnessed_at":"x"}`)
	for _, enc := range []*base64.Encoding{base64.URLEncoding, base64.RawURLEncoding} {
		p, err := decodePayload(enc.EncodeToString(raw))
		if err != nil {
			t.Fatal(err)
		}
		if p.Purpose != "package-signature" || p.ManifestSHA256 != "ab" || p.Package != "p" {
			t.Errorf("got %+v", p)
		}
	}

	// Standard base64 (with + or /) is not base64url.
	std := base64.StdEncoding.EncodeToString([]byte(`{"purpose":">>>???"}`))
	if !strings.ContainsAny(std, "+/") {
		t.Fatalf("test payload %q has no + or /", std)
	}
	bad := map[string]string{
		"standard alphabet": std,
		"array":             base64.RawURLEncoding.EncodeToString([]byte(`[]`)),
		"null":              base64.RawURLEncoding.EncodeToString([]byte(`null`)),
		"number purpose":    base64.RawURLEncoding.EncodeToString([]byte(`{"purpose":1}`)),
		"duplicate purpose": base64.RawURLEncoding.EncodeToString([]byte(`{"purpose":"a","purpose":"b"}`)),
		"not base64":        "!!!",
	}
	for name, b64 := range bad {
		if _, err := decodePayload(b64); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
