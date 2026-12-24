package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"
)

// The signature algorithms a detached file may use (docs/spec.md,
// Signature algorithms). Names are the Cloud KMS algorithm names.
const (
	algP384    = "EC_SIGN_P384_SHA384"
	algMLDSA87 = "PQ_SIGN_ML_DSA_87"
)

// keyEntry is one key in a signer's published key list. A key is valid
// from valid_from up to, not including, valid_until and revoked_at.
type keyEntry struct {
	Kid          string     `json:"kid"`
	Algorithm    string     `json:"algorithm"`
	PublicKeyPEM string     `json:"public_key_pem"`
	ValidFrom    time.Time  `json:"valid_from"`
	ValidUntil   *time.Time `json:"valid_until"`
	RevokedAt    *time.Time `json:"revoked_at"`
	pub          any
}

type keyList struct {
	keys  []*keyEntry
	byKid map[string]*keyEntry
}

// loadKeyList reads a key list given with flagName. Any problem with the
// list is exit 2: the verifier cannot start without the keys it was given.
func loadKeyList(flagName, path, pkgPath string) (*keyList, error) {
	if inside(pkgPath, path) {
		return nil, unreadable(flagName, "inside the package (a package cannot supply its own keys)")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, unreadable(flagName, err.Error())
	}
	var doc struct {
		Keys *[]*keyEntry `json:"keys"`
	}
	if err := json.Unmarshal(data, &doc, json.RejectUnknownMembers(true)); err != nil {
		return nil, unreadable(flagName, err.Error())
	}
	if doc.Keys == nil {
		return nil, unreadable(flagName, `no "keys" list`)
	}
	kl := &keyList{keys: *doc.Keys, byKid: map[string]*keyEntry{}}
	for i, k := range kl.keys {
		if k == nil || k.Kid == "" {
			return nil, unreadable(flagName, fmt.Sprintf("key %d has no kid", i+1))
		}
		// The kid is printed on the OK line, so it must not be able to
		// move the cursor, start a new line or reorder text.
		if strings.IndexFunc(k.Kid, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			return nil, unreadable(flagName, fmt.Sprintf("key %d: kid %q has characters that are not printable", i+1, k.Kid))
		}
		if _, dup := kl.byKid[k.Kid]; dup {
			return nil, unreadable(flagName, fmt.Sprintf("kid %s is listed twice", k.Kid))
		}
		if k.ValidFrom.IsZero() {
			return nil, unreadable(flagName, fmt.Sprintf("kid %s: valid_from missing", k.Kid))
		}
		if k.pub, err = parsePublicKey(k.Algorithm, k.PublicKeyPEM); err != nil {
			return nil, unreadable(flagName, fmt.Sprintf("kid %s: %v", k.Kid, err))
		}
		kl.byKid[k.Kid] = k
	}
	return kl, nil
}

// parsePublicKey reads one PEM PUBLIC KEY (SubjectPublicKeyInfo) and checks
// it is the key type algorithm names.
func parsePublicKey(algorithm, pemText string) (any, error) {
	block, rest := pem.Decode([]byte(pemText))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("public_key_pem is not a PEM PUBLIC KEY")
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("public_key_pem has more than one PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("public_key_pem: %w", err)
	}
	switch algorithm {
	case algP384:
		if k, ok := pub.(*ecdsa.PublicKey); ok && k.Curve == elliptic.P384() {
			return k, nil
		}
	case algMLDSA87:
		if k, ok := pub.(*mldsa.PublicKey); ok && k.Parameters() == mldsa.MLDSA87() {
			return k, nil
		}
	default:
		return nil, fmt.Errorf("unknown algorithm %s", algorithm)
	}
	return nil, fmt.Errorf("public_key_pem is a %T, not a %s key", pub, algorithm)
}

func (k *keyEntry) validAt(t time.Time) bool {
	return !t.Before(k.ValidFrom) &&
		(k.ValidUntil == nil || t.Before(*k.ValidUntil)) &&
		(k.RevokedAt == nil || t.Before(*k.RevokedAt))
}

// verifySignature checks sig over message. P-384 signs the SHA-384 of the
// message (ASN.1 DER); ML-DSA-87 is pure ML-DSA with an empty context.
func verifySignature(algorithm string, pub any, message, sig []byte) error {
	switch algorithm {
	case algP384:
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("%T is not a P-384 key", pub)
		}
		h := sha512.Sum384(message)
		if !ecdsa.VerifyASN1(k, h[:], sig) {
			return errors.New("ECDSA signature does not verify")
		}
		return nil
	case algMLDSA87:
		k, ok := pub.(*mldsa.PublicKey)
		if !ok {
			return fmt.Errorf("%T is not an ML-DSA-87 key", pub)
		}
		return mldsa.Verify(k, message, sig, &mldsa.Options{})
	}
	return fmt.Errorf("unknown algorithm %s", algorithm)
}
