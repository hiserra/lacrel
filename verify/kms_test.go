package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestKMSMLDSA87Fixture checks a real Cloud KMS PQ_SIGN_ML_DSA_87 signature,
// which confirms the empty-context, pure ML-DSA reading of the spec. It
// skips until the first signer key exists (testdata/kms/README.md).
func TestKMSMLDSA87Fixture(t *testing.T) {
	dir := filepath.Join("testdata", "kms")
	signature, err := os.ReadFile(filepath.Join(dir, "signature"))
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("no Cloud KMS ML-DSA-87 signature yet; see testdata/kms/README.md")
	}
	if err != nil {
		t.Fatal(err)
	}
	pemText, err := os.ReadFile(filepath.Join(dir, "public_key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	message, err := os.ReadFile(filepath.Join(dir, "message"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := parsePublicKey(algMLDSA87, string(pemText))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySignature(algMLDSA87, pub, message, signature); err != nil {
		t.Fatalf("Cloud KMS signature does not verify: %v", err)
	}
}
