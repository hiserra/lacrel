# Cloud KMS ML-DSA-87 fixture

`TestKMSMLDSA87Fixture` (`verify/kms_test.go`) checks one real signature from
a Google Cloud KMS `PQ_SIGN_ML_DSA_87` key. It confirms that `lacrel-verify`
reads KMS signatures as pure ML-DSA-87 with an empty context
(`docs/spec.md`, Signature algorithms). Until these files exist the test
skips, and the ML-DSA check is tested only against Go's own signer.

Make the three files once, from the first signer key version (fictional
names below; use a test key, never a production signing key):

```sh
printf 'lacrel kms fixture\n' > message
gcloud kms keys versions get-public-key 1 \
  --key notary-mldsa87 --keyring notary --location us-central1 \
  --public-key-format pem --output-file public_key.pem
gcloud kms asymmetric-sign --version 1 \
  --key notary-mldsa87 --keyring notary --location us-central1 \
  --input-file message --signature-file signature
```

- `public_key.pem`: the key as a PEM `PUBLIC KEY` (SubjectPublicKeyInfo).
- `message`: the bytes that were signed.
- `signature`: the raw signature bytes (4627 bytes for ML-DSA-87).

Commit all three; then `go test -run KMS -v ./...` must pass, not skip.
