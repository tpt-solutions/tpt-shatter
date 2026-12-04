# TLS test fixtures

**TEST ONLY.** These ECDSA P-256 keys and certificates exist only to exercise the
gateway's TLS code in tests. They are not secret and must never be used in a deployment.
The CA key signs only these test certificates. The key files are git-ignored (`*.pem`,
`*.key`), so generate them before building or testing on a fresh checkout:

```sh
bash scripts/gen-test-fixtures.sh
```

CI runs the same script before `clippy` and `cargo test`.
