# Changelog

All notable changes to `tpt-shatter-vault-service` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `tpt-shatter-vault` binary: serves one `FileVault` over mTLS from a JSON config, with its own sealing key and retention purges. Client certificates must chain to `client_ca`.
- `RemoteVault`: a `VaultBackend` that talks to a served vault, so the node can use a vault on another host.
- HTTP/1.1 protocol over TLS 1.3, one request per connection: `PUT`, `GET`, and `DELETE` on `/v1/fragments/{id}`. Errors are fixed codes with no body.
- Loopback mTLS tests in `src/tests.rs`.
