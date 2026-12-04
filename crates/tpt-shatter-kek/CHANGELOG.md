# Changelog

All notable changes to `tpt-shatter-kek` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `tpt-shatter-kek` binary with `generate`, `seal`, and `unseal` commands. Keys are written mode 0400.
- Shamir custody: the KEK is split 2-of-3 over GF(256), and two custodians are needed at every boot.
- Cloud custody: `--kms-wrap` and `--kms-unwrap` run an operator-supplied program, with no shell. The blob stores only the wrapped KEK.
- The custody mode is authenticated in the blob header, so it cannot be changed to a weaker one.
