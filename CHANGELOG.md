# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Notes for releases through v0.8.1 are in [`docs/release-notes/`](docs/release-notes/).
The release workflow publishes a file from that directory
(`vX.Y.Z.md` or `desktop-vX.Y.Z.md`), not this file.

## [Unreleased]

### Security

- Bump `serde_json` from 1.0.154 to 1.0.157
  ([#525](https://github.com/Kazuki-tam/security-harness-kit/pull/525)).
  - [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649):
    deserializing `RawValue` from a `Map<String, Value>` skips JSON validation
    (patched in `>= 1.0.157`; unaffected `< 1.0.131`). This repository does not
    use `RawValue`.
  - [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650):
    parsing `Value` from untrusted input can overflow the stack (patched in
    `>= 1.0.157`; unaffected `< 1.0.29`). A crafted AI hook payload can abort
    `shk`.

[Unreleased]: https://github.com/Kazuki-tam/security-harness-kit/compare/v0.8.1...HEAD
