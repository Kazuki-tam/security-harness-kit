# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Notes for releases through v0.8.1 are in [`docs/release-notes/`](docs/release-notes/).

## [Unreleased]

### Security

- Bump `serde_json` from 1.0.154 to 1.0.157
  ([#525](https://github.com/Kazuki-tam/security-harness-kit/pull/525)).
  [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649),
  "Deserializing RawValue from Map skips JSON validation": deserializing
  `RawValue` from a `Map<String, Value>` that holds untrusted data can leave
  it holding text that is not a single valid JSON value, including commas or
  newlines. Patched in `serde_json` `>= 1.0.157`; `< 1.0.131` is unaffected.
  Parsing `RawValue` directly from JSON text (`from_str`, `from_slice`,
  `from_reader`) or from `Value` (`from_value`) is unaffected. This repository
  has no `RawValue` use.
  [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650),
  "Parsing Value from untrusted input can overflow stack" (denial of service):
  the deserializer normally stops at a nesting depth of 128, and a crafted
  `$serde_json::private::RawValue` payload bypasses that limit and can overflow
  the stack while parsing into `Value`. Patched in `serde_json` `>= 1.0.157`;
  `< 1.0.29` is unaffected. The CLI parses AI hook payloads into `Value`, so
  hook stdin is affected.

[Unreleased]: https://github.com/Kazuki-tam/security-harness-kit/compare/v0.8.1...HEAD
