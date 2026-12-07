## Fixed

- Bump `serde_json` from 1.0.154 to 1.0.157. [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650) is a local denial of service: a crafted AI hook payload can overflow the stack and abort `shk`. It does not run code. [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649) has no affected call site in this repository, which does not use `RawValue`. ([#525](https://github.com/Kazuki-tam/security-harness-kit/pull/525))
