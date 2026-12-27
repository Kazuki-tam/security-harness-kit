## Highlights

- **File masking no longer leaves a key in the output when a stray byte stands in front of it.** The app reads text files that are not valid UTF-8 as CP932 (Shift_JIS). A stray byte directly in front of a key was joined with the key's first letter, so no rule matched, almost the whole key stayed in the masked file, and nothing was reported. Such keys are now masked and reported. ([#597](https://github.com/Kazuki-tam/security-harness-kit/pull/597))

This affects `.txt`, `.md`, `.json`, `.yaml`, `.yml`, `.csv` and `.log` files that are not valid UTF-8. If you masked such files with an earlier version and shared the result, mask them again and compare. `shk mask` in the CLI is not affected.

## Added

- Project scans in the app read CP932 `.csv` and `.tsv` files, as `shk scan` does since v0.8.4, so Japanese personal data that was missed before can now be reported. Such a file gets the info finding `scan.decoded_legacy_encoding`, because the encoding is a guess. ([#594](https://github.com/Kazuki-tam/security-harness-kit/pull/594), [#596](https://github.com/Kazuki-tam/security-harness-kit/pull/596))

## Changed

- The character that a stray byte was joined to is masked together with the key. In rare cases, half of a Japanese character next to a value is read as part of the value, and that character is masked too.
- UTF-32 files and damaged UTF-8 files are now refused in the mask view instead of being shown as the wrong characters. ([#594](https://github.com/Kazuki-tam/security-harness-kit/pull/594))

## Fixed

- US phone matches no longer span rows and cells, which also damaged amounts next to a phone number. A US number split by a tab or a line break is no longer detected. ([#593](https://github.com/Kazuki-tam/security-harness-kit/pull/593))
