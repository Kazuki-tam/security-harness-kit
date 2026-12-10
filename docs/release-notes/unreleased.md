## Highlights

- **`shk scan --artifacts` checks build output for embedded secrets.** Bundles and source maps under `dist/` or `build/` are excluded from a normal scan, usually gitignored, and often larger than 1 MiB. `shk scan --artifacts dist` scans that tree.

## Read before upgrading

### `shk scan <excluded-path>` is no longer an empty result

When every file in the target is left out by `[scan]` include/exclude patterns, or a directory's files are all gitignored, `shk scan` reports one info finding, `scan.target_excluded`, instead of "No findings.". Human output shows it without `--verbose`. JSON includes it in `findings`. SARIF reports it as `level: note` with security-severity `0.0`.

The exit code is unchanged at the default threshold and at `--fail-on` `low`, `medium`, `high`, and `critical`. `--fail-on info`, or `scan_fail_on = "info"`, now exits 1 for that target.

`--hook-mode`, `--staged`, `--changed-since`, and `--git-history` do not emit `scan.target_excluded`. A hook still scans the contents of an excluded path the tool is about to read, and still blocks when that content meets the hook threshold. A whole-tree scan that reads at least one file does not emit the finding. In `--artifacts` mode the finding names `[scan] artifact_exclude` and does not suggest `--artifacts` again.

## Added

- `shk scan --artifacts [PATH]`. It does not honor `.gitignore`, `.git/info/exclude`, global Git excludes, or `.ignore` files. `[scan] include` and `exclude` do not apply. `[scan] artifact_exclude` is matched relative to the scanned directory (defaults leave out `.git/`, `node_modules/`, media, and fonts; `**/<name>/**` directories are not descended into). The per-file limit is `[scan] artifact_max_file_size_bytes` (32 MiB default, 128 MiB cap). `0` uses the default; a larger value is clamped. Either case adds a low finding `policy.artifact_max_file_size_bytes` and does not fail policy load. Allowlists, inline `shk-ignore`, and project-relative finding paths are unchanged. The flag conflicts with `--staged`, `--changed-since`, `--git-history`, and `--hook-mode`.
- A symlink file named as an `--artifacts` target, whose target is outside that file's directory, is reported as info `scan.symlink_skipped` and is not read unless `--follow-symlinks`. A directory scan with `--artifacts` that leaves symlinked files unread reports one info `scan.symlink_skipped` with their count.
