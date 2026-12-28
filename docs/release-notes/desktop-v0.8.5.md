## Highlights

- **A crafted Excel workbook can no longer stall a project scan or file masking.** Reading the list of sheets took time quadratic in their number, so a small `.xlsx` file with thousands of sheet entries could keep the app busy for a long time. ([#602](https://github.com/Kazuki-tam/security-harness-kit/pull/602))

The new `shk scan --table` option and the cell positions of findings are in the CLI only. Findings in the app look the same as before.
