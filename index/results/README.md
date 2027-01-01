# Published Ezekiel Index results

One directory per published month, `YYYY-MM/`, each holding the full
`index.json` and its rendered `INDEX.md`. A result is committed here only once
it is published; the monthly workflow itself publishes nothing.

Re-run any of them exactly:

```console
$ scripts/ezekiel-index.sh --from index/results/2027-01/index.json --out rerun
```

The raw per-rule `--feasibility --json` reports are not committed (several MB
a month). `--from` regenerates them with the same verdicts, but not byte for
byte: they record the absolute paths of each run's temporary config files.
`index.json` itself regenerates identically apart from its `generated` time.

| Month | SigmaHQ | Run |
| --- | --- | --- |
| [2027-01](2027-01/INDEX.md) | `86223ef` | scheduled run [53162015614](https://github.com/ezekiellabs/opseclint/actions/runs/53162015614), reproduced locally with the same inputs |

Methodology: [docs/design/ezekiel-index.md](../../docs/design/ezekiel-index.md).
