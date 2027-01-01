# Render an Ezekiel Index result (index.json) as Markdown.
#
#   jq -r -f index/render.jq index.json
def row: "| \(.name) | \(.sensor) | **\(.floor_pct)%** – \(.ceiling_pct)% | \(.live) | \(.unknown) | \(.dark) | \(.unassessed) | \(.rules.dead) of \(.rules.total - .rules.not_analyzed) |";
def short: .[0:7];
"# The Ezekiel Index\n",
"How much of ATT&CK can the public SigmaHQ ruleset detect on a host running a",
"widely deployed sensor config? A technique counts when at least one rule",
"tagged with it can fire on what the config collects.\n",
"Generated \(.generated) by opseclint \(.opseclint). Methodology:",
"[docs/design/ezekiel-index.md](https://github.com/ezekiellabs/opseclint/blob/main/docs/design/ezekiel-index.md).\n",
"## Results\n",
"The range runs from techniques with a LIVE rule (the floor) to those with a",
"LIVE or UNKNOWN rule (the ceiling). DARK techniques have rules and the config",
"provably feeds none of them. UNASSESSED techniques have no rule this sensor",
"feeds: SigmaHQ has none, or only rules for log sources the config does not",
"describe.\n",
(.platforms | to_entries[] |
  "- **\(.key)**: \(.value.techniques) ATT&CK techniques and sub-techniques; SigmaHQ tags rules with \(.value.sigma_tagged) of them."),
"",
"| Config | Sensor | Detectable | Live | Unknown | Dark | Unassessed | Dead rules |",
"| --- | --- | --- | --- | --- | --- | --- | --- |",
(.results[] | row),
"",
"## Inputs\n",
"Every input is pinned. Re-run with `scripts/ezekiel-index.sh --from index.json`.\n",
"| Input | Source | Revision |",
"| --- | --- | --- |",
"| \(.inputs.ruleset.name) | \(.inputs.ruleset.repo) | `\(.inputs.ruleset.ref | short)` |",
"| \(.inputs.attack.name) \(.inputs.attack.version) | \(.inputs.attack.repo) | `\(.inputs.attack.ref | short)` |",
(.inputs.configs[] | "| \(.name) | \(.repo) | `\(.ref | if test("^[0-9a-f]{40}$") then short else . end)` |"),
"",
(if ([.inputs.configs[] | select(.note)] | length) > 0 then
  "Notes:\n", (.inputs.configs[] | select(.note) | "- \(.name): \(.note)") else empty end)
