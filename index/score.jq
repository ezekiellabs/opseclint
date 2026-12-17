# Score one `opseclint --feasibility --json` report for the Ezekiel Index.
#
#   jq --slurpfile attack techniques.json \
#      --arg platform Windows \
#      --argjson config '{"id": "...", ...}' \
#      -f index/score.jq report.json
#
# A technique is any non-revoked, non-deprecated ATT&CK Enterprise technique or
# sub-technique whose platforms include $platform (the denominator). Each one
# lands in exactly one band, from the verdicts of the rules tagged with it:
#
#   live      at least one tagged rule is LIVE: its records are collected
#             unfiltered, so the rule can fire
#   unknown   none LIVE, at least one UNKNOWN: only filtered collection could
#             feed it, and the analysis cannot say whether the filter lets the
#             attack through
#   dark      rules exist and were assessed, and every one is DEAD: the config
#             provably cannot feed any of them
#   unassessed  no tagged rule this sensor feeds (none written, or only rules
#             for log sources the config does not describe)
#
# Ids match exactly: a rule tagged with a parent technique counts for the
# parent only, never for its sub-techniques, and the reverse.

($attack[0]) as $all
| ($all | with_entries(select(.value.platforms | index($platform)))) as $den
| .rules as $rules
# technique id -> verdicts of every rule tagged with it
| (reduce $rules[] as $r ({};
      reduce ($r.techniques // [])[] as $t (.; .[$t] += [$r.verdict]))) as $by
| [ $den | keys[] as $t
    | ($by[$t] // []) as $v
    | ($v | map(select(. != "not_analyzed"))) as $a
    | { id: $t,
        band: (if ($a | index("live")) then "live"
               elif ($a | index("unknown")) then "unknown"
               elif ($a | length) > 0 then "dark"
               else "unassessed" end),
        tagged: (($v | length) > 0) } ] as $rows
| ($den | length) as $n
| def band($b): [ $rows[] | select(.band == $b) | .id ];
  def pct($k): if $n == 0 then 0 else ((1000 * $k / $n) | round) / 10 end;
{
  config: $config.id,
  name: $config.name,
  sensor: $config.sensor,
  platform: $platform,
  rules: .summary,
  techniques: $n,
  sigma_tagged: ([ $rows[] | select(.tagged) ] | length),
  live: (band("live") | length),
  unknown: (band("unknown") | length),
  dark: (band("dark") | length),
  unassessed: (band("unassessed") | length),
  floor_pct: pct(band("live") | length),
  ceiling_pct: pct((band("live") + band("unknown")) | length),
  dark_pct: pct(band("dark") | length),
  off_platform_tags: ([ $by | keys[] | select($den[.] == null) ] | length),
  bands: { live: band("live"), unknown: band("unknown"), dark: band("dark") }
}
