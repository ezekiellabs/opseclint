# Reduce an ATT&CK Enterprise STIX bundle to the techniques the Ezekiel Index
# counts: every attack-pattern that is neither revoked nor deprecated, keyed by
# its ATT&CK id (sub-techniques included, as their own entries).
#
#   jq -f index/attack.jq enterprise-attack-20.1.json
#
# Output: {"T1003.008": {"name": "...", "platforms": ["Linux", ...]}, ...}
[ .objects[]
  | select(.type == "attack-pattern")
  | select((.revoked // false) | not)
  | select((.x_mitre_deprecated // false) | not)
  | { id: (.external_references[]
           | select(.source_name == "mitre-attack")
           | .external_id),
      name,
      platforms: (.x_mitre_platforms // []) }
]
| map({ (.id): { name, platforms } })
| add
