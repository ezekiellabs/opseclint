#!/usr/bin/env bash
#
# Compute the Ezekiel Index: across the public SigmaHQ ruleset and the sensor
# configs people actually deploy, how much of ATT&CK can a rule fire on?
#
#   ezekiel-index.sh [--out DIR] [--opseclint BIN]
#                               run against the revisions pinned in
#                               index/sources.json (reproducible)
#   ezekiel-index.sh --latest   move every git source to upstream HEAD first,
#                               and record the commits it resolved
#   ezekiel-index.sh --from INDEX.json
#                               re-run exactly the inputs a previous result
#                               recorded
#   ezekiel-index.sh --self-test
#                               offline: score the fixtures in index/fixtures
#                               and compare against the expected result
#
# Writes DIR/index.json (the result, inputs included), DIR/INDEX.md, and
# DIR/reports/<config>.json (the raw --feasibility --json report each number
# came from). Methodology: docs/design/ezekiel-index.md.
#
# Nothing here publishes anything. A result is a set of files; where it goes is
# a separate, deliberate step.

set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
index_dir="$repo_root/index"

die() { printf '%s\n' "error: $*" >&2; exit 1; }
log() { printf '%s\n' "$*" >&2; }

for tool in jq git curl sha256sum; do
  command -v "$tool" >/dev/null || die "$tool is required"
done

# Global so the EXIT trap can still see it.
scratch=""
cleanup() { [ -n "$scratch" ] && rm -rf "$scratch"; return 0; }
trap cleanup EXIT

self_test() {
  local fx="$index_dir/fixtures" got
  got=$(jq -f "$index_dir/attack.jq" "$fx/attack-stix.json" > "${TMPDIR:-/tmp}/ezi-attack.$$.json" &&
    jq --slurpfile attack "${TMPDIR:-/tmp}/ezi-attack.$$.json" \
      --arg platform Linux \
      --argjson config '{"id": "fixture", "name": "fixture", "sensor": "auditd"}' \
      -f "$index_dir/score.jq" "$fx/report.json")
  rm -f "${TMPDIR:-/tmp}/ezi-attack.$$.json"
  if ! diff -u "$fx/expected.json" <(printf '%s\n' "$got" | jq -S .); then
    die "self-test: score.jq output differs from index/fixtures/expected.json"
  fi
  log "self-test: ok"
}

# Fetch one commit of a git repository into DIR, without its history.
git_checkout() {
  local repo=$1 ref=$2 dir=$3
  git init -q "$dir"
  git -C "$dir" fetch -q --depth 1 "$repo" "$ref"
  git -C "$dir" -c advice.detachedHead=false checkout -q FETCH_HEAD
}

# Download URL to FILE and require its SHA-256 to be WANT.
fetch_verified() {
  local url=$1 file=$2 want=$3 got
  curl -sSfL --retry 3 -o "$file" "$url"
  got=$(sha256sum "$file" | cut -d' ' -f1)
  [ "$got" = "$want" ] || die "$url: sha256 $got, expected $want"
}

out="$PWD/ezekiel-index-out"
bin=""
latest=0
sources="$index_dir/sources.json"

while [ $# -gt 0 ]; do
  case $1 in
    --out) out=$2; shift 2 ;;
    --opseclint) bin=$2; shift 2 ;;
    --latest) latest=1; shift ;;
    --from) sources=$2; shift 2 ;;
    --self-test) self_test; exit 0 ;;
    -h|--help) sed -n '2,24p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

if [ -z "$bin" ]; then
  if [ -x "$repo_root/target/release/opseclint" ]; then
    bin="$repo_root/target/release/opseclint"
  elif command -v opseclint >/dev/null; then
    bin=$(command -v opseclint)
  else
    die "no opseclint binary: run cargo build --release, or pass --opseclint BIN"
  fi
fi

# A previous index.json carries its inputs under .inputs; sources.json is the
# inputs themselves.
inputs=$(jq 'if has("inputs") then .inputs else del(._comment) end' "$sources")
[ "$(jq -r '.configs | length' <<<"$inputs")" -gt 0 ] || die "$sources lists no configs"

if [ "$latest" = 1 ]; then
  head_of() { git ls-remote "$1" HEAD | awk '$2 == "HEAD" { print $1 }'; }
  ruleset_repo=$(jq -r '.ruleset.repo' <<<"$inputs")
  inputs=$(jq --arg ref "$(head_of "$ruleset_repo")" '.ruleset.ref = $ref' <<<"$inputs")
  n=$(jq '.configs | length' <<<"$inputs")
  for ((i = 0; i < n; i++)); do
    [ "$(jq -r ".configs[$i].kind" <<<"$inputs")" = git ] || continue
    repo=$(jq -r ".configs[$i].repo" <<<"$inputs")
    inputs=$(jq --argjson i "$i" --arg ref "$(head_of "$repo")" '.configs[$i].ref = $ref' <<<"$inputs")
  done
fi

scratch=$(mktemp -d)
mkdir -p "$out/reports"

# The denominator: ATT&CK Enterprise at a pinned, hash-checked bundle.
attack_url="$(jq -r '.attack.repo | sub("https://github.com/"; "https://raw.githubusercontent.com/")' <<<"$inputs")/$(jq -r '.attack.ref' <<<"$inputs")/$(jq -r '.attack.path' <<<"$inputs")"
log "fetching ATT&CK $(jq -r '.attack.version' <<<"$inputs")"
fetch_verified "$attack_url" "$scratch/attack-stix.json" "$(jq -r '.attack.sha256' <<<"$inputs")"
jq -f "$index_dir/attack.jq" "$scratch/attack-stix.json" > "$scratch/techniques.json"

log "fetching $(jq -r '.ruleset.name' <<<"$inputs") at $(jq -r '.ruleset.ref' <<<"$inputs")"
git_checkout "$(jq -r '.ruleset.repo' <<<"$inputs")" "$(jq -r '.ruleset.ref' <<<"$inputs")" "$scratch/ruleset"
rules_dir="$scratch/ruleset/$(jq -r '.ruleset.path' <<<"$inputs")"
[ -d "$rules_dir" ] || die "ruleset path $(jq -r '.ruleset.path' <<<"$inputs") not found"

n=$(jq '.configs | length' <<<"$inputs")
for ((i = 0; i < n; i++)); do
  cfg=$(jq -c ".configs[$i]" <<<"$inputs")
  id=$(jq -r .id <<<"$cfg")
  kind=$(jq -r .kind <<<"$cfg")
  repo=$(jq -r .repo <<<"$cfg")
  ref=$(jq -r .ref <<<"$cfg")
  log "config $id ($ref)"
  case $kind in
    git)
      git_checkout "$repo" "$ref" "$scratch/cfg-$id"
      file="$scratch/cfg-$id/$(jq -r .path <<<"$cfg")"
      [ -e "$file" ] || die "$id: $(jq -r .path <<<"$cfg") not found at $ref"
      ;;
    release)
      file="$scratch/cfg-$id-$(jq -r .asset <<<"$cfg")"
      fetch_verified "$repo/releases/download/$ref/$(jq -r .asset <<<"$cfg")" "$file" "$(jq -r .sha256 <<<"$cfg")"
      ;;
    *) die "$id: unknown source kind $kind" ;;
  esac

  # One sensor, one platform, one invocation. auditd configs declare execve as
  # the process_creation source, which is how Linux process rules are read.
  case $(jq -r .sensor <<<"$cfg") in
    sysmon) platform=Windows; args=(--sysmon-config "$file") ;;
    auditd) platform=Linux; args=(--audit-rules "$file" --process-creation auditd) ;;
    *) die "$id: unknown sensor" ;;
  esac
  # --feasibility exits non-zero only with --ci; any failure here is real.
  "$bin" --feasibility --sigma "$rules_dir" "${args[@]}" --json > "$out/reports/$id.json"
  jq --slurpfile attack "$scratch/techniques.json" --arg platform "$platform" \
    --argjson config "$cfg" -f "$index_dir/score.jq" "$out/reports/$id.json" \
    > "$scratch/result-$id.json"
done

version=$("$bin" --version | awk '{print $NF}')
jq -s \
  --argjson inputs "$inputs" \
  --arg generated "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg version "$version" \
  --slurpfile attack "$scratch/techniques.json" '
  {
    index: "ezekiel",
    schema: 1,
    generated: $generated,
    opseclint: $version,
    inputs: $inputs,
    platforms: (group_by(.platform) | map({
      key: .[0].platform,
      value: { techniques: .[0].techniques, sigma_tagged: .[0].sigma_tagged }
    }) | from_entries),
    results: .
  }' "$scratch"/result-*.json > "$scratch/index.json"

# Keep the configs in sources.json order, not glob order.
jq '.results |= (. as $r | [ $r[] ] | sort_by(.config as $c | ($order | index($c))))' \
  --argjson order "$(jq '[.configs[].id]' <<<"$inputs")" "$scratch/index.json" > "$out/index.json"
jq -r -f "$index_dir/render.jq" "$out/index.json" > "$out/INDEX.md"

log "wrote $out/index.json and $out/INDEX.md"
jq -r '.results[] | "  \(.name): \(.floor_pct)% – \(.ceiling_pct)% (\(.dark) dark)"' "$out/index.json" >&2
