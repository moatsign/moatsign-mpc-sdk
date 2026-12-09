#!/usr/bin/env bash
# In-checkout examples may replace the SDK to ../.. only.
# Copy-out callers must delete that replace and pin a released SDK version.
# Never replace github.com/moatsign/moatsign-mpc (the node module).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
EXPECTED='replace github.com/moatsign/moatsign-mpc-sdk => ../..'
NODE_MOD='github.com/moatsign/moatsign-mpc'

fail() {
  echo "$1" >&2
  exit 1
}

trim() {
  local s=$1
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

first_field() {
  local line=$1
  set -f
  set -- $line
  set +f
  printf '%s' "${1:-}"
}

relpath_under_root() {
  local path=$1
  case "$path" in
    "$ROOT"/*) printf '%s' "${path#$ROOT/}" ;;
    *) fail "internal: path not under repo root: $path" ;;
  esac
}

is_example_top_level_gomod() {
  local relpath=$1
  [[ "$relpath" =~ ^examples/[^/]+/go\.mod$ ]]
}

is_nested_example_gomod() {
  local relpath=$1
  [[ "$relpath" == examples/* ]] && ! is_example_top_level_gomod "$relpath"
}

check_node_replace_on_line() {
  local relpath=$1
  local line=$2
  local mod
  mod=$(first_field "$line")
  if [[ "$mod" == "$NODE_MOD" ]]; then
    fail "$relpath: must not replace $NODE_MOD"
  fi
}

check_file_no_node_replace() {
  local file=$1
  local relpath=$2
  local in_block=0
  local line trimmed mod

  while IFS= read -r line || [[ -n "$line" ]]; do
    trimmed=$(trim "$line")
    [[ -z "$trimmed" || "$trimmed" == //* ]] && continue

    if (( in_block )); then
      if [[ "$trimmed" == ")" ]]; then
        in_block=0
        continue
      fi
      check_node_replace_on_line "$relpath" "$trimmed"
      continue
    fi

    if [[ "$trimmed" == "replace (" ]]; then
      in_block=1
      continue
    fi

    if [[ "$trimmed" == replace\ * ]]; then
      mod=$(first_field "${trimmed#replace }")
      if [[ "$mod" == "$NODE_MOD" ]]; then
        fail "$relpath: must not replace $NODE_MOD"
      fi
    fi
  done <"$file"
}

check_non_example_gomod() {
  local file=$1
  local relpath=$2
  local line trimmed

  while IFS= read -r line || [[ -n "$line" ]]; do
    trimmed=$(trim "$line")
    [[ -z "$trimmed" || "$trimmed" == //* ]] && continue
    if [[ "$trimmed" == replace\ * ]]; then
      fail "$relpath: replace directives are not allowed here"
    fi
  done <"$file"
}

check_example_gomod() {
  local file=$1
  local relpath=$2
  local line trimmed count=0

  while IFS= read -r line || [[ -n "$line" ]]; do
    trimmed=$(trim "$line")
    [[ -z "$trimmed" || "$trimmed" == //* ]] && continue
    if [[ "$trimmed" == replace\ * ]]; then
      if [[ "$trimmed" == "replace (" ]]; then
        fail "$relpath: block replace is not allowed in examples"
      fi
      count=$((count + 1))
      if [[ "$trimmed" != "$EXPECTED" ]]; then
        fail "$relpath: example replace must be exactly: $EXPECTED"
      fi
    fi
  done <"$file"

  if [[ "$count" -eq 0 ]]; then
    fail "$relpath: missing required example replace line"
  fi
  if [[ "$count" -gt 1 ]]; then
    fail "$relpath: example go.mod allows only one replace line"
  fi
}

while IFS= read -r -d '' gomod; do
  relpath=$(relpath_under_root "$gomod")

  if is_nested_example_gomod "$relpath"; then
    fail "$relpath: nested examples go.mod is not allowed"
  fi

  check_file_no_node_replace "$gomod" "$relpath"

  if is_example_top_level_gomod "$relpath"; then
    check_example_gomod "$gomod" "$relpath"
  else
    check_non_example_gomod "$gomod" "$relpath"
  fi
done < <(find "$ROOT" \( -path '*/vendor/*' -prune \) -o -name go.mod -print0)

echo 'example replace check: ok'