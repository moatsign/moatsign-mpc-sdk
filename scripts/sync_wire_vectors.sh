#!/usr/bin/env bash
# Copy 07's authoritative wire contract into this repo.
# Usage: scripts/sync_wire_vectors.sh <07-repo-path>
# Copies docs/wire and testdata/wire, checks byte-identical, then writes
# docs/wire/SOURCE_REV:
#   REV=<40-char HEAD>
#   DIRTY=0|1
# DIRTY=1 when `git status --porcelain -- docs/wire testdata/wire` is non-empty.
# SOURCE_REV lives only on the 08 copy. This script does not use submodules.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <07-repo-path>" >&2
  exit 2
fi

SRC=$(cd "$1" && pwd)
ROOT=$(cd "$(dirname "$0")/.." && pwd)

if [[ ! -f "$SRC/docs/wire/README.md" ]]; then
  echo "missing $SRC/docs/wire/README.md" >&2
  exit 1
fi
if [[ ! -d "$SRC/testdata/wire" ]]; then
  echo "missing $SRC/testdata/wire" >&2
  exit 1
fi
if ! git -C "$SRC" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "not a git work tree: $SRC" >&2
  exit 1
fi

REV=$(git -C "$SRC" rev-parse HEAD)
if [[ ! "$REV" =~ ^[0-9a-f]{40}$ ]]; then
  echo "unexpected rev: $REV" >&2
  exit 1
fi
DIRTY=0
if [[ -n "$(git -C "$SRC" status --porcelain -- docs/wire testdata/wire)" ]]; then
  DIRTY=1
fi

rm -rf "$ROOT/docs/wire" "$ROOT/testdata/wire"
mkdir -p "$ROOT/docs/wire" "$ROOT/testdata/wire"
cp -R "$SRC/docs/wire/." "$ROOT/docs/wire/"
cp -R "$SRC/testdata/wire/." "$ROOT/testdata/wire/"
rm -f "$ROOT/docs/wire/SOURCE_REV"

verify_tree() {
  local src="$1" dst="$2" label="$3"
  local f rel
  while IFS= read -r -d '' f; do
    rel="${f#"$src"/}"
    if [[ ! -f "$dst/$rel" ]]; then
      echo "byte-identical: missing $label/$rel" >&2
      exit 1
    fi
    if ! cmp -s "$f" "$dst/$rel"; then
      echo "byte-identical: mismatch $label/$rel" >&2
      exit 1
    fi
  done < <(find "$src" -type f -print0)
  while IFS= read -r -d '' f; do
    rel="${f#"$dst"/}"
    if [[ ! -f "$src/$rel" ]]; then
      echo "byte-identical: extra $label/$rel" >&2
      exit 1
    fi
  done < <(find "$dst" -type f -print0)
}

verify_tree "$SRC/docs/wire" "$ROOT/docs/wire" "docs/wire"
verify_tree "$SRC/testdata/wire" "$ROOT/testdata/wire" "testdata/wire"

printf 'REV=%s\nDIRTY=%s\n' "$REV" "$DIRTY" > "$ROOT/docs/wire/SOURCE_REV"
echo "synced wire vectors from $REV DIRTY=$DIRTY"
