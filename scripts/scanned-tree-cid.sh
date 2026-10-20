#!/usr/bin/env bash
# Print the CID of the working tree a scanner is about to read, computed the
# way vbuild-action computed VBUILD_INPUT_CID (`vbuild-cli cid compute ./`,
# hidden files included, .cidignore honored), so the two can be compared.
#
# Usage: scanned-tree-cid.sh <vbuild-cli wrapper>
#
# The session-bound wrapper only appends evidence, so the CID is computed by the
# same binary against a throwaway session; the job's session is not touched.
# Files that VBuild and this action create after the input CID is computed are
# left out by temporarily extending VBuild's root .cidignore. A tree that held
# any of them when VBuild computed the input CID therefore never matches.
set -euo pipefail

WRAPPER="${1:?usage: scanned-tree-cid.sh <vbuild-cli wrapper>}"
# vbuild-action writes: exec [sudo ]'<binary>' --session '<session>' --append-only "$@"
PATTERN="^exec (sudo )?'([^']+)' --session '[^']+' --append-only \"\\\$@\"$"
BINARY=""
while IFS= read -r line; do
  if [[ "$line" =~ $PATTERN ]]; then
    BINARY="${BASH_REMATCH[2]}"
  fi
done < "$WRAPPER"
if [ -z "$BINARY" ] || [ ! -x "$BINARY" ]; then
  echo "::error::Cannot locate the vbuild-cli binary behind ${WRAPPER}" >&2
  exit 1
fi
# vbuild-action writes this file before computing the input CID; it lists itself.
if [ "$(cat .cidignore 2> /dev/null)" != "$(printf '.git/\n.cidignore')" ]; then
  echo "::error::.cidignore no longer holds what VBuild wrote before computing the input CID" >&2
  exit 1
fi

SCRATCH=$(mktemp -d "${RUNNER_TEMP:-/tmp}/scan-tree-XXXXXX")
cp .cidignore "$SCRATCH/cidignore"
restore() {
  cat "$SCRATCH/cidignore" > .cidignore
  rm -rf "$SCRATCH"
}
trap restore EXIT
mkdir -m 700 "$SCRATCH/session"
cat >> .cidignore <<'EOF'
/input-metadata.json
/scan-results/
/rl-secure-install/
/rl-scan-input/
/rl-store/
EOF
"$BINARY" --session "$SCRATCH/session" cid compute ./
