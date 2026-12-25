#!/bin/sh
# Fetch the NGBSE research engine at the pinned commit. Upstream is used unmodified.
set -eu
COMMIT="ffd67e1260a62d64e3945123979da1fd83015d93"
DEST="${NGBSE_ROOT:-$HOME/.sil-explorer/NGBSE20.3}"
if [ ! -d "$DEST/.git" ]; then
  mkdir -p "$(dirname "$DEST")"
  git clone --quiet https://github.com/E-AI-MODEL/NGBSE20.3 "$DEST"
fi
if [ "$(git -C "$DEST" rev-parse HEAD)" != "$COMMIT" ]; then
  git -C "$DEST" fetch --quiet origin "$COMMIT" 2>/dev/null || true
  git -C "$DEST" checkout --quiet --detach "$COMMIT"
fi
test "$(git -C "$DEST" rev-parse HEAD)" = "$COMMIT"
test -z "$(git -C "$DEST" status --porcelain)"
echo "NGBSE20.3 at $COMMIT in $DEST"
