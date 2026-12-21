#!/bin/sh
# Starts as root only to hand the data directory (often a freshly mounted volume) to the
# unprivileged user, then drops root for good. Started as another user, it just runs the command.
set -eu
DATA="${SIL_EXPLORER_DATA:-/home/sil/data}"
if [ "$(id -u)" = "0" ]; then
  mkdir -p "$DATA"
  chown -R sil:sil "$DATA"
  chmod 700 "$DATA"
  exec setpriv --reuid=sil --regid=sil --init-groups "$@"
fi
exec "$@"
