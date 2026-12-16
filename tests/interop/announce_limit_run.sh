#!/usr/bin/env bash
# A day of announces at three stock RNS 1.6 nodes linked to each other: see the
# header of tests/interop/announce_limit.py. macOS only.
#
#   PYTHON=<interpreter with rns 1.6> tests/interop/announce_limit_run.sh [<binary>]
#
# <binary> is another build of examples/announce_limit.rs to try in place of
# this one, such as that of an earlier version.
#
#   ANNOUNCE_LIMIT_HOURS=n   hours to let pass (default 8)
#   INTEROP_LOGLEVEL=n       RNS loglevel written into every config (default 3)
#   INTEROP_KEEP=dir         keep every process's config, state and logs there
set -u
cd "$(dirname "$0")/../.."
PY="${PYTHON:-../.venv/bin/python}"
if [ $# = 0 ]; then
  cargo build --quiet --release --example announce_limit || exit 1
  set -- target/release/examples/announce_limit
fi
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cc -dynamiclib -arch arm64 -arch x86_64 -o "$WORK/clock.dylib" tests/interop/announce_limit_clock.c || exit 1
"$PY" -B tests/interop/announce_limit.py run "$WORK" "$1"
status=$?
if [ -n "${INTEROP_KEEP:-}" ]; then
  mkdir -p "$INTEROP_KEEP" && cp -r "$WORK"/. "$INTEROP_KEEP"/ && echo "logs kept in $INTEROP_KEEP"
fi
exit $status
