#!/usr/bin/env bash
# rnsd of this crate as the gateway of stock Reticulum devices: the steps are in
# the header of tests/interop/gateway_interop.py. macOS only.
#
#   PYTHON=<interpreter with rns> tests/interop/gateway_run.sh [<rnsd>]
#
# <rnsd> is another build to try in place of this one.
#
#   INTEROP_LOGLEVEL=n    RNS loglevel written into every config (default 3)
#   INTEROP_KEEP=dir      keep every process's config, state and logs there
set -u
cd "$(dirname "$0")/../.."
PY="${PYTHON:-../.venv/bin/python}"
if [ $# = 0 ]; then
  cargo build --quiet --release --bin rnsd || exit 1
  set -- target/release/rnsd
fi
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cc -dynamiclib -arch arm64 -arch x86_64 -o "$WORK/clock.dylib" tests/interop/announce_limit_clock.c || exit 1
"$PY" -B tests/interop/gateway_interop.py run "$1" "$WORK"
status=$?
if [ -n "${INTEROP_KEEP:-}" ]; then
  mkdir -p "$INTEROP_KEEP" && cp -r "$WORK"/. "$INTEROP_KEEP"/ && echo "logs kept in $INTEROP_KEEP"
fi
exit $status
