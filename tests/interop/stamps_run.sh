#!/usr/bin/env bash
# Network stamps against stock Reticulum: the steps are in the header of
# tests/interop/stamps_interop.py.
#
#   PYTHON=<interpreter with rns> tests/interop/stamps_run.sh
#
# Run it once with RNS 1.6.2, which asks for stamps, and once with 1.5.2 (the
# default, ../.venv/bin/python), which knows none.
#
#   INTEROP_LOGLEVEL=n    RNS loglevel written into every config (default 3)
#   INTEROP_KEEP=dir      keep every process's config, state and logs there
#
# A release build: a debug one needs minutes for an announce stamp.
set -u
cd "$(dirname "$0")/../.."
PY="${PYTHON:-../.venv/bin/python}"
cargo build --quiet --release --example stamps_interop || exit 1
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
"$PY" -B tests/interop/stamps_interop.py run target/release/examples/stamps_interop "$WORK"
status=$?
if [ -n "${INTEROP_KEEP:-}" ]; then
  mkdir -p "$INTEROP_KEEP" && cp -r "$WORK"/. "$INTEROP_KEEP"/ && echo "logs kept in $INTEROP_KEEP"
fi
exit $status
