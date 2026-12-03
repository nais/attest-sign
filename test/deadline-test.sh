#!/usr/bin/env bash
#
# Tests for scripts/deadline.sh.

set -euo pipefail

# shellcheck source=test/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
deadline="$repo/scripts/deadline.sh"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

ok() { echo "ok: $1"; }

status=0
bash "$deadline" 10 bash -c 'exit 7' || status=$?
assert_eq "exit status passed through" "$status" 7
ok "a command's exit status is passed through"

status=0
out="$(bash "$deadline" 10 echo hello)" || status=$?
assert_eq "success" "$status" 0
assert_eq "output" "$out" hello
ok "a command that finishes in time runs normally"

# A command that starts a child and both hang: both are stopped, the child included.
status=0
start=$SECONDS
bash "$deadline" 1 bash -c 'sleep 30 & echo $! >"$1/child"; wait' _ "$tmp" 2>/dev/null || status=$?
assert_eq "timed out" "$status" 124
((SECONDS - start < 10)) || fail "deadline took $((SECONDS - start))s"
sleep 0.2
if kill -0 "$(cat "$tmp/child")" 2>/dev/null; then fail "the command's child outlived the deadline"; fi
ok "a hanging command and its children are stopped at the deadline"

# A command that ignores SIGTERM is killed.
status=0
bash "$deadline" 1 bash -c 'trap "" TERM; sleep 30 & echo $! >"$1/child"; wait' _ "$tmp" 2>/dev/null || status=$?
assert_eq "killed" "$status" 124
sleep 0.2
if kill -0 "$(cat "$tmp/child")" 2>/dev/null; then fail "a child ignoring SIGTERM outlived the deadline"; fi
ok "a command ignoring SIGTERM is killed"

echo "PASS: deadline.sh tests"
