#!/usr/bin/env bash

# retry runs a command up to three times, waiting 5s and then 15s between attempts. Source it.
retry() {
  local -r max_attempts=3
  local attempt=1
  local delay=5
  until "$@"; do
    if (( attempt >= max_attempts )); then
      echo "failed after ${max_attempts} attempts: $*" >&2
      return 1
    fi
    echo "failed (attempt ${attempt}/${max_attempts}); retrying in ${delay}s: $*" >&2
    sleep "$delay"
    attempt=$(( attempt + 1 ))
    delay=$(( delay * 3 ))
  done
}
