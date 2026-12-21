#!/bin/sh
set -eu
cd "$(dirname "$0")"

# Preserve the prover's exit status and check its verdicts separately.
output=$(mktemp)
trap 'rm -f "$output"' EXIT
status=0
"${TAMARIN:-tamarin-prover}" --prove --quit-on-warning \
  --derivcheck-timeout=-1 --stop-on-trace=seqdfs --bound=33 "$@" model.spthy \
  >"$output" || status=$?
cat "$output"
[ "$status" -eq 0 ] || exit "$status"

# Both provers can return success when proof search hits the depth bound.
awk '
  FNR == NR {
    if ($1 == "lemma") {
      name = $2
      sub(/[^[:alnum:]_].*/, "", name)
      pending[name] = 1
    }
    next
  }
  /^summary of summaries:/ { summary = 1 }
  summary && $2 ~ /^\((all-traces|exists-trace)\):$/ && $3 == "verified" {
    delete pending[$1]
  }
  END {
    if (!summary) {
      print "Missing proof summary"
      exit 1
    }
    for (name in pending) {
      print "No verified result for " name
      failed = 1
    }
    exit failed
  }
' model.spthy "$output" >&2
