#!/bin/bash
# run_jobs.sh <jobsfile> <chain 0|1> <runner script name in W>
set -uo pipefail
J=${1:?jobs file}; CH=${2:-0}; SCRIPT=${3:-runlocal.sh}
W=${W:-$PWD/work}
export W CHAIN=$CH
mkdir -p "$W/results"
cd "$W" || exit 1
n=0; fail=0
while IFS= read -r line; do
  line=${line#"${line%%[![:space:]]*}"}
  [[ -z "$line" || "$line" == \#* ]] && continue
  label=${line%% *}
  echo "=== ROUND $label $(date -u +%FT%TZ)"
  bash "$W/$SCRIPT" $line > "$W/results/$label.txt" 2>&1
  rc=$?
  echo "=== END $label rc=$rc $(date -u +%FT%TZ)"
  [ "$rc" -ne 0 ] && fail=$((fail+1))
  n=$((n+1))
done < "$J"
echo "DONE rounds=$n nonzero=$fail"
