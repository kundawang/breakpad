#!/usr/bin/env bash
# Performance gate: 3 runs over the 4000-dump / ~45 MiB corpus.
# Uses /usr/bin/time -v for both wall-clock and peak RSS so timing does not
# depend on shell arithmetic around date.
set -u

TOOL=build/src/processor/minidump_forensics
CORPUS=bench/corpus
WORK=bench/perfrun
mkdir -p "$WORK"

times=()
peak_rss_kb=0

for run in 1 2 3; do
  rm -f "$WORK/report.jsonl" "$WORK/report.jsonl.checkpoint"
  log="$WORK/time-$run.txt"
  /usr/bin/time -v "$TOOL" -o "$WORK/report.jsonl" -b 64 "$CORPUS" \
      >"$WORK/stdout-$run.txt" 2>"$log"
  rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "run $run failed with $rc"; cat "$log"; exit 1
  fi
  elapsed_s=$(grep "wall clock" "$log" | sed -E 's/.*: //')
  rss=$(grep "Maximum resident set size" "$log" | grep -oE "[0-9]+$")
  echo "run $run: ${elapsed_s} wall, peak RSS ${rss} KiB"
  # Convert m:ss.sss or h:mm:ss to milliseconds for the median.
  ms=$(awk -v t="$elapsed_s" 'BEGIN{
    n=split(t,a,":"); s=0;
    for(i=1;i<=n;i++) s=s*60+a[i];
    printf "%d", s*1000;
  }')
  times+=("$ms")
  if [ "$rss" -gt "$peak_rss_kb" ]; then peak_rss_kb=$rss; fi
  lines=$(wc -l < "$WORK/report.jsonl")
  if [ "$lines" -ne 4000 ]; then
    echo "run $run produced $lines lines, expected 4000"; exit 1
  fi
done

median=$(printf "%s\n" "${times[@]}" | sort -n | sed -n 2p)
echo "------------------------------------------"
echo "median wall time: ${median} ms (gate <= 8000 ms)"
echo "peak RSS across runs: ${peak_rss_kb} KiB ($(( peak_rss_kb / 1024 )) MiB)"

/usr/bin/time -v "$TOOL" -o "$WORK/base.jsonl" bench/mixed/real.dmp \
    >/dev/null 2>"$WORK/base-time.txt"
base_rss=$(grep "Maximum resident set size" "$WORK/base-time.txt" | grep -oE "[0-9]+$")
echo "single-dump baseline RSS: ${base_rss} KiB"
extra=$(( peak_rss_kb - base_rss ))
echo "additional peak RSS: ${extra} KiB ($(( extra / 1024 )) MiB, gate <= 40 MiB)"

[ "$median" -le 8000 ] && echo "TIME GATE: PASS" || echo "TIME GATE: FAIL"
[ "$extra" -le 40960 ] && echo "MEMORY GATE: PASS" || echo "MEMORY GATE: FAIL"
