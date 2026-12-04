#!/usr/bin/env bash
# Phase 8 parser robustness (docs/MEDIA_DESIGN.md §13 item 8): runs the `imeta`, `onion_url`
# and `blossom_http` fuzz targets in parallel for SECS seconds each (default 600), each with its
# dictionary (fuzz/dicts) and committed seeds (fuzz/seeds) on top of the local corpus
# (fuzz/corpus, git-ignored). Prints one line per target and exits non-zero on any crash, leak,
# timeout or OOM. Needs the nightly toolchain and cargo-fuzz. Logs under target/tmp/fuzz-media.
set -u
cd "$(dirname "$0")/../fuzz" || exit 1

SECS=${SECS:-600}
TARGETS=(imeta onion_url blossom_http)
LOG=$PWD/../target/tmp/fuzz-media
mkdir -p "$LOG"

timeout 1800 cargo +nightly fuzz build >"$LOG/build.log" 2>&1 || {
	echo "build failed: $LOG/build.log"
	exit 1
}

pids=()
for t in "${TARGETS[@]}"; do
	mkdir -p "corpus/$t"
	timeout $((SECS + 300)) cargo +nightly fuzz run "$t" "corpus/$t" "seeds/$t" -- \
		-max_total_time="$SECS" -timeout=30 -rss_limit_mb=4096 -dict="dicts/$t.dict" \
		-print_final_stats=1 >"$LOG/$t.log" 2>&1 &
	pids+=($!)
done

FAILS=0
for i in "${!TARGETS[@]}"; do
	t=${TARGETS[$i]}
	if wait "${pids[$i]}"; then
		runs=$(grep -m1 -o 'stat::number_of_executed_units: *[0-9]*' "$LOG/$t.log" | grep -o '[0-9]*$')
		cov=$(grep -o 'cov: [0-9]*' "$LOG/$t.log" | tail -1)
		echo "PASS $t: ${runs:-?} runs in ${SECS}s, $cov, corpus $(ls "corpus/$t" | wc -l)"
	else
		FAILS=$((FAILS + 1))
		echo "FAIL $t: see $LOG/$t.log and fuzz/artifacts/$t"
		grep -m3 -E 'panicked|ERROR|SUMMARY' "$LOG/$t.log"
	fi
done
echo "fuzz-media: $FAILS failure(s)"
exit "$FAILS"
