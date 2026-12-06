#!/usr/bin/env bash
# Fuzzing campaign (guide 14.1, phase 9 task 4): runs fuzz targets for SECS seconds each
# (first argument, default 600), JOBS at a time (default 5), each with its dictionary
# (fuzz/dicts) and committed seeds (fuzz/seeds, made by scripts/fuzz-seeds.py) on top of the
# local corpus (fuzz/corpus, git-ignored). Further arguments name targets; none means all.
# Prints one line per target and exits with the number of failures (crash, leak, timeout,
# OOM). Needs the nightly toolchain and cargo-fuzz. Logs under target/tmp/fuzz.
set -u
cd "$(dirname "$0")/../fuzz" || exit 1

SECS=${1:-${SECS:-600}}
shift || true
JOBS=${JOBS:-5}
ALL=(client_message relay_conn relay_admin client_frames ingest image dm group ipc ipc_parse config imeta onion_url blossom_http)
if [ $# -gt 0 ]; then TARGETS=("$@"); else TARGETS=("${ALL[@]}"); fi
LOG=$PWD/../target/tmp/fuzz
mkdir -p "$LOG"

timeout 3600 cargo +nightly fuzz build >"$LOG/build.log" 2>&1 || {
	echo "build failed: $LOG/build.log"
	exit 1
}

run() {
	local t=$1
	mkdir -p "corpus/$t" "seeds/$t"
	# Every target has a dictionary except `image` (binary formats: its seeds do that job).
	local dict=()
	[ -f "dicts/$t.dict" ] && dict=(-dict="dicts/$t.dict")
	# One input may take 30 s; `ipc` 60 s (Argon2 on unlock, scrypt on identity import/export).
	local per=30
	[ "$t" = ipc ] && per=60
	timeout $((SECS + 600)) cargo +nightly fuzz run "$t" "corpus/$t" "seeds/$t" -- \
		-max_total_time="$SECS" -timeout="$per" -rss_limit_mb=4096 "${dict[@]}" \
		-print_final_stats=1 >"$LOG/$t.log" 2>&1
}

report() {
	local t=$1 status=$2
	if [ "$status" -eq 0 ]; then
		runs=$(grep -m1 -o 'stat::number_of_executed_units: *[0-9]*' "$LOG/$t.log" | grep -o '[0-9]*$')
		cov=$(grep -o 'cov: [0-9]*' "$LOG/$t.log" | tail -1)
		echo "PASS $t: ${runs:-?} runs in ${SECS}s, $cov, corpus $(ls "corpus/$t" | wc -l)"
	else
		FAILS=$((FAILS + 1))
		echo "FAIL $t: see $LOG/$t.log and fuzz/artifacts/$t"
		grep -m3 -E 'panicked|ERROR|SUMMARY' "$LOG/$t.log"
	fi
}

FAILS=0
for ((i = 0; i < ${#TARGETS[@]}; i += JOBS)); do
	batch=("${TARGETS[@]:i:JOBS}")
	pids=()
	for t in "${batch[@]}"; do
		run "$t" &
		pids+=($!)
	done
	for j in "${!batch[@]}"; do
		wait "${pids[$j]}"
		report "${batch[$j]}" $?
	done
done
echo "fuzz: $FAILS failure(s)"
exit "$FAILS"
