#!/usr/bin/env bash
# Sustained fuzzing kit for dr_libs (dr_wav / dr_flac / dr_mp3) — current master.
# dr_libs is NOT in OSS-Fuzz and DOES get CVEs assigned, so a novel crash here is
# worth reporting. This is where a real finding comes from: run it for hours/days
# on a many-core machine, not a short burst.
#
#   ./run.sh [seconds_per_target]   (default 3600)
#
# Needs: clang (with compiler-rt: libFuzzer + ASan), git, python3.
set -euo pipefail
TIME="${1:-3600}"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$HERE/work"
JOBS="$(nproc)"

mkdir -p "$WORK"
# 1. fresh master (so you hunt NEW bugs, not patched ones)
[ -d "$WORK/dr_libs" ] || git clone --depth 1 https://github.com/mackron/dr_libs "$WORK/dr_libs"

# 2. seeds — RIFF via python, plus valid W64/RF64 (+ smpl/cue/inst/acid metadata)
#    emitted by dr_wav's own writer. The W64/RF64 containers are distinct,
#    less-fuzzed parsers (the W64 cue CVE lived there) and roughly triple the
#    reachable dr_wav code vs RIFF-only seeds.
python3 "$HERE/corpus_gen/make_seeds.py" "$WORK/corpus"
clang -O1 -I "$WORK/dr_libs" "$HERE/gen_w64_seeds.c" -o "$WORK/gen_w64_seeds"
"$WORK/gen_w64_seeds" "$WORK/corpus/wav"

# 3. build + run each decoder, metadata parsing ON, ASan + libFuzzer
for t in wav flac mp3; do
  echo "=== building dr_$t harness ==="
  clang -g -O1 -fsanitize=fuzzer,address -I "$WORK/dr_libs" \
        "$HERE/dr${t}_fuzz.c" -o "$WORK/dr${t}_harness"
  mkdir -p "$WORK/crashes_$t"
  echo "=== fuzzing dr_$t for ${TIME}s on $JOBS cores ==="
  "$WORK/dr${t}_harness" -fork=1 -workers="$JOBS" -jobs="$JOBS" \
     -ignore_crashes=1 -ignore_ooms=1 -ignore_timeouts=1 \
     -rss_limit_mb=2560 -malloc_limit_mb=2048 -max_total_time="$TIME" \
     -artifact_prefix="$WORK/crashes_$t/" "$WORK/corpus/$t/" || true
  echo "dr_$t artifacts:"; ls "$WORK/crashes_$t" 2>/dev/null | sed 's/-[0-9a-f]*$//' | sort | uniq -c || true
done

# 4. triage: replay each crash singly to get the ASan report + crash site
echo "=== triage (unique sites) ==="
for t in wav flac mp3; do
  for f in "$WORK/crashes_$t"/crash-*; do
    [ -e "$f" ] || continue
    "$WORK/dr${t}_harness" "$f" 2>&1 | grep -oE "ERROR: AddressSanitizer: [a-z-]+|in dr[a-z_]+ .*dr_${t}\.h:[0-9]+" | head -2
    echo "  ^ dr_$t  $(basename "$f")"
  done
done
echo "Report real finds to https://github.com/mackron/dr_libs (issues/security). PoV only — no exploits."
