# dr_libs hunt — a real fuzzing target for Pounce

A ready-to-run fuzzing kit for [**dr_libs**](https://github.com/mackron/dr_libs)
(`dr_wav`, `dr_flac`, `dr_mp3`) — single-header C audio decoders used across
countless games and tools.

## Why this target

- **Not in OSS-Fuzz** — the big continuous fuzzers aren't already covering it.
- **CVEs do get assigned** — a real disclosure channel. Recent: CVE-2026-29022
  (dr_wav heap overflow, `smpl`), CVE-2026-11316 (dr_wav OOB write, W64 `cue`),
  CVE-2026-32836 (dr_flac excessive alloc, `PICTURE`), CVE-2025-14369 (dr_flac
  integer overflow).
- **Bug-rich surface** — the WAV/FLAC *metadata-chunk* parsers are where the
  recent bugs cluster, so the harnesses enable metadata parsing and the seeds
  start the fuzzer inside those parsers.

## Reality check

Current master is patched and several researchers hit it actively. A short run
finds nothing (confirmed: on 2 cores, with the W64/RF64 seeds below, dr_wav
coverage reached ~4100 edges in ~5 min — roughly 3x the RIFF-only baseline — with
zero crashes). **A novel find needs sustained runs** — hours to days on a
many-core box. The wider the reachable surface, the better the odds, which is why
this kit seeds all three containers. That's the point of it.

## Run it

```bash
./run.sh 3600          # 1 hour per decoder; bump it way up on real hardware
```

Needs `clang` with compiler-rt (libFuzzer + ASan), `git`, `python3`. Crashes land
in `work/crashes_{wav,flac,mp3}/`; the script replays each to show the ASan site.

## Harness surface

- **W64 and RF64 containers** for dr_wav — done. `gen_w64_seeds.c` uses dr_wav's
  own writer to emit valid RIFF, W64, and RF64 seeds, each carrying `smpl`, `cue`,
  `inst`, and `acid` metadata. These are distinct, less-fuzzed parsers (the W64
  `cue` CVE lived there) and roughly triple the reachable dr_wav code vs
  RIFF-only. `run.sh` builds and runs the generator automatically.

- **Broadcast WAV `bext`** — hand-crafted in `make_seeds.py` (dr_wav's bext
  *writer* is fragile, so the seed is built by hand to reach the bext *decoder*).
- **FLAC `APPLICATION` / `SEEKTABLE` / `CUESHEET`** — added to the FLAC seed, so
  the fuzzer enters those block parsers from the first run.

### Still open (to push further)
- **The WAV `fact` chunk** and FLAC `PADDING`.
- **Real MP3 seeds** — MP3 frames are hard to synthesize; drop real `.mp3` files
  into `work/corpus/mp3/`.
- Longer time, more cores, and `-dict=` with format keywords.

## Disclosure

Report real, reproduced findings privately to the maintainer via
<https://github.com/mackron/dr_libs>. **Proof-of-vulnerability only — no
exploits.** Minimize the input first (`-minimize_crash=1`), confirm it crashes a
clean build of current master, and include the ASan trace.
