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
finds nothing (we confirmed: ~11 minutes across dr_wav + dr_flac on 2 cores went
deep on coverage, zero crashes). **A novel find needs sustained runs** — hours to
days on a many-core box, ideally with wider harnesses (below). That's the point
of this kit.

## Run it

```bash
./run.sh 3600          # 1 hour per decoder; bump it way up on real hardware
```

Needs `clang` with compiler-rt (libFuzzer + ASan), `git`, `python3`. Crashes land
in `work/crashes_{wav,flac,mp3}/`; the script replays each to show the ASan site.

## To improve the odds (wider harnesses)

- **W64 and RF64 containers** for dr_wav — distinct, less-fuzzed code paths (the
  W64 `cue` CVE lived there). Add W64/RF64 seeds.
- **More metadata chunks** — `bext`, `inst`, `acid`, `fact`, and the FLAC
  `APPLICATION` / `SEEKTABLE` / `CUESHEET` blocks.
- **Real MP3 seeds** — MP3 frames are hard to synthesize; drop real `.mp3` files
  into `work/corpus/mp3/`.
- Longer time, more cores, and `-dict=` with format keywords.

## Disclosure

Report real, reproduced findings privately to the maintainer via
<https://github.com/mackron/dr_libs>. **Proof-of-vulnerability only — no
exploits.** Minimize the input first (`-minimize_crash=1`), confirm it crashes a
clean build of current master, and include the ASan trace.
