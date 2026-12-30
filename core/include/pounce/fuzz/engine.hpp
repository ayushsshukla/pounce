/// \file engine.hpp
/// \brief The fuzzing engine abstraction, a libFuzzer-backed backend, and the
///        stall detector that triggers Pounce's symbolic handoff.
///
/// \ref FuzzEngine is the seam: run a built harness binary for a budget, collect
/// coverage and crashes, and report. \ref LibFuzzerBackend is the concrete
/// implementation — it spawns the harness (which links libFuzzer and exposes
/// `LLVMFuzzerTestOneInput`), streams its stderr, and parses libFuzzer's own
/// statistics. Wrapping libFuzzer rather than reimplementing it is deliberate:
/// libFuzzer's in-process coverage instrumentation is the state of the art, and
/// we keep the wrapping seam clean so a future AFL++ backend drops in behind the
/// same interface.
///
/// The load-bearing piece is \ref StallDetector. Coverage growth that flattens
/// over a sliding window is the signal that mutation has hit a wall it cannot
/// climb — a hard, exact branch. That plateau is exactly when Pounce hands the
/// stuck input to the symbolic/CBMC solver (`PLAN.md` §3, Phase 3). The detector
/// is a small, pure, testable component so that trigger is auditable.
#pragma once

#include "pounce/fuzz/common.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pounce::fuzz {

/// How the stall detector decides coverage has plateaued.
struct StallConfig {
    /// Number of consecutive coverage observations examined. The plateau verdict
    /// is only made once this many deltas have accumulated.
    std::size_t window = 32;

    /// Minimum total new features across the window to count as still making
    /// progress. Below this, the run is considered stalled. The default (1) means
    /// "stalled once the window shows zero new coverage".
    std::uint64_t min_new_features = 1;
};

/// Detects a coverage plateau over a sliding window of observations.
///
/// Feed it the cumulative feature count at each statistics tick via \ref
/// observe. It tracks the per-tick deltas in a window of the configured size and
/// reports \ref stalled once the window is full and the new coverage across it
/// falls below \ref StallConfig::min_new_features. This is the trigger for the
/// symbolic handoff.
class StallDetector {
public:
    /// Construct with the given policy.
    explicit StallDetector(StallConfig config) noexcept : config_{config} {}

    /// Record the cumulative number of features reached so far.
    ///
    /// The first call primes the baseline and contributes no delta. Each later
    /// call adds `max(0, cumulative - previous)` to the window, evicting the
    /// oldest delta once the window is full. A non-increasing count contributes a
    /// zero delta (coverage never shrinks in practice; this is defensive).
    void observe(std::uint64_t cumulative_features);

    /// `true` once the window is full and the total new coverage within it is
    /// below the threshold — i.e. the fuzzer has stopped finding new paths.
    [[nodiscard]] bool stalled() const noexcept;

    /// Total new features across the current window (the quantity compared to the
    /// threshold). Meaningful once \ref samples reaches \ref StallConfig::window.
    [[nodiscard]] std::uint64_t new_in_window() const noexcept { return running_sum_; }

    /// Number of deltas currently in the window (0 to \ref StallConfig::window).
    [[nodiscard]] std::size_t samples() const noexcept { return window_.size(); }

    /// The policy in force.
    [[nodiscard]] const StallConfig& config() const noexcept { return config_; }

    /// Forget all observations (e.g. after a handoff re-seeds the corpus).
    void reset() noexcept;

private:
    StallConfig              config_;            ///< Window size and threshold.
    std::deque<std::uint64_t> window_;           ///< Recent per-tick deltas.
    std::uint64_t            running_sum_ = 0;   ///< Sum of the deltas in \ref window_.
    std::uint64_t            last_ = 0;          ///< Previous cumulative count.
    bool                     primed_ = false;    ///< Has a baseline been taken?
};

/// One line of libFuzzer's periodic statistics, parsed into numbers.
///
/// libFuzzer prints lines such as
/// `#1024 NEW cov: 512 ft: 740 corp: 31/4Kb lim: 64 exec/s: 2048 rss: 96Mb ...`.
/// Only the fields Pounce acts on are captured.
struct FuzzerStat {
    std::uint64_t executions = 0;    ///< The leading `#N` execution counter.
    std::uint64_t coverage = 0;      ///< `cov:` — covered edges.
    std::uint64_t features = 0;      ///< `ft:` — features (edge + hit-count bucket); drives the stall detector.
    std::uint64_t corpus_size = 0;   ///< `corp:` — number of corpus units.
    std::uint64_t rss_mb = 0;        ///< `rss:` — resident set size in MiB.
};

/// Parse a libFuzzer statistics line.
/// \return The parsed fields, or `std::nullopt` if \p line is not a stat line
///         (no leading `#<digits>` token).
[[nodiscard]] std::optional<FuzzerStat> parse_stat_line(std::string_view line);

/// Whether \p line begins a sanitizer/libFuzzer crash report (ASan/UBSan/MSan
/// error banners, a deadly signal, or a libFuzzer failure).
[[nodiscard]] bool is_crash_line(std::string_view line) noexcept;

/// If \p line is libFuzzer's "Test unit written to <path>" notice, return the
/// artifact path it names.
[[nodiscard]] std::optional<std::filesystem::path> artifact_path_from_line(std::string_view line);

/// A proof-of-vulnerability produced by the fuzzer: the crashing input and the
/// raw sanitizer report.
///
/// This is the fuzzer's raw finding. Triage later minimizes the input, assigns a
/// CWE and fills in `pounce::bridge::Crash`. No exploit content, ever — see
/// `SCOPE.md`.
struct CrashArtifact {
    Input                 input;    ///< The bytes that triggered the crash.
    std::filesystem::path path;     ///< The artifact file libFuzzer wrote.
    std::string           summary;  ///< The captured sanitizer report (stack trace etc.).
};

/// Everything needed to run one fuzzing campaign against a built harness.
struct RunConfig {
    std::filesystem::path harness;         ///< Path to the built libFuzzer harness binary. Required.
    std::filesystem::path corpus_dir;      ///< Seed corpus directory; libFuzzer reads and grows it. May be empty.
    std::filesystem::path artifact_dir;    ///< Where crashing inputs are written. Defaults to the cwd if empty.
    std::chrono::seconds  max_total_time{60};  ///< Wall-clock budget. 0 means "until stalled or it exits".
    std::uint64_t         max_runs = 0;    ///< Iteration budget (`-runs=`); 0 means unlimited.
    StallConfig           stall{};         ///< Plateau policy.
    bool                  stop_on_stall = true;  ///< Stop early (and report the plateau) once stalled.
    std::vector<std::filesystem::path> dictionaries;  ///< `-dict=` files passed through.
    std::vector<std::string>           extra_args;    ///< Extra libFuzzer flags, verbatim.
};

/// The result of a fuzzing campaign.
struct RunReport {
    std::uint64_t executions = 0;   ///< Executions performed (last observed).
    std::uint64_t coverage = 0;     ///< Edges covered (last observed).
    std::uint64_t features = 0;     ///< Features reached (last observed).
    std::uint64_t corpus_size = 0;  ///< Final corpus size (last observed).
    bool          stalled = false;  ///< Did coverage plateau? If so, hand off to symbolic.
    bool          timed_out = false;///< Did the wall-clock budget expire?
    int           exit_code = 0;    ///< Harness exit status (or `128 + signal` if killed by signal).
    std::chrono::milliseconds elapsed{0};  ///< Wall-clock time spent.
    std::vector<CrashArtifact> crashes;    ///< Proofs of vulnerability found this run.
};

/// Abstract fuzzing backend. One method matters: \ref run.
///
/// Move-only: a backend may own OS resources. Subclasses implement the engine
/// seam so the rest of Pounce never names a concrete fuzzer.
class FuzzEngine {
public:
    FuzzEngine() = default;
    FuzzEngine(const FuzzEngine&) = delete;
    FuzzEngine& operator=(const FuzzEngine&) = delete;
    FuzzEngine(FuzzEngine&&) = default;
    FuzzEngine& operator=(FuzzEngine&&) = default;
    virtual ~FuzzEngine() = default;

    /// Run \p config to completion (budget expiry, stall, crash, or harness exit)
    /// and return the report, or an \ref Error if the campaign could not start.
    [[nodiscard]] virtual std::expected<RunReport, Error> run(const RunConfig& config) = 0;

    /// A stable name for this backend (for logs and the bridge), e.g. `libFuzzer`.
    [[nodiscard]] virtual std::string_view name() const noexcept = 0;
};

/// A \ref FuzzEngine that drives a libFuzzer-instrumented harness binary.
///
/// The harness is any executable linked against the libFuzzer runtime that
/// exposes `LLVMFuzzerTestOneInput`. This backend owns none of that: it spawns
/// the binary with the right flags, reads its stderr, and interprets the output.
class LibFuzzerBackend final : public FuzzEngine {
public:
    LibFuzzerBackend() = default;

    [[nodiscard]] std::expected<RunReport, Error> run(const RunConfig& config) override;
    [[nodiscard]] std::string_view name() const noexcept override { return "libFuzzer"; }

    /// Line-oriented interpreter of a harness's stderr stream.
    ///
    /// Factored out of \ref run so the parsing, stall tracking and crash capture
    /// can be exercised without spawning a process: feed it the lines a harness
    /// would print and inspect the accumulated state. \ref run constructs one of
    /// these and drives it with the live stream.
    class Session {
    public:
        /// Construct with the stall policy to apply to incoming statistics.
        explicit Session(StallConfig stall) : stall_{stall} {}

        /// Digest one line of harness output (newline already stripped),
        /// updating the latest statistics, the stall detector and any in-progress
        /// crash capture.
        void feed_line(std::string_view line);

        /// The most recent parsed statistics.
        [[nodiscard]] const FuzzerStat& latest() const noexcept { return latest_; }

        /// Whether the stall detector currently reports a plateau.
        [[nodiscard]] bool stalled() const noexcept { return stall_.stalled(); }

        /// Read-only access to the stall detector (for inspection and tests).
        [[nodiscard]] const StallDetector& detector() const noexcept { return stall_; }

        /// A crash artifact discovered in the stream: the path libFuzzer wrote and
        /// the sanitizer report captured from the banner to the "written" notice.
        struct PendingCrash {
            std::filesystem::path path;     ///< Artifact file named by libFuzzer.
            std::string           summary;  ///< Captured sanitizer report text.
        };

        /// Crash artifacts discovered so far.
        [[nodiscard]] std::span<const PendingCrash> crashes() const noexcept { return crashes_; }

    private:
        StallDetector             stall_;             ///< Plateau tracker fed by `ft:`.
        FuzzerStat                latest_{};          ///< Last parsed stat line.
        bool                      capturing_ = false; ///< Inside a crash report block?
        std::string               summary_;           ///< Report text accumulated for the current crash.
        std::vector<PendingCrash> crashes_;           ///< Completed crash captures.
    };

private:
    /// Build the harness command line (argv[0] = harness path) from \p config.
    /// \return The argument vector, or \ref Error::invalid_argument if the harness
    ///         path is empty.
    [[nodiscard]] std::expected<std::vector<std::string>, Error>
    build_argv(const RunConfig& config) const;
};

/// Construct the default fuzzing backend (libFuzzer), owned by the caller.
[[nodiscard]] std::unique_ptr<FuzzEngine> make_libfuzzer_backend();

}  // namespace pounce::fuzz
