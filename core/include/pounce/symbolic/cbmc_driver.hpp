/// \file cbmc_driver.hpp
/// \brief Drives CBMC to check a property and recover a concrete counterexample.
///
/// This is the symbolic half of Pounce. When the fuzzer stalls at a hard branch
/// (see \ref pounce::symbolic::Handoff), we hand the blocked region to CBMC,
/// which either proves the region safe within a bound or returns a concrete
/// input that gets past the branch — which we then feed back to the fuzzer.
#pragma once

#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pounce::symbolic {

/// How CBMC's run came out.
enum class Verdict {
    verified,   ///< property holds for every input within the unwind bound
    falsified,  ///< a violating input exists (see CheckResult::witness)
    unknown,    ///< timed out, or the result could not be parsed
};

/// A concrete input CBMC produced that drives execution past the target branch.
struct Counterexample {
    std::vector<std::byte> input;  ///< bytes to re-seed the fuzz corpus with
};

/// What a CBMC run yields.
struct CheckResult {
    Verdict verdict{Verdict::unknown};
    std::optional<Counterexample> witness;  ///< present iff verdict == falsified
    std::string log;                        ///< raw tool output, for triage
};

/// One symbolic query: a built harness, the property to check, and the bounds.
struct CheckRequest {
    std::string harness_path;   ///< path to the GOTO/C harness to analyze
    std::string entry;          ///< entry function (e.g. the fuzz target)
    std::string property;       ///< CBMC property/assertion id, or "" for all
    unsigned unwind{64};        ///< loop-unwind bound; the "bounded" in BMC
    unsigned timeout_s{120};    ///< wall-clock budget
};

/// Runs an external command and returns (exit_code, combined_output).
/// Injected so the driver is testable without actually spawning CBMC.
using CommandRunner =
    std::function<std::pair<int, std::string>(const std::vector<std::string>& argv,
                                              unsigned timeout_s)>;

/// Invokes CBMC and interprets its result.
///
/// The default \ref CommandRunner shells out to the `cbmc` binary; tests inject
/// a fake. The driver itself is pure orchestration: build argv, run, parse.
class CbmcDriver {
public:
    /// \param cbmc  path or name of the cbmc executable.
    /// \param runner  how to execute it (defaults to a real subprocess runner).
    explicit CbmcDriver(std::string cbmc = "cbmc", CommandRunner runner = default_runner());

    /// Check one request. Never throws; failures surface as Verdict::unknown.
    [[nodiscard]] CheckResult check(const CheckRequest& req) const;

    /// The real subprocess-backed runner (fork/exec + timeout).
    [[nodiscard]] static CommandRunner default_runner();

private:
    [[nodiscard]] std::vector<std::string> build_argv(const CheckRequest& req) const;
    [[nodiscard]] static CheckResult parse(std::string_view output);

    std::string cbmc_;
    CommandRunner runner_;
};

}  // namespace pounce::symbolic
