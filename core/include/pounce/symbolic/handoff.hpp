/// \file handoff.hpp
/// \brief The fuzzer -> symbolic -> fuzzer handoff: Pounce's core contribution.
///
/// When coverage-guided fuzzing plateaus, it is usually blocked by a branch its
/// mutations can't satisfy (a magic value, a checksum, a tight length relation).
/// Instead of burning cycles, Pounce hands that frontier to CBMC, asks for a
/// concrete input that gets past the branch, and re-seeds the fuzzer with it.
///
/// Status: the orchestration and the CBMC call are real. Translating a live
/// coverage frontier into a precise CBMC property — the genuinely hard research
/// step — is injected via \ref BranchQueryBuilder; a documented default is
/// provided, and a smarter concolic builder is the headline open task.
#pragma once

#include <functional>
#include <optional>
#include <string>

#include "pounce/symbolic/cbmc_driver.hpp"

namespace pounce::symbolic {

/// A branch the fuzzer could not get past, identified at a coverage plateau.
struct FrontierBranch {
    std::string harness_path;  ///< the built harness the fuzzer was running
    std::string entry;         ///< its fuzz-target entry function
    std::string location;      ///< file:line (or symbol) of the blocking branch
    std::string condition;     ///< the branch condition, if recovered from cov
    unsigned unwind{64};       ///< unwind bound to use for this region
};

/// Turns a \ref FrontierBranch into a \ref CheckRequest whose *falsification*
/// yields an input that takes the blocked branch. Injected so the query logic
/// can grow from the documented default toward true concolic reasoning without
/// touching the orchestration.
using BranchQueryBuilder = std::function<CheckRequest(const FrontierBranch&)>;

/// Orchestrates one handoff round.
class Handoff {
public:
    /// \param driver   the CBMC driver to run queries against.
    /// \param builder  how to phrase a frontier as a CBMC query (defaults to the
    ///                 documented convention; see \ref default_builder).
    explicit Handoff(const CbmcDriver& driver,
                     BranchQueryBuilder builder = default_builder());

    /// Attempt to get past \p branch. Returns a concrete input to re-seed the
    /// fuzzer with, or nullopt if CBMC verified the region or gave no witness.
    [[nodiscard]] std::optional<Counterexample> solve(const FrontierBranch& branch) const;

    /// The default query builder: asserts the blocked branch is unreachable so
    /// that a counterexample is exactly an input that reaches it, over a
    /// `pounce_input` symbolic buffer (the convention the CBMC driver mines).
    [[nodiscard]] static BranchQueryBuilder default_builder();

private:
    const CbmcDriver& driver_;
    BranchQueryBuilder builder_;
};

}  // namespace pounce::symbolic
