/// \file handoff.cpp
/// \brief Implementation of the fuzzer <-> symbolic handoff orchestration.
#include "pounce/symbolic/handoff.hpp"

#include <utility>

namespace pounce::symbolic {

Handoff::Handoff(const CbmcDriver& driver, BranchQueryBuilder builder)
    : driver_(driver), builder_(std::move(builder)) {}

std::vector<Bytes> Handoff::propose_reseeds(const FrontierBranch& branch) const {
    // 1. Input-to-state: cheap, no solver, clears most stuck comparisons.
    if (!branch.comparisons.empty() && !branch.stuck_input.empty()) {
        std::vector<Bytes> candidates =
            input_to_state_.solve(branch.stuck_input, branch.comparisons);
        if (!candidates.empty()) return candidates;
    }
    // 2. Fall back to the heavyweight CBMC query for branches with no direct
    //    input-to-state relation (the genuine concolic case).
    if (std::optional<Counterexample> ce = solve(branch)) {
        return {std::move(ce->input)};
    }
    return {};
}

std::optional<Counterexample> Handoff::solve(const FrontierBranch& branch) const {
    const CheckResult result = driver_.check(builder_(branch));
    // A falsified "this branch is unreachable" assertion carries, as its
    // counterexample, a concrete input that *does* reach the branch — exactly
    // what the fuzzer was missing. verified/unknown give us nothing to re-seed.
    if (result.verdict == Verdict::falsified && result.witness) {
        return result.witness;
    }
    return std::nullopt;
}

BranchQueryBuilder Handoff::default_builder() {
    return [](const FrontierBranch& b) -> CheckRequest {
        CheckRequest req;
        req.harness_path = b.harness_path;
        req.entry = b.entry;
        // Convention: the harness marks the blocked branch with an assertion
        // named for its location; falsifying it means "an input reaches here".
        // A smarter concolic builder would derive the exact path condition from
        // the fuzzer's trace rather than leaning on this marker — that is the
        // headline open task (see handoff.hpp).
        req.property = b.location.empty() ? "" : ("reach." + b.location);
        req.unwind = b.unwind;
        return req;
    };
}

}  // namespace pounce::symbolic
