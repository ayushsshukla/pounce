/// \file input_to_state.hpp
/// \brief Input-to-state (RedQueen-style) branch solving.
///
/// Most branches that stall a fuzzer are comparisons against a value the
/// mutator can't stumble onto: a magic number, a length field, a checksum
/// echoed back. Input-to-state correspondence observes the operands the target
/// actually compared, finds where one operand appears in the input, and patches
/// it to the other. It is cheap, needs no SMT solver, and in practice clears the
/// large majority of stuck branches — so Pounce tries it before falling back to
/// CBMC (\ref pounce::symbolic::Handoff).
///
/// This is a real, complete solver. What remains the open research problem is
/// the heavier case it does not cover: branches with no direct input-to-state
/// relation (arithmetic transforms of the input), which need true concolic
/// execution. Those fall through to the CBMC path.
#pragma once

#include <cstddef>
#include <span>
#include <vector>

namespace pounce::symbolic {

using Bytes = std::vector<std::byte>;

/// One comparison the target performed at the stalled frontier: it tested
/// whether some slice of program state equalled \ref rhs, while the slice that
/// actually came from the input held \ref lhs. Supplied by the fuzzer's
/// comparison log (CmpLog / `-fsanitize-coverage=trace-cmp`).
struct Comparison {
    Bytes lhs;  ///< the value seen on the input-derived side
    Bytes rhs;  ///< the value it was compared against
};

/// Patches inputs so a stalled comparison is satisfied.
class InputToState {
public:
    /// Propose inputs that get past the observed comparisons.
    ///
    /// For each comparison, locate occurrences of one operand in \p input and
    /// replace them with the other — in raw byte order and byte-reversed, so
    /// both endiannesses of an integer field are covered. Candidates are
    /// deduplicated; the original is never returned. Never throws.
    ///
    /// \param input  the input the fuzzer was stuck on.
    /// \param cmps   comparisons observed while running it.
    /// \return  candidate inputs to re-seed the corpus with, most-direct first.
    [[nodiscard]] std::vector<Bytes> solve(std::span<const std::byte> input,
                                           std::span<const Comparison> cmps) const;

    /// Maximum candidates to emit per call (keeps the handoff bounded).
    static constexpr std::size_t max_candidates = 64;

private:
    /// Replace every occurrence of \p needle in \p hay with \p repl.
    /// Appends each distinct result to \p out (dedup is the caller's).
    static void replace_all(std::span<const std::byte> hay,
                            std::span<const std::byte> needle,
                            std::span<const std::byte> repl,
                            std::vector<Bytes>& out);
};

}  // namespace pounce::symbolic
