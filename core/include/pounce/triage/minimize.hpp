/// \file minimize.hpp
/// \brief Delta-debugging (ddmin) minimizer for crashing inputs.
///
/// Given an input that triggers a crash and a predicate that reports whether a
/// candidate input still triggers it, `ddmin` returns a 1-minimal subsequence:
/// an input from which no single remaining chunk can be dropped without losing
/// the crash. This is Zeller & Hildebrand's ddmin (see "Simplifying and
/// Isolating Failure-Inducing Input", IEEE TSE 2002).
///
/// The algorithm is generic over the "still interesting" predicate so it can be
/// driven by any oracle — re-running an ASan harness, re-querying CBMC, or a
/// pure-function test in a unit test. Inputs are non-owning `std::span`s of
/// bytes; candidates handed to the predicate are contiguous owned buffers.
#pragma once

#include <algorithm>
#include <concepts>
#include <cstddef>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

namespace pounce::triage {

/// A callable that decides whether a candidate input is still "interesting",
/// i.e. still reproduces the crash under investigation.
///
/// \tparam P callable type invocable as `bool(std::span<const std::byte>)`.
template <typename P>
concept CrashPredicate =
    std::invocable<P, std::span<const std::byte>> &&
    std::convertible_to<std::invoke_result_t<P, std::span<const std::byte>>, bool>;

/// Outcome counters for one minimization run, for logging and cost accounting.
struct MinimizeStats {
    std::size_t predicate_calls = 0;  ///< how many times the oracle was invoked
    std::size_t original_size = 0;    ///< byte length of the input before ddmin
    std::size_t minimized_size = 0;   ///< byte length of the returned result
};

namespace detail {

/// Half-open byte range `[begin, end)` of one chunk of a partitioned input.
struct ChunkRange {
    std::size_t begin = 0;  ///< first byte index of the chunk
    std::size_t end = 0;    ///< one past the last byte index of the chunk
};

/// Compute the `index`-th chunk when `size` bytes are split into `n` nearly
/// equal contiguous chunks. The first `size % n` chunks are one byte longer so
/// that every byte belongs to exactly one chunk and no chunk is empty while
/// `n <= size`.
///
/// \pre `n >= 1` and `index < n`.
/// \return the half-open `[begin, end)` range of that chunk.
[[nodiscard]] ChunkRange chunk_bounds(std::size_t size, std::size_t n,
                                      std::size_t index) noexcept;

/// Materialize the `index`-th chunk (the "subset" candidate) as a contiguous
/// buffer.
[[nodiscard]] std::vector<std::byte> make_subset(std::span<const std::byte> input,
                                                 std::size_t n, std::size_t index);

/// Materialize everything except the `index`-th chunk (the "complement"
/// candidate) as a contiguous buffer, preserving byte order.
[[nodiscard]] std::vector<std::byte> make_complement(std::span<const std::byte> input,
                                                     std::size_t n, std::size_t index);

}  // namespace detail

/// Minimize a crashing input with delta debugging (ddmin).
///
/// Starting at granularity `n = 2`, each round:
///   1. **reduce to subset** — if some chunk alone is still interesting, recurse
///      into it and reset `n = 2`;
///   2. **reduce to complement** — else if the input minus some chunk is still
///      interesting, recurse into that and set `n = max(n - 1, 2)`;
///   3. **increase granularity** — else set `n = min(2n, |input|)`;
/// stopping once `n` would exceed `|input|` (no finer split is possible).
///
/// \pre `interesting(input)` is assumed to hold; ddmin only ever shrinks an
///      already-interesting input and never widens it, so a non-interesting
///      input is returned unchanged.
/// \post `interesting(result)` holds and no single chunk of `result` at the
///       final granularity can be removed while keeping it interesting
///       (1-minimality).
///
/// \param input       the crashing byte sequence to reduce (non-owning).
/// \param interesting oracle returning true while the crash still reproduces.
/// \param stats       optional out-parameter filled with run counters.
/// \return the minimized crashing input as an owned buffer.
///
/// \complexity O(n^2) predicate invocations in the worst case for an input of
///             `n` bytes (each failed round can add up to `n` tests before the
///             granularity is exhausted); best case O(log n) when every round
///             halves the input. Each invocation copies at most `n` bytes.
template <CrashPredicate Pred>
[[nodiscard]] std::vector<std::byte> ddmin(std::span<const std::byte> input,
                                           Pred&& interesting,
                                           MinimizeStats* stats = nullptr) {
    std::vector<std::byte> current(input.begin(), input.end());
    std::size_t calls = 0;

    const auto still_interesting = [&](std::span<const std::byte> candidate) -> bool {
        ++calls;
        return static_cast<bool>(interesting(candidate));
    };

    std::size_t n = 2;
    while (current.size() >= 2) {
        const std::size_t granularity = std::min(n, current.size());
        bool reduced = false;

        // (1) reduce to a single subset.
        for (std::size_t i = 0; i < granularity; ++i) {
            std::vector<std::byte> candidate =
                detail::make_subset(current, granularity, i);
            if (still_interesting(candidate)) {
                current = std::move(candidate);
                n = 2;
                reduced = true;
                break;
            }
        }
        if (reduced) {
            continue;
        }

        // (2) reduce to a complement.
        for (std::size_t i = 0; i < granularity; ++i) {
            std::vector<std::byte> candidate =
                detail::make_complement(current, granularity, i);
            if (still_interesting(candidate)) {
                current = std::move(candidate);
                n = (granularity > 2) ? granularity - 1 : 2;
                reduced = true;
                break;
            }
        }
        if (reduced) {
            continue;
        }

        // (3) increase granularity, or stop when no finer split is possible.
        if (granularity >= current.size()) {
            break;
        }
        n = std::min(granularity * 2, current.size());
    }

    if (stats != nullptr) {
        stats->predicate_calls = calls;
        stats->original_size = input.size();
        stats->minimized_size = current.size();
    }
    return current;
}

}  // namespace pounce::triage
