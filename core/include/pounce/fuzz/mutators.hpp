/// \file mutators.hpp
/// \brief A library of deterministic, pure input mutations.
///
/// Each mutation is a free function: it reads a \ref ByteSpan, draws its random
/// choices from a caller-supplied \ref Rng, and returns a freshly allocated
/// \ref Input. Nothing is mutated in place and no global state is touched, so a
/// mutation is reproducible from the RNG seed and trivially composable. The
/// engine chains them; \ref mutate picks one at random for a round of fuzzing.
///
/// Determinism contract: for a given input and a given RNG state, a mutation
/// returns the same bytes and advances the RNG by the same amount on every
/// platform. That is what lets a crash replay from its seed.
#pragma once

#include "pounce/fuzz/common.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace pounce::fuzz {

/// Default upper bound on the size of a block inserted or deleted in one step.
inline constexpr std::size_t kDefaultMaxBlock = 32;

/// Flip a single random bit of a random byte.
/// \return A copy of \p input with one bit toggled; an empty input unchanged.
[[nodiscard]] Input bitflip(ByteSpan input, Rng& rng);

/// Invert every bit of a single random byte (XOR with `0xFF`).
/// \return A copy of \p input with one byte flipped; an empty input unchanged.
[[nodiscard]] Input byteflip(ByteSpan input, Rng& rng);

/// Add a small signed delta to a single random byte (wrapping).
///
/// Nudges values across common boundaries (lengths, counts, enum tags) that a
/// blind bit flip rarely lands on.
/// \return A copy of \p input with one byte adjusted; an empty input unchanged.
[[nodiscard]] Input arithmetic(ByteSpan input, Rng& rng);

/// Insert a run of `1..=max_block` random bytes at a random position.
/// \param max_block Largest block to insert (clamped to at least 1).
/// \return A copy of \p input that is longer by the inserted run.
[[nodiscard]] Input insert_block(ByteSpan input, Rng& rng, std::size_t max_block = kDefaultMaxBlock);

/// Delete a run of up to \p max_block contiguous bytes at a random position.
/// \param max_block Largest block to remove (clamped to at least 1).
/// \return A copy of \p input that is shorter by the removed run; an empty or
///         single-byte input may be returned unchanged.
[[nodiscard]] Input delete_block(ByteSpan input, Rng& rng, std::size_t max_block = kDefaultMaxBlock);

/// Splice two inputs: a random-length prefix of \p a followed by a random-length
/// suffix of \p b.
///
/// This is the crossover operator — it recombines structure discovered in two
/// separate corpus entries, which a single-input mutation cannot.
/// \return The spliced input. If \p b is empty the result is a prefix of \p a.
[[nodiscard]] Input splice(ByteSpan a, ByteSpan b, Rng& rng);

/// Insert a whole dictionary token at a random position.
///
/// Dictionary tokens are magic constants of the target format (keywords, magic
/// bytes, tag values). Dropping one in verbatim gets past equality checks that
/// mutation alone almost never satisfies.
/// \param dictionary The token set; a token is chosen uniformly at random.
/// \return A copy of \p input with a token inserted; unchanged if \p dictionary
///         is empty.
[[nodiscard]] Input dictionary_insert(ByteSpan input, std::span<const Input> dictionary, Rng& rng);

/// The set of mutation operators, for selection and logging.
enum class MutationKind : std::uint8_t {
    bitflip,
    byteflip,
    arithmetic,
    insert_block,
    delete_block,
    splice,
    dictionary_insert,
};

/// A stable, human-readable name for \p kind.
[[nodiscard]] constexpr std::string_view to_string(MutationKind kind) noexcept {
    switch (kind) {
        case MutationKind::bitflip:           return "bitflip";
        case MutationKind::byteflip:          return "byteflip";
        case MutationKind::arithmetic:        return "arithmetic";
        case MutationKind::insert_block:      return "insert_block";
        case MutationKind::delete_block:      return "delete_block";
        case MutationKind::splice:            return "splice";
        case MutationKind::dictionary_insert: return "dictionary_insert";
    }
    return "unknown";
}

/// Apply a named mutation, routing to the right operator.
///
/// \param kind            Which mutation to apply.
/// \param input           The primary input to mutate.
/// \param splice_partner  The second input for \ref MutationKind::splice; ignored
///                        by every other kind.
/// \param dictionary      The token set for \ref MutationKind::dictionary_insert;
///                        ignored by every other kind.
[[nodiscard]] Input apply(MutationKind kind,
                          ByteSpan input,
                          ByteSpan splice_partner,
                          std::span<const Input> dictionary,
                          Rng& rng);

/// Pick a mutation at random and apply it for one fuzzing round.
///
/// Splice is only considered when \p splice_partner is non-empty, and dictionary
/// insertion only when \p dictionary is non-empty, so the selection never wastes
/// a round on a no-op operator.
/// \return The mutated input.
[[nodiscard]] Input mutate(ByteSpan input,
                           ByteSpan splice_partner,
                           std::span<const Input> dictionary,
                           Rng& rng);

}  // namespace pounce::fuzz
