/// \file mutators.cpp
/// \brief Implementations of the deterministic mutation operators.
#include "pounce/fuzz/mutators.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>

namespace pounce::fuzz {

namespace {

/// The distinct non-zero deltas \ref arithmetic may apply, mirroring the small
/// integers that most often cross a format's length/count boundaries.
inline constexpr std::array<std::int8_t, 8> kArithmeticDeltas{
    1, -1, 2, -2, 4, -4, 16, -16,
};

/// Build an \ref Input from a span by copying its bytes.
[[nodiscard]] Input copy_of(ByteSpan source) {
    return Input(source.begin(), source.end());
}

}  // namespace

Input bitflip(ByteSpan input, Rng& rng) {
    Input out = copy_of(input);
    if (out.empty()) {
        return out;
    }
    const std::size_t byte_index = rng.index(out.size());
    const unsigned bit = static_cast<unsigned>(rng.below(8));
    const auto mask = static_cast<std::byte>(1u << bit);
    out[byte_index] ^= mask;
    return out;
}

Input byteflip(ByteSpan input, Rng& rng) {
    Input out = copy_of(input);
    if (out.empty()) {
        return out;
    }
    const std::size_t byte_index = rng.index(out.size());
    out[byte_index] ^= std::byte{0xFF};
    return out;
}

Input arithmetic(ByteSpan input, Rng& rng) {
    Input out = copy_of(input);
    if (out.empty()) {
        return out;
    }
    const std::size_t byte_index = rng.index(out.size());
    const std::int8_t delta = kArithmeticDeltas[rng.index(kArithmeticDeltas.size())];
    const auto current = static_cast<std::uint8_t>(out[byte_index]);
    const auto updated = static_cast<std::uint8_t>(current + static_cast<std::uint8_t>(delta));
    out[byte_index] = static_cast<std::byte>(updated);
    return out;
}

Input insert_block(ByteSpan input, Rng& rng, std::size_t max_block) {
    const std::size_t cap = std::max<std::size_t>(max_block, 1);
    const std::size_t block = static_cast<std::size_t>(rng.range(1, cap));
    const std::size_t position = rng.index(input.size() + 1);  // [0, size]

    Input out;
    out.reserve(input.size() + block);
    out.insert(out.end(), input.begin(), input.begin() + static_cast<std::ptrdiff_t>(position));
    for (std::size_t i = 0; i < block; ++i) {
        out.push_back(rng.byte());
    }
    out.insert(out.end(), input.begin() + static_cast<std::ptrdiff_t>(position), input.end());
    return out;
}

Input delete_block(ByteSpan input, Rng& rng, std::size_t max_block) {
    Input out = copy_of(input);
    if (out.size() <= 1) {
        return out;  // nothing meaningful to remove
    }
    const std::size_t cap = std::min(std::max<std::size_t>(max_block, 1), out.size() - 1);
    const std::size_t block = static_cast<std::size_t>(rng.range(1, cap));
    const std::size_t position = rng.index(out.size() - block + 1);  // keeps [position, position+block) in range
    const auto first = out.begin() + static_cast<std::ptrdiff_t>(position);
    out.erase(first, first + static_cast<std::ptrdiff_t>(block));
    return out;
}

Input splice(ByteSpan a, ByteSpan b, Rng& rng) {
    const std::size_t cut_a = rng.index(a.size() + 1);        // prefix length of a, [0, a.size]
    const std::size_t cut_b = rng.index(b.size() + 1);        // suffix start in b,  [0, b.size]

    Input out;
    out.reserve(cut_a + (b.size() - cut_b));
    out.insert(out.end(), a.begin(), a.begin() + static_cast<std::ptrdiff_t>(cut_a));
    out.insert(out.end(), b.begin() + static_cast<std::ptrdiff_t>(cut_b), b.end());
    return out;
}

Input dictionary_insert(ByteSpan input, std::span<const Input> dictionary, Rng& rng) {
    if (dictionary.empty()) {
        return copy_of(input);
    }
    const Input& token = dictionary[rng.index(dictionary.size())];
    const std::size_t position = rng.index(input.size() + 1);

    Input out;
    out.reserve(input.size() + token.size());
    out.insert(out.end(), input.begin(), input.begin() + static_cast<std::ptrdiff_t>(position));
    out.insert(out.end(), token.begin(), token.end());
    out.insert(out.end(), input.begin() + static_cast<std::ptrdiff_t>(position), input.end());
    return out;
}

Input apply(MutationKind kind,
            ByteSpan input,
            ByteSpan splice_partner,
            std::span<const Input> dictionary,
            Rng& rng) {
    switch (kind) {
        case MutationKind::bitflip:           return bitflip(input, rng);
        case MutationKind::byteflip:          return byteflip(input, rng);
        case MutationKind::arithmetic:        return arithmetic(input, rng);
        case MutationKind::insert_block:      return insert_block(input, rng);
        case MutationKind::delete_block:      return delete_block(input, rng);
        case MutationKind::splice:            return splice(input, splice_partner, rng);
        case MutationKind::dictionary_insert: return dictionary_insert(input, dictionary, rng);
    }
    return Input(input.begin(), input.end());  // unreachable; defensive identity
}

Input mutate(ByteSpan input,
             ByteSpan splice_partner,
             std::span<const Input> dictionary,
             Rng& rng) {
    // Assemble the applicable operators, excluding any that would be a no-op for
    // this call, then choose uniformly among them.
    std::array<MutationKind, 7> choices{};
    std::size_t count = 0;
    choices[count++] = MutationKind::bitflip;
    choices[count++] = MutationKind::byteflip;
    choices[count++] = MutationKind::arithmetic;
    choices[count++] = MutationKind::insert_block;
    choices[count++] = MutationKind::delete_block;
    if (!splice_partner.empty()) {
        choices[count++] = MutationKind::splice;
    }
    if (!dictionary.empty()) {
        choices[count++] = MutationKind::dictionary_insert;
    }

    const MutationKind kind = choices[rng.index(count)];
    return apply(kind, input, splice_partner, dictionary, rng);
}

}  // namespace pounce::fuzz
