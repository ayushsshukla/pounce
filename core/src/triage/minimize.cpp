/// \file minimize.cpp
/// \brief Chunk-partitioning helpers backing the ddmin template in minimize.hpp.
///
/// The ddmin driver itself is a template (it is generic over the oracle) and so
/// lives in the header. The non-generic geometry — how an input of a given size
/// is split into `n` contiguous chunks, and how a subset or complement of those
/// chunks is materialized — is compiled once here.
#include "pounce/triage/minimize.hpp"

#include <cstddef>
#include <span>
#include <vector>

namespace pounce::triage::detail {

ChunkRange chunk_bounds(std::size_t size, std::size_t n, std::size_t index) noexcept {
    // Distribute the remainder across the leading chunks so that the chunk
    // sizes differ by at most one and together cover exactly [0, size).
    const std::size_t base = size / n;
    const std::size_t remainder = size % n;
    const std::size_t begin =
        index * base + (index < remainder ? index : remainder);
    const std::size_t len = base + (index < remainder ? 1 : 0);
    return ChunkRange{.begin = begin, .end = begin + len};
}

std::vector<std::byte> make_subset(std::span<const std::byte> input, std::size_t n,
                                   std::size_t index) {
    const ChunkRange r = chunk_bounds(input.size(), n, index);
    const std::span<const std::byte> chunk = input.subspan(r.begin, r.end - r.begin);
    return std::vector<std::byte>(chunk.begin(), chunk.end());
}

std::vector<std::byte> make_complement(std::span<const std::byte> input, std::size_t n,
                                       std::size_t index) {
    const ChunkRange r = chunk_bounds(input.size(), n, index);
    std::vector<std::byte> out;
    out.reserve(input.size() - (r.end - r.begin));
    const std::span<const std::byte> head = input.first(r.begin);
    const std::span<const std::byte> tail = input.subspan(r.end);
    out.insert(out.end(), head.begin(), head.end());
    out.insert(out.end(), tail.begin(), tail.end());
    return out;
}

}  // namespace pounce::triage::detail
