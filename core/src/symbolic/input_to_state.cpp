/// \file input_to_state.cpp
/// \brief Implementation of input-to-state branch solving.
#include "pounce/symbolic/input_to_state.hpp"

#include <algorithm>
#include <string>
#include <unordered_set>

namespace pounce::symbolic {
namespace {

/// A byte-reversed copy, so an integer field's other endianness is covered.
[[nodiscard]] Bytes reversed(std::span<const std::byte> b) {
    return Bytes(b.rbegin(), b.rend());
}

/// Cheap, stable key for dedup (order-preserving hashing is not needed).
[[nodiscard]] std::string key_of(const Bytes& b) {
    std::string k;
    k.reserve(b.size());
    for (const std::byte x : b) k.push_back(static_cast<char>(x));
    return k;
}

}  // namespace

void InputToState::replace_all(std::span<const std::byte> hay,
                               std::span<const std::byte> needle,
                               std::span<const std::byte> repl,
                               std::vector<Bytes>& out) {
    if (needle.empty() || needle.size() > hay.size()) return;

    for (std::size_t i = 0; i + needle.size() <= hay.size(); ++i) {
        if (!std::equal(needle.begin(), needle.end(), hay.begin() + i)) continue;
        Bytes patched;
        patched.reserve(hay.size() - needle.size() + repl.size());
        patched.insert(patched.end(), hay.begin(), hay.begin() + i);
        patched.insert(patched.end(), repl.begin(), repl.end());
        patched.insert(patched.end(), hay.begin() + i + needle.size(), hay.end());
        out.push_back(std::move(patched));
    }
}

std::vector<Bytes> InputToState::solve(std::span<const std::byte> input,
                                       std::span<const Comparison> cmps) const {
    std::vector<Bytes> raw;
    for (const Comparison& c : cmps) {
        if (c.lhs.empty() || c.rhs.empty()) continue;
        const Bytes lhs_rev = reversed(c.lhs);
        const Bytes rhs_rev = reversed(c.rhs);
        // Both directions (the input side may hold either operand) and both
        // endiannesses. Replacing lhs->rhs is the common "make the check pass"
        // case; rhs->lhs covers values the target echoes back.
        replace_all(input, c.lhs, c.rhs, raw);
        replace_all(input, c.rhs, c.lhs, raw);
        replace_all(input, lhs_rev, rhs_rev, raw);
        replace_all(input, rhs_rev, lhs_rev, raw);
    }

    // Deduplicate, drop the unchanged original, and bound the output.
    std::vector<Bytes> out;
    std::unordered_set<std::string> seen;
    const std::string original = key_of(Bytes(input.begin(), input.end()));
    seen.insert(original);
    for (Bytes& cand : raw) {
        if (out.size() >= max_candidates) break;
        if (seen.insert(key_of(cand)).second) out.push_back(std::move(cand));
    }
    return out;
}

}  // namespace pounce::symbolic
