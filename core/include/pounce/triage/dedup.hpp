/// \file dedup.hpp
/// \brief Stable crash de-duplication by normalized stack-trace signature.
///
/// Two crashes are "the same bug" for triage when their top stack frames match
/// once run-to-run noise (hex addresses, pointer offsets, source line/column
/// numbers, module paths) is stripped and only the function identities remain.
/// `signature` distills a sanitizer trace into a 64-bit value over the top-N
/// normalized frames; `DedupSet` collapses a crash corpus to distinct bugs.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_set>

namespace pounce::triage {

/// A stable fingerprint of a crash, derived from its normalized top frames.
///
/// Equal signatures mean the traces agreed on their top-N function identities;
/// they intentionally ignore addresses, offsets, line numbers and module paths
/// so the same bug fingerprints identically across runs and builds.
struct CrashSignature {
    std::uint64_t value = 0;  ///< 64-bit FNV-1a hash of the normalized frames

    /// Signatures compare by their hash value.
    [[nodiscard]] friend bool operator==(CrashSignature,
                                          CrashSignature) noexcept = default;
};

/// Normalize a single sanitizer stack-frame line to its stable identity.
///
/// Keeps the function name (templates and argument lists included) and strips
/// the leading `#N 0xADDR in`, any trailing module path or source location, and
/// embedded `+0x…` offsets. A line that is not a stack frame yields an empty
/// string.
///
/// \param line one line of a sanitizer trace.
/// \return the normalized frame identity, or empty if `line` is not a frame.
[[nodiscard]] std::string normalize_frame(std::string_view line);

/// Compute a crash signature from a sanitizer trace.
///
/// Scans the trace for stack frames (lines of the form `#N …`), normalizes the
/// first `top_n` of them, and hashes the result with 64-bit FNV-1a. A trace
/// with no frames hashes the empty frame set to a well-defined constant.
///
/// \param trace sanitizer stderr text.
/// \param top_n how many leading frames to fold into the signature (>= 1).
/// \return the crash signature.
[[nodiscard]] CrashSignature signature(std::string_view trace, std::size_t top_n);

/// A set of distinct crash signatures — a deduplicated view of a crash corpus.
class DedupSet {
public:
    /// Insert a signature.
    /// \return true if it was new (a distinct bug), false if already present.
    bool insert(CrashSignature sig) { return seen_.insert(sig.value).second; }

    /// Compute a trace's signature and insert it in one step.
    /// \return true if this is a newly seen bug, false if a duplicate.
    [[nodiscard]] bool observe(std::string_view trace, std::size_t top_n) {
        return insert(signature(trace, top_n));
    }

    /// \return whether a signature has already been recorded.
    [[nodiscard]] bool contains(CrashSignature sig) const {
        return seen_.contains(sig.value);
    }

    /// \return the number of distinct crash signatures recorded.
    [[nodiscard]] std::size_t size() const noexcept { return seen_.size(); }

    /// \return whether no crashes have been recorded yet.
    [[nodiscard]] bool empty() const noexcept { return seen_.empty(); }

    /// Forget all recorded signatures.
    void clear() noexcept { seen_.clear(); }

private:
    std::unordered_set<std::uint64_t> seen_;  ///< distinct signature hashes
};

}  // namespace pounce::triage

/// Hash support so `CrashSignature` can key standard unordered containers.
template <>
struct std::hash<pounce::triage::CrashSignature> {
    [[nodiscard]] std::size_t operator()(
        pounce::triage::CrashSignature sig) const noexcept {
        return static_cast<std::size_t>(sig.value);
    }
};
