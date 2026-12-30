/// \file dedup.cpp
/// \brief Frame normalization and FNV-1a signatures (see dedup.hpp).
#include "pounce/triage/dedup.hpp"

#include <cctype>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace pounce::triage {
namespace {

constexpr std::uint64_t kFnvOffsetBasis = 1469598103934665603ULL;
constexpr std::uint64_t kFnvPrime = 1099511628211ULL;

/// Fold one byte into a running FNV-1a hash.
[[nodiscard]] constexpr std::uint64_t fnv1a_step(std::uint64_t h,
                                                 unsigned char byte) noexcept {
    h ^= static_cast<std::uint64_t>(byte);
    h *= kFnvPrime;
    return h;
}

/// Trim ASCII whitespace from both ends of `sv`.
[[nodiscard]] std::string_view trim(std::string_view sv) noexcept {
    std::size_t b = 0;
    std::size_t e = sv.size();
    while (b < e &&
           std::isspace(static_cast<unsigned char>(sv[b])) != 0) {
        ++b;
    }
    while (e > b &&
           std::isspace(static_cast<unsigned char>(sv[e - 1])) != 0) {
        --e;
    }
    return sv.substr(b, e - b);
}

/// \return true if `sv` is `#` followed by at least one decimal digit, i.e. the
///         start of a sanitizer stack-frame line.
[[nodiscard]] bool is_frame_line(std::string_view sv) noexcept {
    if (sv.size() < 2 || sv.front() != '#') {
        return false;
    }
    return std::isdigit(static_cast<unsigned char>(sv[1])) != 0;
}

/// Remove embedded `+0x…` offsets from a frame descriptor.
[[nodiscard]] std::string strip_offsets(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (std::size_t i = 0; i < sv.size();) {
        if (sv[i] == '+' && i + 2 < sv.size() && sv[i + 1] == '0' &&
            (sv[i + 2] == 'x' || sv[i + 2] == 'X')) {
            i += 3;
            while (i < sv.size() &&
                   std::isxdigit(static_cast<unsigned char>(sv[i])) != 0) {
                ++i;
            }
        } else {
            out.push_back(sv[i]);
            ++i;
        }
    }
    return out;
}

/// \return true if the token looks like a trailing source location, e.g.
///         `foo.c:10:5` or `foo.c:10` (contains ':' with a following digit).
[[nodiscard]] bool looks_like_location(std::string_view token) noexcept {
    const std::size_t colon = token.find(':');
    if (colon == std::string_view::npos || colon + 1 >= token.size()) {
        return false;
    }
    return std::isdigit(static_cast<unsigned char>(token[colon + 1])) != 0;
}

}  // namespace

std::string normalize_frame(std::string_view line) {
    std::string_view sv = trim(line);
    if (!is_frame_line(sv)) {
        return {};
    }

    // Drop the "#N 0xADDR in " lead-in. Prefer the text after " in "; if there
    // is none, fall back to the text after the frame number.
    std::string_view desc;
    if (const std::size_t in_at = sv.find(" in "); in_at != std::string_view::npos) {
        desc = sv.substr(in_at + 4);
    } else {
        std::size_t i = 1;  // past '#'
        while (i < sv.size() &&
               std::isdigit(static_cast<unsigned char>(sv[i])) != 0) {
            ++i;
        }
        desc = trim(sv.substr(i));
    }

    // Cut a trailing parenthesized module, e.g. " (/path/lib.so+0x1a)".
    if (const std::size_t paren = desc.rfind(" ("); paren != std::string_view::npos) {
        desc = desc.substr(0, paren);
    }
    // Cut a trailing absolute path, e.g. " /src/foo.c:10:5".
    if (const std::size_t path = desc.rfind(" /"); path != std::string_view::npos) {
        desc = desc.substr(0, path);
    }
    desc = trim(desc);

    // Cut a trailing bare source location token (relative path with no slash).
    if (const std::size_t sp = desc.rfind(' '); sp != std::string_view::npos) {
        if (looks_like_location(desc.substr(sp + 1))) {
            desc = trim(desc.substr(0, sp));
        }
    }

    return strip_offsets(desc);
}

CrashSignature signature(std::string_view trace, std::size_t top_n) {
    if (top_n == 0) {
        top_n = 1;
    }

    std::uint64_t h = kFnvOffsetBasis;
    std::size_t used = 0;
    std::size_t pos = 0;

    while (used < top_n && pos <= trace.size()) {
        const std::size_t nl = trace.find('\n', pos);
        const std::string_view line =
            trace.substr(pos, nl == std::string_view::npos ? std::string_view::npos
                                                           : nl - pos);
        const std::string frame = normalize_frame(line);
        if (!frame.empty()) {
            if (used != 0) {
                h = fnv1a_step(h, '\n');  // separator keeps frames unambiguous
            }
            for (const char c : frame) {
                h = fnv1a_step(h, static_cast<unsigned char>(c));
            }
            ++used;
        }
        if (nl == std::string_view::npos) {
            break;
        }
        pos = nl + 1;
    }

    return CrashSignature{.value = h};
}

}  // namespace pounce::triage
