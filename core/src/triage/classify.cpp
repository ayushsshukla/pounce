/// \file classify.cpp
/// \brief Signature matching for sanitizer crash reports (see classify.hpp).
#include "pounce/triage/classify.hpp"

#include <array>
#include <expected>
#include <string_view>

namespace pounce::triage {
namespace {

/// Case-sensitive substring test (sanitizer signatures are lowercase-stable).
[[nodiscard]] constexpr bool contains(std::string_view haystack,
                                      std::string_view needle) noexcept {
    return haystack.find(needle) != std::string_view::npos;
}

/// Table of substring signatures to error kinds, tried in order. A buffer kind
/// whose CWE does not depend on access direction is resolved here directly;
/// heap-buffer-overflow is handled separately because it needs the access line.
struct Signature {
    std::string_view token;  ///< distinctive substring on the error line
    ErrorKind kind;          ///< kind to assign on a match
};

constexpr std::array<Signature, 7> kSignatures{{
    {"use-of-uninitialized-value", ErrorKind::use_of_uninitialized_value},
    {"stack-buffer-overflow", ErrorKind::stack_buffer_overflow},
    {"global-buffer-overflow", ErrorKind::global_buffer_overflow},
    {"heap-use-after-free", ErrorKind::heap_use_after_free},
    {"use-after-free", ErrorKind::heap_use_after_free},
    {"allocation-size-too-big", ErrorKind::allocation_size_too_big},
    {"out-of-memory", ErrorKind::allocation_size_too_big},
}};

/// Resolve heap-buffer-overflow access direction from the "READ/WRITE of size"
/// line sanitizers print after the summary. Defaults to READ when neither is
/// present (the conservative, lower-severity label).
[[nodiscard]] ErrorKind resolve_heap_overflow(std::string_view report) noexcept {
    const std::size_t read_at = report.find("READ of size");
    const std::size_t write_at = report.find("WRITE of size");
    if (write_at != std::string_view::npos &&
        (read_at == std::string_view::npos || write_at < read_at)) {
        return ErrorKind::heap_buffer_overflow_write;
    }
    return ErrorKind::heap_buffer_overflow_read;
}

}  // namespace

ErrorKind parse_error_kind(std::string_view report) noexcept {
    // heap-buffer-overflow first: its CWE splits on the access direction.
    if (contains(report, "heap-buffer-overflow")) {
        return resolve_heap_overflow(report);
    }

    for (const Signature& sig : kSignatures) {
        if (contains(report, sig.token)) {
            return sig.kind;
        }
    }

    // UBSan integer overflow: "runtime error: signed integer overflow" etc.
    if (contains(report, "integer overflow")) {
        return ErrorKind::integer_overflow;
    }

    // Null dereference: ASan SEGV on the zero page (address printed as all
    // zeros on 64-/32-bit), or an explicit null-deref note.
    if (contains(report, "SEGV on unknown address")) {
        if (contains(report, "address 0x000000000000") ||
            contains(report, "address 0x00000000")) {
            return ErrorKind::null_dereference;
        }
    }
    if (contains(report, "null-deref") ||
        contains(report, "null pointer dereference")) {
        return ErrorKind::null_dereference;
    }

    return ErrorKind::unknown;
}

std::expected<Classification, ClassifyError> classify(
    std::string_view report) noexcept {
    const bool has_error_line =
        contains(report, "ERROR:") || contains(report, "WARNING:") ||
        contains(report, "runtime error:");
    if (!has_error_line) {
        return std::unexpected(ClassifyError::no_error_line);
    }

    const ErrorKind kind = parse_error_kind(report);
    if (kind == ErrorKind::unknown) {
        return std::unexpected(ClassifyError::unrecognized_kind);
    }
    return classify_kind(kind);
}

}  // namespace pounce::triage
