/// \file classify.hpp
/// \brief Map a sanitizer crash report to a root-cause CWE classification.
///
/// Reads the first error line of an AddressSanitizer / MemorySanitizer /
/// UndefinedBehaviorSanitizer report, recognizes the bug kind, and returns the
/// matching CWE id and a short human title. For heap-buffer-overflow the CWE
/// depends on the access direction (READ vs WRITE), which sanitizers print on a
/// following line, so the full report text is consulted for that distinction.
///
/// This is classification, never exploitation (see SCOPE.md): the output is a
/// label for a disclosure advisory, not a judgement of severity.
#pragma once

#include <expected>
#include <string_view>

namespace pounce::triage {

/// The sanitizer bug kinds Pounce recognizes from a crash report.
enum class ErrorKind {
    heap_buffer_overflow_read,   ///< ASan heap-buffer-overflow, READ access
    heap_buffer_overflow_write,  ///< ASan heap-buffer-overflow, WRITE access
    stack_buffer_overflow,       ///< ASan stack-buffer-overflow
    global_buffer_overflow,      ///< ASan global-buffer-overflow
    heap_use_after_free,         ///< ASan heap-use-after-free / use-after-free
    allocation_size_too_big,     ///< ASan allocation-size-too-big
    use_of_uninitialized_value,  ///< MSan use-of-uninitialized-value
    integer_overflow,            ///< UBSan signed/unsigned integer overflow
    null_dereference,            ///< ASan SEGV on unknown address 0x0
    unknown,                     ///< no recognized sanitizer signature
};

/// A resolved classification: the CWE identifier and a short title.
///
/// Both views refer to static string literals with program lifetime, so a
/// `Classification` is safe to copy and outlive the report it was derived from.
struct Classification {
    std::string_view cwe;    ///< e.g. "CWE-416"
    std::string_view title;  ///< e.g. "Use After Free"
};

/// Why classification failed.
enum class ClassifyError {
    no_error_line,     ///< no sanitizer error/warning line was found
    unrecognized_kind,  ///< an error line was found but its kind is not mapped
};

/// Map a recognized error kind to its CWE classification.
///
/// \return the classification, or `ErrorKind::unknown` maps to a CWE-noting
///         "Unknown" entry so callers always get a printable pair.
[[nodiscard]] constexpr Classification classify_kind(ErrorKind kind) noexcept {
    switch (kind) {
        case ErrorKind::heap_buffer_overflow_read:
            return {"CWE-125", "Out-of-bounds Read"};
        case ErrorKind::heap_buffer_overflow_write:
            return {"CWE-787", "Out-of-bounds Write"};
        case ErrorKind::stack_buffer_overflow:
            return {"CWE-787", "Out-of-bounds Write"};
        case ErrorKind::global_buffer_overflow:
            return {"CWE-787", "Out-of-bounds Write"};
        case ErrorKind::heap_use_after_free:
            return {"CWE-416", "Use After Free"};
        case ErrorKind::allocation_size_too_big:
            return {"CWE-789", "Memory Allocation with Excessive Size Value"};
        case ErrorKind::use_of_uninitialized_value:
            return {"CWE-457", "Use of Uninitialized Variable"};
        case ErrorKind::integer_overflow:
            return {"CWE-190", "Integer Overflow or Wraparound"};
        case ErrorKind::null_dereference:
            return {"CWE-476", "NULL Pointer Dereference"};
        case ErrorKind::unknown:
            break;
    }
    return {"CWE-Unknown", "Unknown"};
}

/// Recognize the bug kind from a full sanitizer report.
///
/// Scans for the first sanitizer error/warning signature; for a
/// heap-buffer-overflow it then looks for the "READ of size" / "WRITE of size"
/// line to resolve the access direction, defaulting to READ when absent.
///
/// \param report the sanitizer stderr text (may be multi-line).
/// \return the detected kind, or `ErrorKind::unknown` if no signature matched.
[[nodiscard]] ErrorKind parse_error_kind(std::string_view report) noexcept;

/// Classify a sanitizer report in one step.
///
/// \param report the sanitizer stderr text.
/// \return the `Classification`, or a `ClassifyError` if nothing was recognized.
[[nodiscard]] std::expected<Classification, ClassifyError> classify(
    std::string_view report) noexcept;

}  // namespace pounce::triage
