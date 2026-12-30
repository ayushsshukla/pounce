/// \file common.hpp
/// \brief Shared vocabulary types for the Pounce fuzzing module.
///
/// Everything in `pounce::fuzz` speaks in terms of these: an \ref Input byte
/// buffer, a non-owning \ref ByteSpan view over one, a deterministic \ref Rng
/// for reproducible mutation, and a recoverable \ref Error carried by
/// `std::expected`. Keeping them in one header lets the engine, mutators and
/// corpus compose without circular dependencies.
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

/// The AI-free fuzzing engine: coverage-guided running, mutation and corpus
/// management. No LLM, no network — see `PLAN.md` §3.
namespace pounce::fuzz {

/// A fuzzing input: an owned, resizable buffer of raw bytes.
///
/// `std::byte` (not `char`/`unsigned char`) is deliberate: inputs are opaque
/// data, never text, and `std::byte` forbids accidental arithmetic or string
/// handling. The bridge layer converts to `std::uint8_t` at the seam.
using Input = std::vector<std::byte>;

/// A non-owning, read-only view over a contiguous run of bytes.
///
/// Pure functions that read an input take this rather than `const Input&`, so a
/// caller can pass a slice, a sub-buffer or a C array without copying.
using ByteSpan = std::span<const std::byte>;

/// A coverage feature identifier (a libFuzzer "feature": an edge, or an edge
/// paired with a hit-count bucket). The corpus favours inputs that reach new
/// ones.
using Feature = std::uint64_t;

/// A deterministic, portable pseudo-random source for mutation.
///
/// Reproducibility is a requirement, not a nicety: a crash must replay from its
/// seed on any platform. We therefore implement `splitmix64` by hand rather
/// than depend on the bit-for-bit behaviour of a standard engine. Given the
/// same seed and the same call sequence, every method returns the same values
/// everywhere. The type is a value: copy it to fork an independent stream.
class Rng {
public:
    /// The unsigned integer type produced by \ref next.
    using result_type = std::uint64_t;

    /// Construct a generator seeded with \p seed. Any seed is valid, 0 included.
    explicit constexpr Rng(std::uint64_t seed) noexcept : state_{seed} {}

    /// Advance the stream and return the next 64-bit value (splitmix64).
    [[nodiscard]] constexpr std::uint64_t next() noexcept {
        state_ += 0x9E3779B97F4A7C15ULL;
        std::uint64_t z = state_;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }

    /// A uniformly distributed value in the half-open range `[0, bound)`.
    /// \return 0 when \p bound is 0 (so callers need not special-case empty).
    [[nodiscard]] constexpr std::uint64_t below(std::uint64_t bound) noexcept {
        return bound == 0 ? 0 : next() % bound;
    }

    /// A uniformly distributed value in the closed range `[lo, hi]`.
    /// \pre \p lo must not exceed \p hi.
    [[nodiscard]] constexpr std::uint64_t range(std::uint64_t lo, std::uint64_t hi) noexcept {
        return lo >= hi ? lo : lo + below(hi - lo + 1);
    }

    /// A single uniformly random byte.
    [[nodiscard]] constexpr std::byte byte() noexcept {
        return static_cast<std::byte>(next() & 0xFFULL);
    }

    /// `true` with probability `1 / in`, `false` otherwise (`in == 0` → `false`).
    [[nodiscard]] constexpr bool one_in(std::uint64_t in) noexcept {
        return in != 0 && below(in) == 0;
    }

    /// A uniformly random index into a container of \p size elements.
    /// \return 0 when \p size is 0 (caller must still check emptiness).
    [[nodiscard]] constexpr std::size_t index(std::size_t size) noexcept {
        return static_cast<std::size_t>(below(static_cast<std::uint64_t>(size)));
    }

private:
    std::uint64_t state_;  ///< The full generator state (splitmix64 is stateless otherwise).
};

/// Recoverable failures returned via `std::expected<T, Error>`.
///
/// Programmer errors (broken invariants) are not here — those are contract
/// violations, not values. These are the ordinary runtime conditions a caller
/// is expected to handle: a missing path, an un-spawnable harness, bad I/O.
enum class Error : std::uint8_t {
    io_error,          ///< A read or write failed.
    not_found,         ///< A required path does not exist.
    not_a_directory,   ///< A path expected to be a directory is not one.
    not_executable,    ///< The harness binary is missing or not runnable.
    spawn_failed,      ///< The harness process could not be started.
    invalid_argument,  ///< A configuration value is nonsensical (e.g. empty harness path).
    empty_corpus,      ///< An operation needed at least one corpus entry and had none.
};

/// A short, stable, human-readable name for \p error (for logs and the bridge).
[[nodiscard]] constexpr std::string_view to_string(Error error) noexcept {
    switch (error) {
        case Error::io_error:         return "io_error";
        case Error::not_found:        return "not_found";
        case Error::not_a_directory:  return "not_a_directory";
        case Error::not_executable:   return "not_executable";
        case Error::spawn_failed:     return "spawn_failed";
        case Error::invalid_argument: return "invalid_argument";
        case Error::empty_corpus:     return "empty_corpus";
    }
    return "unknown";
}

}  // namespace pounce::fuzz
