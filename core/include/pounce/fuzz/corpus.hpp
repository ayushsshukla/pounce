/// \file corpus.hpp
/// \brief The seed-corpus manager: load, grow by new coverage, minimize, write.
///
/// A \ref Corpus is the fuzzer's memory of inputs worth keeping. Seeds are
/// loaded from a directory; thereafter an input earns a place only if it reaches
/// at least one coverage \ref Feature not already seen. Entries that brought new
/// coverage are "favored" and selected more often, concentrating energy where it
/// pays. \ref Corpus::write_minimized distils the whole set down to a minimal
/// subset that preserves total coverage — the artifact handed to the next run or
/// attached to a report.
#pragma once

#include "pounce/fuzz/common.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <span>
#include <unordered_set>
#include <vector>

namespace pounce::fuzz {

/// One input in the corpus, with the coverage it is known to reach.
struct CorpusEntry {
    Input                    data;              ///< The input bytes.
    std::uint64_t            id = 0;            ///< Stable per-corpus identifier.
    std::vector<Feature>     features;          ///< Sorted, unique features this input covers.
    std::uint64_t            new_features = 0;  ///< How many were new to the corpus when added.
    std::uint64_t            selections = 0;    ///< Times chosen for mutation (energy accounting).
    bool                     favored = false;   ///< Did it introduce new coverage?
};

/// The outcome of offering an input to the corpus.
struct AddOutcome {
    bool          added = false;        ///< Was it kept (did it bring new coverage)?
    bool          favored = false;      ///< Was it marked favored?
    std::uint64_t new_features = 0;     ///< Count of features new to the corpus.
    std::size_t   index = 0;            ///< Index of the entry when \ref added; otherwise unused.
};

/// A growable, coverage-aware set of fuzzing inputs.
///
/// Not thread-safe: one corpus belongs to one fuzzing loop. Copyable and
/// movable (it owns only values).
class Corpus {
public:
    Corpus() = default;

    /// Load every regular file in \p directory as a seed input.
    ///
    /// Seeds are kept unconditionally — their coverage is not yet known, so none
    /// is rejected. Sub-directories are ignored (non-recursive).
    /// \return The populated corpus, or \ref Error::not_found /
    ///         \ref Error::not_a_directory / \ref Error::io_error.
    [[nodiscard]] static std::expected<Corpus, Error>
    load_from_directory(const std::filesystem::path& directory);

    /// Add a seed whose coverage is not yet measured. Always kept.
    /// \return The index of the new entry.
    std::size_t add_seed(Input data);

    /// Offer an input together with the coverage it reached.
    ///
    /// Kept only if \p features contains at least one feature the corpus has not
    /// seen before; then it is favored and its new features fold into the global
    /// set. \p features need not be sorted or unique — it is normalized.
    AddOutcome add(Input data, std::vector<Feature> features);

    /// Choose an entry to mutate, favouring favored entries and, among those, the
    /// least-recently-exercised. Increments the chosen entry's \ref
    /// CorpusEntry::selections.
    /// \return A non-owning pointer to the chosen entry, or `nullptr` if empty.
    [[nodiscard]] CorpusEntry* select(Rng& rng);

    /// The indices of a minimal subset whose entries together cover every feature
    /// the corpus has seen (greedy maximum-coverage set cover).
    [[nodiscard]] std::vector<std::size_t> minimized_indices() const;

    /// Write the \ref minimized_indices subset to \p directory, one file per
    /// entry, creating the directory if needed.
    /// \return The number of files written, or an \ref Error on I/O failure.
    [[nodiscard]] std::expected<std::size_t, Error>
    write_minimized(const std::filesystem::path& directory) const;

    /// All entries, in insertion order.
    [[nodiscard]] std::span<const CorpusEntry> entries() const noexcept { return entries_; }

    /// Number of entries held.
    [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }

    /// Whether the corpus holds no entries.
    [[nodiscard]] bool empty() const noexcept { return entries_.empty(); }

    /// Count of distinct coverage features the corpus has seen across all entries.
    [[nodiscard]] std::size_t feature_count() const noexcept { return global_features_.size(); }

private:
    std::vector<CorpusEntry>       entries_;          ///< All kept inputs, in insertion order.
    std::unordered_set<Feature>    global_features_;  ///< Union of every entry's features.
    std::uint64_t                  next_id_ = 0;      ///< Monotonic id source.
};

}  // namespace pounce::fuzz
