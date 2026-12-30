/// \file corpus.cpp
/// \brief Implementation of the coverage-aware seed-corpus manager.
#include "pounce/fuzz/corpus.hpp"

#include <algorithm>
#include <fstream>
#include <ios>
#include <iterator>
#include <string>
#include <system_error>
#include <unordered_set>
#include <utility>

namespace pounce::fuzz {

namespace {

/// Read an entire file into an \ref Input.
/// \return The bytes, or \ref Error::io_error if it could not be opened/read.
[[nodiscard]] std::expected<Input, Error> read_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return std::unexpected(Error::io_error);
    }
    const std::vector<char> raw{std::istreambuf_iterator<char>(in),
                                std::istreambuf_iterator<char>()};
    if (in.bad()) {
        return std::unexpected(Error::io_error);
    }
    Input bytes;
    bytes.reserve(raw.size());
    for (const char c : raw) {
        bytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
    }
    return bytes;
}

/// Write \p bytes to \p path, truncating any existing file.
/// \return nothing, or \ref Error::io_error on failure.
[[nodiscard]] std::expected<void, Error> write_file(const std::filesystem::path& path, ByteSpan bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        return std::unexpected(Error::io_error);
    }
    if (!bytes.empty()) {
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    if (!out) {
        return std::unexpected(Error::io_error);
    }
    return {};
}

/// Sort and de-duplicate a feature list in place.
void normalize(std::vector<Feature>& features) {
    std::ranges::sort(features);
    const auto removed = std::ranges::unique(features);
    features.erase(removed.begin(), removed.end());
}

}  // namespace

std::expected<Corpus, Error> Corpus::load_from_directory(const std::filesystem::path& directory) {
    std::error_code ec;
    if (!std::filesystem::exists(directory, ec)) {
        return std::unexpected(Error::not_found);
    }
    if (!std::filesystem::is_directory(directory, ec)) {
        return std::unexpected(Error::not_a_directory);
    }

    Corpus corpus;
    std::filesystem::directory_iterator it(directory, ec);
    if (ec) {
        return std::unexpected(Error::io_error);
    }
    const std::filesystem::directory_iterator end;
    for (; it != end; it.increment(ec)) {
        if (ec) {
            return std::unexpected(Error::io_error);
        }
        if (!it->is_regular_file(ec)) {
            continue;  // skip sub-directories, symlinks to dirs, etc.
        }
        auto bytes = read_file(it->path());
        if (!bytes) {
            return std::unexpected(bytes.error());
        }
        corpus.add_seed(std::move(*bytes));
    }
    return corpus;
}

std::size_t Corpus::add_seed(Input data) {
    const std::size_t index = entries_.size();
    entries_.push_back(CorpusEntry{
        .data = std::move(data),
        .id = next_id_++,
        .features = {},
        .new_features = 0,
        .selections = 0,
        .favored = false,
    });
    return index;
}

AddOutcome Corpus::add(Input data, std::vector<Feature> features) {
    normalize(features);

    std::uint64_t fresh = 0;
    for (const Feature f : features) {
        if (!global_features_.contains(f)) {
            ++fresh;
        }
    }
    if (fresh == 0) {
        return AddOutcome{.added = false, .favored = false, .new_features = 0, .index = 0};
    }

    for (const Feature f : features) {
        global_features_.insert(f);
    }
    const std::size_t index = entries_.size();
    entries_.push_back(CorpusEntry{
        .data = std::move(data),
        .id = next_id_++,
        .features = std::move(features),
        .new_features = fresh,
        .selections = 0,
        .favored = true,
    });
    return AddOutcome{.added = true, .favored = true, .new_features = fresh, .index = index};
}

CorpusEntry* Corpus::select(Rng& rng) {
    if (entries_.empty()) {
        return nullptr;
    }

    // Prefer favored entries most of the time; occasionally pick any entry so
    // seeds without measured coverage still get exercised.
    std::vector<std::size_t> favored;
    favored.reserve(entries_.size());
    for (std::size_t i = 0; i < entries_.size(); ++i) {
        if (entries_[i].favored) {
            favored.push_back(i);
        }
    }

    std::size_t chosen = 0;
    const bool use_favored = !favored.empty() && !rng.one_in(5);  // 80% favored when available
    if (use_favored) {
        // Among favored, bias toward the least-exercised to spread energy.
        chosen = favored[rng.index(favored.size())];
        for (int probe = 0; probe < 2; ++probe) {
            const std::size_t alt = favored[rng.index(favored.size())];
            if (entries_[alt].selections < entries_[chosen].selections) {
                chosen = alt;
            }
        }
    } else {
        chosen = rng.index(entries_.size());
    }

    ++entries_[chosen].selections;
    return &entries_[chosen];
}

std::vector<std::size_t> Corpus::minimized_indices() const {
    std::vector<std::size_t> picked;
    if (entries_.empty() || global_features_.empty()) {
        return picked;
    }

    std::unordered_set<Feature> covered;
    covered.reserve(global_features_.size());
    std::vector<bool> used(entries_.size(), false);

    // Greedy maximum-coverage: repeatedly take the entry that adds the most
    // currently-uncovered features, until every feature is covered.
    while (covered.size() < global_features_.size()) {
        std::size_t best = entries_.size();
        std::size_t best_gain = 0;
        for (std::size_t i = 0; i < entries_.size(); ++i) {
            if (used[i] || entries_[i].features.empty()) {
                continue;
            }
            std::size_t gain = 0;
            for (const Feature f : entries_[i].features) {
                if (!covered.contains(f)) {
                    ++gain;
                }
            }
            if (gain > best_gain) {
                best_gain = gain;
                best = i;
            }
        }
        if (best == entries_.size() || best_gain == 0) {
            break;  // no remaining entry adds coverage
        }
        used[best] = true;
        picked.push_back(best);
        for (const Feature f : entries_[best].features) {
            covered.insert(f);
        }
    }
    return picked;
}

std::expected<std::size_t, Error>
Corpus::write_minimized(const std::filesystem::path& directory) const {
    std::error_code ec;
    std::filesystem::create_directories(directory, ec);
    if (ec) {
        return std::unexpected(Error::io_error);
    }

    const std::vector<std::size_t> indices = minimized_indices();
    for (const std::size_t i : indices) {
        const std::filesystem::path path = directory / ("min-" + std::to_string(entries_[i].id));
        auto written = write_file(path, entries_[i].data);
        if (!written) {
            return std::unexpected(written.error());
        }
    }
    return indices.size();
}

}  // namespace pounce::fuzz
