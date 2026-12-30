/// \file engine.cpp
/// \brief Stall detector, libFuzzer output parsing, and the process-driving
///        libFuzzer backend.
///
/// The backend spawns the harness with its stderr captured through a pipe,
/// streams the output line by line into a \ref pounce::fuzz::LibFuzzerBackend::Session,
/// and enforces the wall-clock budget and early stop-on-stall. All OS handles
/// are owned by RAII wrappers; the only raw file descriptors are the ints POSIX
/// hands us, held in \ref UniqueFd.
#include "pounce/fuzz/engine.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <fstream>
#include <ios>
#include <iterator>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

namespace pounce::fuzz {

// ---------------------------------------------------------------------------
// StallDetector
// ---------------------------------------------------------------------------

void StallDetector::observe(std::uint64_t cumulative_features) {
    if (!primed_) {
        last_ = cumulative_features;
        primed_ = true;
        return;
    }
    const std::uint64_t delta =
        cumulative_features > last_ ? cumulative_features - last_ : 0;
    last_ = cumulative_features;

    window_.push_back(delta);
    running_sum_ += delta;
    if (window_.size() > config_.window) {
        running_sum_ -= window_.front();
        window_.pop_front();
    }
}

bool StallDetector::stalled() const noexcept {
    return config_.window != 0
        && window_.size() >= config_.window
        && running_sum_ < config_.min_new_features;
}

void StallDetector::reset() noexcept {
    window_.clear();
    running_sum_ = 0;
    last_ = 0;
    primed_ = false;
}

// ---------------------------------------------------------------------------
// libFuzzer output parsing (pure, I/O-free)
// ---------------------------------------------------------------------------

namespace {

/// Parse the leading run of decimal digits of \p text as an unsigned integer.
/// Stops at the first non-digit; returns 0 if there are none.
[[nodiscard]] std::uint64_t leading_u64(std::string_view text) noexcept {
    std::uint64_t value = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') {
            break;
        }
        value = value * 10 + static_cast<std::uint64_t>(c - '0');
    }
    return value;
}

/// Drop leading spaces and tabs.
[[nodiscard]] std::string_view ltrim(std::string_view text) noexcept {
    std::size_t i = 0;
    while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) {
        ++i;
    }
    return text.substr(i);
}

/// Split \p text on runs of spaces and tabs into tokens.
[[nodiscard]] std::vector<std::string_view> tokenize(std::string_view text) {
    std::vector<std::string_view> tokens;
    std::size_t i = 0;
    while (i < text.size()) {
        while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) {
            ++i;
        }
        const std::size_t start = i;
        while (i < text.size() && text[i] != ' ' && text[i] != '\t') {
            ++i;
        }
        if (i > start) {
            tokens.push_back(text.substr(start, i - start));
        }
    }
    return tokens;
}

/// Whether \p haystack contains \p needle.
[[nodiscard]] bool contains(std::string_view haystack, std::string_view needle) noexcept {
    return haystack.find(needle) != std::string_view::npos;
}

/// Read an entire file into an \ref Input (binary). Empty on failure.
[[nodiscard]] Input read_file_or_empty(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return {};
    }
    const std::vector<char> raw{std::istreambuf_iterator<char>(in),
                                std::istreambuf_iterator<char>()};
    Input bytes;
    bytes.reserve(raw.size());
    for (const char c : raw) {
        bytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
    }
    return bytes;
}

/// Cap on how much sanitizer text to retain per crash (defensive against a
/// runaway report). 64 KiB is far more than any real stack trace.
inline constexpr std::size_t kMaxSummaryBytes = 64 * 1024;

}  // namespace

std::optional<FuzzerStat> parse_stat_line(std::string_view line) {
    const std::string_view trimmed = ltrim(line);
    if (trimmed.size() < 2 || trimmed.front() != '#') {
        return std::nullopt;
    }
    const char after_hash = trimmed[1];
    if (after_hash < '0' || after_hash > '9') {
        return std::nullopt;
    }

    FuzzerStat stat;
    stat.executions = leading_u64(trimmed.substr(1));

    const std::vector<std::string_view> tokens = tokenize(trimmed);
    for (std::size_t i = 0; i + 1 < tokens.size(); ++i) {
        const std::string_view key = tokens[i];
        const std::string_view value = tokens[i + 1];
        if (key == "cov:") {
            stat.coverage = leading_u64(value);
        } else if (key == "ft:") {
            stat.features = leading_u64(value);
        } else if (key == "corp:") {
            stat.corpus_size = leading_u64(value);  // "31/4Kb" -> 31
        } else if (key == "rss:") {
            stat.rss_mb = leading_u64(value);        // "96Mb" -> 96
        }
    }
    return stat;
}

bool is_crash_line(std::string_view line) noexcept {
    return contains(line, "ERROR: AddressSanitizer")
        || contains(line, "ERROR: MemorySanitizer")
        || contains(line, "ERROR: LeakSanitizer")
        || contains(line, "ERROR: libFuzzer")
        || contains(line, "UndefinedBehaviorSanitizer")
        || contains(line, "runtime error:")
        || contains(line, "AddressSanitizer:DEADLYSIGNAL")
        || contains(line, "deadly signal")
        || contains(line, "SUMMARY: ");
}

std::optional<std::filesystem::path> artifact_path_from_line(std::string_view line) {
    constexpr std::string_view kMarker = "Test unit written to ";
    const std::size_t pos = line.find(kMarker);
    if (pos == std::string_view::npos) {
        return std::nullopt;
    }
    std::string_view rest = line.substr(pos + kMarker.size());
    // Trim trailing CR / whitespace that may follow the path.
    while (!rest.empty() && (rest.back() == '\r' || rest.back() == '\n'
                             || rest.back() == ' ' || rest.back() == '\t')) {
        rest.remove_suffix(1);
    }
    if (rest.empty()) {
        return std::nullopt;
    }
    return std::filesystem::path{std::string(rest)};
}

// ---------------------------------------------------------------------------
// LibFuzzerBackend::Session
// ---------------------------------------------------------------------------

void LibFuzzerBackend::Session::feed_line(std::string_view line) {
    if (auto stat = parse_stat_line(line)) {
        latest_ = *stat;
        stall_.observe(stat->features);
    }

    // The "written" notice closes a crash capture: the preceding banner and
    // trace belong to this artifact.
    if (auto path = artifact_path_from_line(line)) {
        crashes_.push_back(PendingCrash{.path = std::move(*path), .summary = summary_});
        summary_.clear();
        capturing_ = false;
        return;
    }

    if (is_crash_line(line)) {
        capturing_ = true;
    }
    if (capturing_ && summary_.size() < kMaxSummaryBytes) {
        summary_.append(line);
        summary_.push_back('\n');
    }
}

// ---------------------------------------------------------------------------
// Process plumbing (RAII)
// ---------------------------------------------------------------------------

namespace {

/// RAII owner of a POSIX file descriptor. Closes on destruction; move-only.
class UniqueFd {
public:
    UniqueFd() noexcept = default;
    explicit UniqueFd(int fd) noexcept : fd_{fd} {}
    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;
    UniqueFd(UniqueFd&& other) noexcept : fd_{other.fd_} { other.fd_ = -1; }
    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) {
            reset();
            fd_ = other.fd_;
            other.fd_ = -1;
        }
        return *this;
    }
    ~UniqueFd() { reset(); }

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }

    void reset() noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

private:
    int fd_ = -1;
};

/// Reap \p pid, stopping it first if it is still running.
/// \return The wait status, suitable for `WIFEXITED` / `WIFSIGNALED`.
[[nodiscard]] int stop_and_reap(::pid_t pid) {
    int status = 0;
    const ::pid_t immediate = ::waitpid(pid, &status, WNOHANG);
    if (immediate == pid) {
        return status;  // already finished
    }

    // Ask politely, then insist.
    ::kill(pid, SIGTERM);
    for (int attempt = 0; attempt < 20; ++attempt) {
        const ::pid_t r = ::waitpid(pid, &status, WNOHANG);
        if (r == pid || r < 0) {
            return status;
        }
        const ::timespec pause{.tv_sec = 0, .tv_nsec = 100L * 1000L * 1000L};  // 100 ms
        ::nanosleep(&pause, nullptr);
    }
    ::kill(pid, SIGKILL);
    ::waitpid(pid, &status, 0);
    return status;
}

/// Translate a wait status into an exit code (`128 + signal` if signalled).
[[nodiscard]] int exit_code_from_status(int status) noexcept {
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return -1;
}

}  // namespace

// ---------------------------------------------------------------------------
// LibFuzzerBackend
// ---------------------------------------------------------------------------

std::expected<std::vector<std::string>, Error>
LibFuzzerBackend::build_argv(const RunConfig& config) const {
    if (config.harness.empty()) {
        return std::unexpected(Error::invalid_argument);
    }

    std::vector<std::string> argv;
    argv.push_back(config.harness.string());

    if (!config.artifact_dir.empty()) {
        std::string prefix = config.artifact_dir.string();
        if (prefix.empty() || prefix.back() != '/') {
            prefix.push_back('/');  // libFuzzer concatenates; the slash makes it a directory
        }
        argv.push_back("-artifact_prefix=" + prefix);
    }
    if (config.max_total_time.count() > 0) {
        argv.push_back("-max_total_time=" + std::to_string(config.max_total_time.count()));
    }
    if (config.max_runs > 0) {
        argv.push_back("-runs=" + std::to_string(config.max_runs));
    }
    for (const auto& dict : config.dictionaries) {
        argv.push_back("-dict=" + dict.string());
    }
    argv.push_back("-print_final_stats=1");
    for (const auto& extra : config.extra_args) {
        argv.push_back(extra);
    }
    if (!config.corpus_dir.empty()) {
        argv.push_back(config.corpus_dir.string());  // positional seed corpus
    }
    return argv;
}

std::expected<RunReport, Error> LibFuzzerBackend::run(const RunConfig& config) {
    // --- validate the harness ------------------------------------------------
    std::error_code ec;
    if (!std::filesystem::exists(config.harness, ec)
        || !std::filesystem::is_regular_file(config.harness, ec)) {
        return std::unexpected(Error::not_executable);
    }
    if (::access(config.harness.c_str(), X_OK) != 0) {
        return std::unexpected(Error::not_executable);
    }

    // --- prepare directories -------------------------------------------------
    if (!config.corpus_dir.empty()) {
        std::filesystem::create_directories(config.corpus_dir, ec);
        if (ec) {
            return std::unexpected(Error::io_error);
        }
    }
    if (!config.artifact_dir.empty()) {
        std::filesystem::create_directories(config.artifact_dir, ec);
        if (ec) {
            return std::unexpected(Error::io_error);
        }
    }

    auto argv = build_argv(config);
    if (!argv) {
        return std::unexpected(argv.error());
    }

    // --- spawn with stderr+stdout captured -----------------------------------
    std::array<int, 2> pipe_fds{-1, -1};
    if (::pipe(pipe_fds.data()) != 0) {
        return std::unexpected(Error::spawn_failed);
    }
    UniqueFd read_end{pipe_fds[0]};
    UniqueFd write_end{pipe_fds[1]};

    const ::pid_t pid = ::fork();
    if (pid < 0) {
        return std::unexpected(Error::spawn_failed);
    }

    if (pid == 0) {
        // Child: redirect both standard streams to the pipe, then exec. libFuzzer
        // prints statistics and sanitizer reports to stderr.
        ::dup2(write_end.get(), STDOUT_FILENO);
        ::dup2(write_end.get(), STDERR_FILENO);
        read_end.reset();
        write_end.reset();

        std::vector<char*> c_argv;
        c_argv.reserve(argv->size() + 1);
        for (auto& arg : *argv) {
            c_argv.push_back(const_cast<char*>(arg.c_str()));  // execv wants char* const[]
        }
        c_argv.push_back(nullptr);
        ::execv((*argv)[0].c_str(), c_argv.data());
        ::_exit(127);  // exec failed
    }

    // Parent.
    write_end.reset();  // we only read

    const auto start = std::chrono::steady_clock::now();
    const bool has_deadline = config.max_total_time.count() > 0;
    // Grant a grace period so libFuzzer's own -max_total_time fires first and
    // prints final stats before our hard wall-clock cut-off.
    const auto deadline = start + config.max_total_time + std::chrono::seconds{10};

    Session session{config.stall};
    RunReport report;
    std::string buffer;
    std::array<char, 4096> chunk{};
    bool timed_out = false;

    for (;;) {
        if (has_deadline && std::chrono::steady_clock::now() >= deadline) {
            timed_out = true;
            break;
        }

        int timeout_ms = 250;  // slice so stall/deadline are re-checked promptly
        if (has_deadline) {
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                                       deadline - std::chrono::steady_clock::now())
                                       .count();
            if (remaining <= 0) {
                timed_out = true;
                break;
            }
            timeout_ms = static_cast<int>(std::min<long long>(remaining, 250));
        }

        ::pollfd pfd{.fd = read_end.get(), .events = POLLIN, .revents = 0};
        const int pr = ::poll(&pfd, 1, timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;  // unexpected poll failure
        }
        if (pr == 0) {
            if (config.stop_on_stall && session.stalled()) {
                break;
            }
            continue;
        }

        if ((pfd.revents & POLLIN) != 0) {
            const ::ssize_t n = ::read(read_end.get(), chunk.data(), chunk.size());
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (n == 0) {
                break;  // EOF: child closed its output
            }
            buffer.append(chunk.data(), static_cast<std::size_t>(n));
            for (std::size_t nl; (nl = buffer.find('\n')) != std::string::npos;) {
                session.feed_line(std::string_view{buffer}.substr(0, nl));
                buffer.erase(0, nl + 1);
            }
            if (config.stop_on_stall && session.stalled()) {
                break;
            }
            continue;
        }
        if ((pfd.revents & (POLLHUP | POLLERR)) != 0) {
            break;
        }
    }

    if (!buffer.empty()) {
        session.feed_line(buffer);  // trailing partial line
    }

    const int status = stop_and_reap(pid);
    report.exit_code = exit_code_from_status(status);
    report.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start);
    report.timed_out = timed_out;
    report.stalled = session.stalled();

    const FuzzerStat& last = session.latest();
    report.executions = last.executions;
    report.coverage = last.coverage;
    report.features = last.features;
    report.corpus_size = last.corpus_size;

    for (const auto& pending : session.crashes()) {
        report.crashes.push_back(CrashArtifact{
            .input = read_file_or_empty(pending.path),
            .path = pending.path,
            .summary = pending.summary,
        });
    }

    return report;
}

std::unique_ptr<FuzzEngine> make_libfuzzer_backend() {
    return std::make_unique<LibFuzzerBackend>();
}

}  // namespace pounce::fuzz
