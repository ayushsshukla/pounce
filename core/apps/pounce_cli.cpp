/// \file pounce_cli.cpp
/// \brief Entry point for the Pounce core engine (AI-free).
///
/// Hosts the JSON/stdio bridge and registers the handlers that wire the modules
/// together, so the Python agent can drive a real pipeline:
///   propose_harness -> compile a libFuzzer harness (clang -fsanitize=fuzzer,address)
///   run_fuzzer      -> fuzz it; on a crash, classify it through triage
///   minimize        -> ddmin the crashing input by re-running the harness
///   analyze_surface -> handled in the agent layer (SurfaceScout); reported as such
#include "pounce/bridge/codec.hpp"
#include "pounce/bridge/protocol.hpp"
#include "pounce/bridge/server.hpp"
#include "pounce/fuzz/engine.hpp"
#include "pounce/triage/classify.hpp"
#include "pounce/triage/minimize.hpp"

#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;
using namespace pounce::bridge;

namespace {

/// Result of running a child process.
struct ProcResult {
    int         code = -1;       ///< exit code (meaningful when !signaled)
    bool        signaled = false;///< killed by a signal (e.g. a sanitizer abort)
    std::string output;          ///< combined stdout + stderr
};

/// Run \p argv to completion, capturing output. A small, blocking fork/exec.
[[nodiscard]] ProcResult run_proc(const std::vector<std::string>& argv) {
    std::array<int, 2> pipefd{};
    if (::pipe(pipefd.data()) != 0) return {};
    const ::pid_t pid = ::fork();
    if (pid < 0) return {};
    if (pid == 0) {
        ::dup2(pipefd[1], STDOUT_FILENO);
        ::dup2(pipefd[1], STDERR_FILENO);
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        std::vector<char*> c;
        c.reserve(argv.size() + 1);
        for (const auto& a : argv) c.push_back(const_cast<char*>(a.c_str()));
        c.push_back(nullptr);
        ::execvp(c[0], c.data());
        ::_exit(127);
    }
    ::close(pipefd[1]);
    ProcResult r;
    std::array<char, 4096> buf{};
    for (ssize_t n; (n = ::read(pipefd[0], buf.data(), buf.size())) > 0;) {
        r.output.append(buf.data(), static_cast<std::size_t>(n));
    }
    ::close(pipefd[0]);
    int status = 0;
    ::waitpid(pid, &status, 0);
    r.signaled = WIFSIGNALED(status);
    r.code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    return r;
}

/// A unique scratch path under the system temp directory.
[[nodiscard]] fs::path scratch(std::string_view stem) {
    static int counter = 0;
    return fs::temp_directory_path() /
           (std::string{"pounce_"} + std::to_string(::getpid()) + "_" +
            std::to_string(counter++) + std::string{stem});
}

[[nodiscard]] fs::path write_bytes(std::span<const std::byte> bytes) {
    const fs::path p = scratch(".input");
    std::ofstream out(p, std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
    return p;
}

/// Does \p harness crash on \p input? (A libFuzzer harness run on a single file
/// executes the target once; a clean run exits 0, a finding aborts or exits non-zero.)
[[nodiscard]] bool harness_crashes(const std::string& harness,
                                   std::span<const std::byte> input) {
    const fs::path f = write_bytes(input);
    const ProcResult r = run_proc({harness, f.string()});
    std::error_code ec;
    fs::remove(f, ec);
    return r.signaled || r.code != 0;
}

[[nodiscard]] std::string detect_sanitizer(std::string_view report) {
    if (report.find("AddressSanitizer") != std::string_view::npos) return "asan";
    if (report.find("MemorySanitizer") != std::string_view::npos) return "msan";
    if (report.find("UndefinedBehaviorSanitizer") != std::string_view::npos ||
        report.find("runtime error") != std::string_view::npos)
        return "ubsan";
    return "asan";
}

[[nodiscard]] std::string cwe_of(std::string_view report) {
    const auto c = pounce::triage::classify(report);
    return c ? std::string{c->cwe} : std::string{"CWE-unknown"};
}

// --- handlers --------------------------------------------------------------

HandlerResult on_propose_harness(const json& payload) {
    const auto req = payload.get<ProposeHarness>();
    const fs::path src = scratch(".cc");
    const fs::path out = scratch(".harness");
    { std::ofstream f(src); f << req.source; }

    const ProcResult r = run_proc({"clang++", "-std=c++17", "-O1", "-g",
                                   "-fsanitize=fuzzer,address",
                                   src.string(), "-o", out.string()});
    BuildResult br;
    br.harness = req.name;
    if (r.code == 0 && !r.signaled) {
        br.ok = true;
        br.artifact = out.string();
    } else {
        br.ok = false;
        br.diagnostics.push_back(Diagnostic{.severity = "error", .file = {},
                                            .line = 0, .column = 0,
                                            .message = r.output});
    }
    std::error_code ec;
    fs::remove(src, ec);
    return reply_of(Reply::build_result, br);
}

HandlerResult on_run_fuzzer(const json& payload) {
    const auto req = payload.get<RunFuzzer>();
    pounce::fuzz::RunConfig cfg;
    cfg.harness = req.harness;
    cfg.max_total_time = std::chrono::seconds{req.budget_seconds};
    cfg.max_runs = req.max_execs;
    cfg.artifact_dir = fs::temp_directory_path();

    const auto backend = pounce::fuzz::make_libfuzzer_backend();
    const auto report = backend->run(cfg);
    if (!report) {
        return reply_of(Reply::error,
                        ProtocolError{.code = "run_failed",
                                      .message = std::string{pounce::fuzz::to_string(report.error())}});
    }

    if (!report->crashes.empty()) {
        const auto& first = report->crashes.front();
        Crash crash;
        crash.harness = req.harness;
        crash.input.reserve(first.input.size());
        for (const std::byte b : first.input)
            crash.input.push_back(static_cast<std::uint8_t>(b));
        crash.sanitizer = detect_sanitizer(first.summary);
        crash.trace = first.summary;
        crash.cwe = cwe_of(first.summary);
        return reply_of(Reply::crash, crash);
    }

    RunResult rr;
    rr.coverage = Coverage{.edges = report->coverage,
                           .features = report->features,
                           .corpus_size = report->corpus_size};
    rr.stalled = report->stalled;
    rr.executions = report->executions;
    rr.stall_reason = report->stalled ? "coverage plateau" : "";
    return reply_of(Reply::run_result, rr);
}

HandlerResult on_minimize(const json& payload) {
    const auto req = payload.get<Minimize>();
    const std::string harness = req.crash.harness;

    std::vector<std::byte> input;
    input.reserve(req.crash.input.size());
    for (const std::uint8_t b : req.crash.input)
        input.push_back(static_cast<std::byte>(b));

    const std::vector<std::byte> smaller = pounce::triage::ddmin(
        std::span<const std::byte>{input},
        [&](std::span<const std::byte> cand) { return harness_crashes(harness, cand); });

    Crash out = req.crash;
    out.input.clear();
    out.input.reserve(smaller.size());
    for (const std::byte b : smaller) out.input.push_back(static_cast<std::uint8_t>(b));
    return reply_of(Reply::crash, out);
}

HandlerResult on_analyze_surface(const json&) {
    return reply_of(Reply::error,
                    ProtocolError{.code = "handled_in_agent",
                                  .message = "surface ranking runs in the agent layer "
                                             "(SurfaceScout); the core only fuzzes and triages"});
}

}  // namespace

int main() {
    Server server;
    server.register_handler(Request::propose_harness, on_propose_harness);
    server.register_handler(Request::run_fuzzer, on_run_fuzzer);
    server.register_handler(Request::minimize, on_minimize);
    server.register_handler(Request::analyze_surface, on_analyze_surface);
    server.run();  // reads stdin, writes stdout, until EOF
    return 0;
}
