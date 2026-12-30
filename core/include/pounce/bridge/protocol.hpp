/// \file protocol.hpp
/// \brief The JSON-over-stdio contract between the Python agent and the C++ core.
///
/// The seam is deliberately dumb: the agent proposes a harness as text, the core
/// compiles and runs it and reports back. Neither side needs the other's
/// language. Freeze this first (WS-F); every other workstream builds against it.
///
/// This header is the *schema* and carries no JSON dependency — it is plain data
/// plus the request/reply vocabulary. Wire serialization (nlohmann/json) lives in
/// \ref codec.hpp, and the transport loop in \ref server.hpp, so the schema can be
/// included by any workstream without pulling in a JSON library.
///
/// \par Wire framing
/// One JSON object per line (`\n`-delimited), each an \ref Envelope
/// `{ "id", "type", "payload" }`. \c id correlates a reply with its request;
/// \c type is the discriminator (see \ref request_type / \ref reply_type);
/// \c payload is one of the typed bodies below.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pounce::bridge {

// ---------------------------------------------------------------------------
// Message vocabulary
// ---------------------------------------------------------------------------

/// Messages the agent sends to the core.
enum class Request : std::uint8_t {
    analyze_surface,   ///< rank untrusted-input entry points in a target
    propose_harness,   ///< submit a harness (C/C++ source) to compile + run
    run_fuzzer,        ///< fuzz an already-built harness for a time budget
    minimize,          ///< reduce a crashing input (ddmin)
};

/// Messages the core sends back to the agent.
enum class Reply : std::uint8_t {
    surface,           ///< the ranked entry points
    build_result,      ///< compiled, or compiler diagnostics to fix (ReAct)
    run_result,        ///< coverage reached, whether it stalled
    crash,             ///< a proof-of-vulnerability: input + sanitizer trace
    error,             ///< protocol-level failure (bad type, malformed payload)
};

/// \name Discriminator strings
/// The exact `type` tokens that travel on the wire. Kept here so both the codec
/// and any hand-written client agree on one spelling.
/// \{
[[nodiscard]] constexpr std::string_view request_type(Request r) noexcept {
    switch (r) {
        case Request::analyze_surface: return "analyze_surface";
        case Request::propose_harness: return "propose_harness";
        case Request::run_fuzzer:      return "run_fuzzer";
        case Request::minimize:        return "minimize";
    }
    return "";
}

[[nodiscard]] constexpr std::string_view reply_type(Reply r) noexcept {
    switch (r) {
        case Reply::surface:      return "surface";
        case Reply::build_result: return "build_result";
        case Reply::run_result:   return "run_result";
        case Reply::crash:        return "crash";
        case Reply::error:        return "error";
    }
    return "";
}

[[nodiscard]] constexpr std::optional<Request>
request_from(std::string_view s) noexcept {
    if (s == "analyze_surface") return Request::analyze_surface;
    if (s == "propose_harness") return Request::propose_harness;
    if (s == "run_fuzzer")      return Request::run_fuzzer;
    if (s == "minimize")        return Request::minimize;
    return std::nullopt;
}

[[nodiscard]] constexpr std::optional<Reply>
reply_from(std::string_view s) noexcept {
    if (s == "surface")      return Reply::surface;
    if (s == "build_result") return Reply::build_result;
    if (s == "run_result")   return Reply::run_result;
    if (s == "crash")        return Reply::crash;
    if (s == "error")        return Reply::error;
    return std::nullopt;
}
/// \}

// ---------------------------------------------------------------------------
// Request payloads (agent -> core)
// ---------------------------------------------------------------------------

/// Payload of a \ref Request::analyze_surface request.
/// Ask the core to rank the untrusted-input entry points of a target.
struct AnalyzeSurface {
    std::string target;   ///< target identifier: a source tree or built artifact path
};

/// Payload of a \ref Request::propose_harness request.
/// The agent proposes a harness as source text; the core compiles (and may run) it.
struct ProposeHarness {
    std::string name;          ///< stable id for this harness (e.g. "ssl_read_fuzzer")
    std::string source;        ///< the full C/C++ harness source to compile
    std::string entry_point;   ///< optional: the target symbol this harness exercises
};

/// Payload of a \ref Request::run_fuzzer request.
/// Fuzz an already-built harness for a bounded budget.
struct RunFuzzer {
    std::string   harness;         ///< name of a harness from a prior successful build
    std::uint32_t budget_seconds;  ///< wall-clock fuzzing budget
    std::uint64_t max_execs;       ///< optional hard cap on executions (0 = unbounded)
};

// `Minimize` is defined after `Crash` below, since it carries one.

// ---------------------------------------------------------------------------
// Reply payloads (core -> agent)
// ---------------------------------------------------------------------------

/// One ranked attack-surface entry point.
struct EntryPoint {
    std::string   symbol;   ///< function or symbol name
    std::string   file;     ///< defining source file
    std::uint32_t line;     ///< line of the definition
    double        score;    ///< rank in [0,1]; higher = more promising to fuzz
    std::string   reason;   ///< why it ranked here (e.g. "parses untrusted length")
    bool          covered;  ///< already reached by an existing fuzzer?
};

/// Payload of a \ref Reply::surface reply: the ranked entry points.
struct Surface {
    std::vector<EntryPoint> entry_points;  ///< ordered best-first by \c score
};

/// A single compiler diagnostic, so the ReAct loop can read and fix it.
struct Diagnostic {
    std::string   severity;  ///< "error" | "warning" | "note"
    std::string   file;      ///< file the diagnostic points at
    std::uint32_t line;      ///< line number (0 if unknown)
    std::uint32_t column;    ///< column number (0 if unknown)
    std::string   message;   ///< the diagnostic text
};

/// Payload of a \ref Reply::build_result reply.
/// Either the harness built (\c ok, with an \c artifact), or it did not and
/// \c diagnostics carries what to fix.
struct BuildResult {
    bool                    ok;           ///< did the harness compile and link?
    std::string             harness;      ///< which harness this result is for
    std::string             artifact;     ///< path to the built harness (when \c ok)
    std::vector<Diagnostic> diagnostics;  ///< compiler diagnostics (when not \c ok)
};

/// Coverage reached by a fuzzing run, for the stuck-detection heuristic.
struct Coverage {
    std::uint64_t edges;        ///< distinct edges covered
    std::uint64_t features;     ///< distinct features (edge + hit-count buckets)
    std::uint64_t corpus_size;  ///< inputs retained in the corpus
};

/// Payload of a \ref Reply::run_result reply.
/// Reports progress and — crucially for the handoff — whether the fuzzer stalled.
struct RunResult {
    Coverage      coverage;      ///< coverage reached this run
    bool          stalled;       ///< no new coverage within the budget (hand off to symbolic)
    std::uint64_t executions;    ///< total test cases executed
    std::string   stall_reason;  ///< optional note on where it stalled (e.g. a branch)
};

/// A single proof-of-vulnerability handed off for triage and reporting.
/// \note No exploit content ever lives here — see SCOPE.md.
struct Crash {
    std::string          harness;       ///< which harness produced it
    std::vector<std::uint8_t> input;    ///< the minimized crashing input
    std::string          sanitizer;     ///< "asan" | "ubsan" | "msan"
    std::string          trace;         ///< the sanitizer stack trace
    std::string          cwe;           ///< triage classification, e.g. "CWE-416"
};

/// Payload of a \ref Request::minimize request.
/// Asks the core to shrink a crashing input (ddmin) while it still crashes.
struct Minimize {
    Crash crash;   ///< the crash whose \c input should be reduced
};

/// Payload of a \ref Reply::error reply: an out-of-band protocol failure.
/// Semantic results use the four replies above; this covers transport faults
/// (unknown request type, malformed payload, no handler registered).
struct ProtocolError {
    std::string code;     ///< short machine token, e.g. "unknown_type"
    std::string message;  ///< human-readable detail
};

} // namespace pounce::bridge
