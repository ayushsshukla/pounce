/// \file protocol.hpp
/// \brief The JSON-over-stdio contract between the Python agent and the C++ core.
///
/// The seam is deliberately dumb: the agent proposes a harness as text, the core
/// compiles and runs it and reports back. Neither side needs the other's
/// language. Freeze this first (WS-F); every other workstream builds against it.
#pragma once

#include <string>
#include <vector>
#include <cstdint>

namespace pounce::bridge {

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

} // namespace pounce::bridge
