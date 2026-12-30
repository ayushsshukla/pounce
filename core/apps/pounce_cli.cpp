/// \file pounce_cli.cpp
/// \brief Entry point for the Pounce core engine (AI-free).
///
/// Serves the JSON/stdio bridge so the Python agent can drive surface analysis,
/// harness builds, fuzzing and triage. The engine runs standalone too.
#include <print>

int main(int argc, char** argv) {
    std::println("pounce core 0.0.1 — scaffold");
    // WS-F: start the bridge server (pounce::bridge) and dispatch requests.
    (void)argc; (void)argv;
    return 0;
}
