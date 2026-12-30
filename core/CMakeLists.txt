# Pounce core — C++23 engine. Generated/managed with lilim (CMake + Conan/vcpkg).
#   lilim regenerates deps and docs config; keep lilim's conventions.
cmake_minimum_required(VERSION 3.28)

project(pounce_core
    VERSION 0.0.1
    DESCRIPTION "Pounce engine: fuzzing, symbolic handoff, surface analysis, triage"
    LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# --- library: the engine -----------------------------------------------------
add_library(pounce_core)
target_include_directories(pounce_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_sources(pounce_core PRIVATE
    # src/fuzz/engine.cpp
    # src/symbolic/handoff.cpp
    # src/surface/entrypoints.cpp
    # src/triage/minimize.cpp
    # src/bridge/server.cpp
)

# Sanitizers are opt-in for building instrumented harnesses, not the engine.
option(POUNCE_HARNESS_ASAN "Build harnesses with AddressSanitizer" ON)

# --- app: the CLI ------------------------------------------------------------
add_executable(pounce core/apps/pounce_cli.cpp)
target_link_libraries(pounce PRIVATE pounce_core)

# Docs: Doxygen (lilim wires this; `lilim docs` or the generated docs target).
