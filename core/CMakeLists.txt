# Pounce core — C++23 engine. Deps via Conan/vcpkg (see conanfile.txt).
# Build:  cmake -S core -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build
cmake_minimum_required(VERSION 3.28)

project(pounce_core
    VERSION 0.0.1
    DESCRIPTION "Pounce engine: fuzzing, symbolic handoff, surface analysis, triage"
    LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# --- dependencies -----------------------------------------------------------
find_package(nlohmann_json 3.11 REQUIRED)   # bridge codec (public header)

# --- library: the engine ----------------------------------------------------
add_library(pounce_core)
target_include_directories(pounce_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_sources(pounce_core PRIVATE
    src/fuzz/mutators.cpp
    src/fuzz/corpus.cpp
    src/fuzz/engine.cpp
    src/symbolic/cbmc_driver.cpp
    src/symbolic/handoff.cpp
    src/triage/minimize.cpp
    src/triage/dedup.cpp
    src/triage/classify.cpp
    src/bridge/server.cpp
)
# PUBLIC: codec.hpp (a public header) includes <nlohmann/json.hpp>.
target_link_libraries(pounce_core PUBLIC nlohmann_json::nlohmann_json)

# Sanitizers are opt-in for building instrumented harnesses, not the engine.
option(POUNCE_HARNESS_ASAN "Build harnesses with AddressSanitizer" ON)

# --- app: the CLI (hosts the stdio bridge server) ---------------------------
add_executable(pounce apps/pounce_cli.cpp)
target_link_libraries(pounce PRIVATE pounce_core)

# Docs: Doxygen (lilim wires this; `lilim docs` or the generated docs target).
