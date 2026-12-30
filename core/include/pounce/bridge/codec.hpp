/// \file codec.hpp
/// \brief nlohmann/json (de)serialization for the bridge schema.
///
/// This is the only place the bridge depends on a JSON library, keeping
/// \ref protocol.hpp a pure, dependency-free schema. It provides:
///   - the \ref Envelope wire frame `{ id, type, payload }`,
///   - ADL `to_json` / `from_json` for every payload struct,
///   - base64 for the binary `Crash::input`, since JSON has no byte type,
///   - small helpers to \ref encode_reply a typed reply into one wire line and to
///     \ref parse_envelope a wire line back into an \ref Envelope.
///
/// nlohmann/json is header-only; add it via Conan (`nlohmann_json/3.*`) or vcpkg
/// (`nlohmann-json`) and link it to `pounce_core` — see the bridge README.
#pragma once

#include "pounce/bridge/protocol.hpp"

#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

namespace pounce::bridge {

using json = nlohmann::json;

// ---------------------------------------------------------------------------
// base64 — Crash::input is raw bytes; JSON carries it as a base64 string.
// ---------------------------------------------------------------------------
namespace detail {

inline constexpr std::string_view kB64Alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode bytes to a standard-alphabet base64 string (with `=` padding).
[[nodiscard]] inline std::string b64_encode(std::span<const std::uint8_t> in) {
    std::string out;
    out.reserve((in.size() + 2) / 3 * 4);
    std::size_t i = 0;
    for (; i + 3 <= in.size(); i += 3) {
        const std::uint32_t n =
            (std::uint32_t{in[i]} << 16) | (std::uint32_t{in[i + 1]} << 8) | in[i + 2];
        out.push_back(kB64Alphabet[(n >> 18) & 0x3F]);
        out.push_back(kB64Alphabet[(n >> 12) & 0x3F]);
        out.push_back(kB64Alphabet[(n >> 6) & 0x3F]);
        out.push_back(kB64Alphabet[n & 0x3F]);
    }
    if (const std::size_t rem = in.size() - i; rem == 1) {
        const std::uint32_t n = std::uint32_t{in[i]} << 16;
        out.push_back(kB64Alphabet[(n >> 18) & 0x3F]);
        out.push_back(kB64Alphabet[(n >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        const std::uint32_t n = (std::uint32_t{in[i]} << 16) | (std::uint32_t{in[i + 1]} << 8);
        out.push_back(kB64Alphabet[(n >> 18) & 0x3F]);
        out.push_back(kB64Alphabet[(n >> 12) & 0x3F]);
        out.push_back(kB64Alphabet[(n >> 6) & 0x3F]);
        out.push_back('=');
    }
    return out;
}

/// Decode a base64 string back to bytes. Returns \c std::nullopt on any invalid
/// character or malformed padding.
[[nodiscard]] inline std::optional<std::vector<std::uint8_t>>
b64_decode(std::string_view in) {
    const auto value = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<std::uint8_t> out;
    std::uint32_t buf = 0;
    int bits = 0;
    for (const char c : in) {
        if (c == '=' || c == '\n' || c == '\r') break;
        const int v = value(c);
        if (v < 0) return std::nullopt;
        buf = (buf << 6) | static_cast<std::uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<std::uint8_t>((buf >> bits) & 0xFF));
        }
    }
    return out;
}

} // namespace detail

// ---------------------------------------------------------------------------
// ADL serializers for the schema types
// ---------------------------------------------------------------------------

// -- request payloads --
inline void to_json(json& j, const AnalyzeSurface& p) { j = json{{"target", p.target}}; }
inline void from_json(const json& j, AnalyzeSurface& p) { j.at("target").get_to(p.target); }

inline void to_json(json& j, const ProposeHarness& p) {
    j = json{{"name", p.name}, {"source", p.source}, {"entry_point", p.entry_point}};
}
inline void from_json(const json& j, ProposeHarness& p) {
    j.at("source").get_to(p.source);
    p.name = j.value("name", std::string{});
    p.entry_point = j.value("entry_point", std::string{});
}

inline void to_json(json& j, const RunFuzzer& p) {
    j = json{{"harness", p.harness},
             {"budget_seconds", p.budget_seconds},
             {"max_execs", p.max_execs}};
}
inline void from_json(const json& j, RunFuzzer& p) {
    j.at("harness").get_to(p.harness);
    j.at("budget_seconds").get_to(p.budget_seconds);
    p.max_execs = j.value("max_execs", std::uint64_t{0});
}

// -- shared / reply payloads --
inline void to_json(json& j, const EntryPoint& p) {
    j = json{{"symbol", p.symbol}, {"file", p.file}, {"line", p.line},
             {"score", p.score},   {"reason", p.reason}, {"covered", p.covered}};
}
inline void from_json(const json& j, EntryPoint& p) {
    j.at("symbol").get_to(p.symbol);
    p.file = j.value("file", std::string{});
    p.line = j.value("line", std::uint32_t{0});
    p.score = j.value("score", 0.0);
    p.reason = j.value("reason", std::string{});
    p.covered = j.value("covered", false);
}

inline void to_json(json& j, const Surface& p) { j = json{{"entry_points", p.entry_points}}; }
inline void from_json(const json& j, Surface& p) { j.at("entry_points").get_to(p.entry_points); }

inline void to_json(json& j, const Diagnostic& p) {
    j = json{{"severity", p.severity}, {"file", p.file}, {"line", p.line},
             {"column", p.column}, {"message", p.message}};
}
inline void from_json(const json& j, Diagnostic& p) {
    p.severity = j.value("severity", std::string{});
    p.file = j.value("file", std::string{});
    p.line = j.value("line", std::uint32_t{0});
    p.column = j.value("column", std::uint32_t{0});
    p.message = j.value("message", std::string{});
}

inline void to_json(json& j, const BuildResult& p) {
    j = json{{"ok", p.ok}, {"harness", p.harness},
             {"artifact", p.artifact}, {"diagnostics", p.diagnostics}};
}
inline void from_json(const json& j, BuildResult& p) {
    j.at("ok").get_to(p.ok);
    p.harness = j.value("harness", std::string{});
    p.artifact = j.value("artifact", std::string{});
    p.diagnostics = j.value("diagnostics", std::vector<Diagnostic>{});
}

inline void to_json(json& j, const Coverage& p) {
    j = json{{"edges", p.edges}, {"features", p.features}, {"corpus_size", p.corpus_size}};
}
inline void from_json(const json& j, Coverage& p) {
    p.edges = j.value("edges", std::uint64_t{0});
    p.features = j.value("features", std::uint64_t{0});
    p.corpus_size = j.value("corpus_size", std::uint64_t{0});
}

inline void to_json(json& j, const RunResult& p) {
    j = json{{"coverage", p.coverage}, {"stalled", p.stalled},
             {"executions", p.executions}, {"stall_reason", p.stall_reason}};
}
inline void from_json(const json& j, RunResult& p) {
    p.coverage = j.value("coverage", Coverage{});
    j.at("stalled").get_to(p.stalled);
    p.executions = j.value("executions", std::uint64_t{0});
    p.stall_reason = j.value("stall_reason", std::string{});
}

inline void to_json(json& j, const Crash& p) {
    j = json{{"harness", p.harness},
             {"input_b64", detail::b64_encode(p.input)},
             {"sanitizer", p.sanitizer},
             {"trace", p.trace},
             {"cwe", p.cwe}};
}
inline void from_json(const json& j, Crash& p) {
    p.harness = j.value("harness", std::string{});
    if (auto bytes = detail::b64_decode(j.value("input_b64", std::string{}))) {
        p.input = std::move(*bytes);
    } else {
        // Keep it a json exception so the server classifies it as "bad_payload".
        throw json::type_error::create(302, "Crash.input_b64 is not valid base64", &j);
    }
    p.sanitizer = j.value("sanitizer", std::string{});
    p.trace = j.value("trace", std::string{});
    p.cwe = j.value("cwe", std::string{});
}

inline void to_json(json& j, const Minimize& p) { j = json{{"crash", p.crash}}; }
inline void from_json(const json& j, Minimize& p) { j.at("crash").get_to(p.crash); }

inline void to_json(json& j, const ProtocolError& p) {
    j = json{{"code", p.code}, {"message", p.message}};
}
inline void from_json(const json& j, ProtocolError& p) {
    p.code = j.value("code", std::string{});
    p.message = j.value("message", std::string{});
}

// ---------------------------------------------------------------------------
// Envelope — the wire frame
// ---------------------------------------------------------------------------

/// One framed message as it appears on the wire.
/// \c payload is carried untyped so the transport need not know every schema;
/// handlers deserialize it to the concrete payload for their \c type.
struct Envelope {
    std::uint64_t id = 0;     ///< correlation id (reply echoes the request's)
    std::string   type;       ///< discriminator (see \ref request_type / \ref reply_type)
    json          payload;    ///< the typed body, as JSON
};

inline void to_json(json& j, const Envelope& e) {
    j = json{{"id", e.id}, {"type", e.type}, {"payload", e.payload}};
}
inline void from_json(const json& j, Envelope& e) {
    j.at("id").get_to(e.id);
    j.at("type").get_to(e.type);
    e.payload = j.value("payload", json::object());
}

// ---------------------------------------------------------------------------
// Line helpers
// ---------------------------------------------------------------------------

/// Serialize an \ref Envelope to one wire line (compact JSON, no trailing newline).
[[nodiscard]] inline std::string encode_envelope(const Envelope& e) {
    return json(e).dump();
}

/// Build a reply envelope from a typed reply body and the request's \c id.
template <class Body>
[[nodiscard]] std::string
encode_reply(std::uint64_t id, Reply type, const Body& body) {
    return encode_envelope(Envelope{.id = id,
                                    .type = std::string{reply_type(type)},
                                    .payload = json(body)});
}

/// Parse one wire line into an \ref Envelope, or a human-readable error string.
[[nodiscard]] inline std::expected<Envelope, std::string>
parse_envelope(std::string_view line) {
    json parsed = json::parse(line, nullptr, /*allow_exceptions=*/false);
    if (parsed.is_discarded()) return std::unexpected("malformed JSON");
    try {
        return parsed.get<Envelope>();
    } catch (const json::exception& ex) {
        return std::unexpected(std::string{"bad envelope: "} + ex.what());
    }
}

} // namespace pounce::bridge
