/// \file server.cpp
/// \brief Implementation of the JSON-over-stdio bridge server.
///
/// Transport only. See \ref pounce::bridge::Server for the contract.
#include "pounce/bridge/server.hpp"

#include "pounce/bridge/codec.hpp"
#include "pounce/bridge/protocol.hpp"

#include <iostream>
#include <string>
#include <string_view>
#include <utility>

namespace pounce::bridge {

namespace {

/// Build an `error` reply line for a request whose id we know (or 0 if we don't).
[[nodiscard]] std::string error_line(std::uint64_t id, std::string code,
                                     std::string message) {
    return encode_reply(id, Reply::error,
                        ProtocolError{.code = std::move(code),
                                      .message = std::move(message)});
}

} // namespace

std::string Server::dispatch_line(std::string_view line) {
    auto env = parse_envelope(line);
    if (!env) {
        // We could not even read the id, so correlate against 0.
        return error_line(0, "bad_request", env.error());
    }

    const auto it = handlers_.find(env->type);
    if (it == handlers_.end()) {
        return error_line(env->id, "unknown_type",
                          "no handler registered for type '" + env->type + "'");
    }

    try {
        HandlerResult result = it->second(env->payload);
        return encode_envelope(Envelope{.id = env->id,
                                        .type = std::string{reply_type(result.kind)},
                                        .payload = std::move(result.payload)});
    } catch (const json::exception& ex) {
        // A handler failed to read its payload: a schema mismatch, not a crash.
        return error_line(env->id, "bad_payload", ex.what());
    } catch (const std::exception& ex) {
        return error_line(env->id, "handler_error", ex.what());
    }
}

void Server::run(std::istream& in, std::ostream& out) {
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;  // tolerate blank keep-alive lines
        out << dispatch_line(line) << '\n';
        out.flush();  // the agent blocks on a full line per request
    }
}

void Server::run() { run(std::cin, std::cout); }

} // namespace pounce::bridge
