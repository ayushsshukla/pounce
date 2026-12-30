/// \file server.hpp
/// \brief A JSON-over-stdio dispatch server for the bridge.
///
/// The transport is kept strictly separate from business logic: the \ref Server
/// only frames messages and routes them by \c type to handlers that the
/// workstreams (fuzz, symbolic, surface, triage) register. The server knows
/// nothing about what a handler does.
///
/// \par Loop
/// \ref Server::run reads line-delimited JSON requests from an input stream,
/// parses each into an \ref Envelope, looks up the handler for its \c type, and
/// writes the handler's reply (one JSON line) to an output stream, flushing after
/// each. Malformed input and unknown types produce a \ref Reply::error reply and
/// never abort the loop; end-of-input stops it cleanly.
#pragma once

#include "pounce/bridge/codec.hpp"
#include "pounce/bridge/protocol.hpp"

#include <functional>
#include <iosfwd>
#include <string>
#include <string_view>
#include <unordered_map>

namespace pounce::bridge {

/// A typed reply a handler returns: the reply \c kind plus its JSON payload.
/// Build it from a payload struct with \ref reply_of for type safety.
struct HandlerResult {
    Reply kind = Reply::error;  ///< which reply this is
    json  payload;              ///< the serialized reply body
};

/// Wrap a typed reply body into a \ref HandlerResult (deduces the payload type).
template <class Body>
[[nodiscard]] HandlerResult reply_of(Reply kind, const Body& body) {
    return HandlerResult{.kind = kind, .payload = json(body)};
}

/// A registered handler: receives the request's raw JSON payload, returns a reply.
/// Business logic lives entirely inside these; the server supplies only framing.
using Handler = std::function<HandlerResult(const json& payload)>;

/// Routes line-delimited JSON requests to registered handlers.
///
/// \note Not thread-safe: register all handlers before calling \ref run, and run
/// the loop on one thread. A handler may itself fan out to worker threads.
class Server {
  public:
    Server() = default;

    /// Register \c handler for request \c type. A later registration for the same
    /// type replaces the earlier one.
    void register_handler(std::string_view type, Handler handler) {
        handlers_.insert_or_assign(std::string{type}, std::move(handler));
    }

    /// Convenience overload taking a \ref Request enum.
    void register_handler(Request type, Handler handler) {
        register_handler(request_type(type), std::move(handler));
    }

    /// Is a handler registered for \c type?
    [[nodiscard]] bool has_handler(std::string_view type) const {
        return handlers_.contains(std::string{type});
    }

    /// Run the read/dispatch/write loop until \c in reaches end-of-input.
    /// \param in  line-delimited JSON requests (defaults to \c std::cin).
    /// \param out line-delimited JSON replies (defaults to \c std::cout).
    void run(std::istream& in, std::ostream& out);

    /// Run against the process's standard streams.
    void run();

    /// Handle one already-parsed request line and return the reply line to write.
    /// Exposed for testing the dispatch path without streams.
    [[nodiscard]] std::string dispatch_line(std::string_view line);

  private:
    std::unordered_map<std::string, Handler> handlers_;
};

} // namespace pounce::bridge
