/// \file cbmc_driver.cpp
/// \brief Implementation of the CBMC driver.
#include "pounce/symbolic/cbmc_driver.hpp"

#include <array>
#include <charconv>
#include <csignal>
#include <cstdio>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <thread>

namespace pounce::symbolic {

CbmcDriver::CbmcDriver(std::string cbmc, CommandRunner runner)
    : cbmc_(std::move(cbmc)), runner_(std::move(runner)) {}

std::vector<std::string> CbmcDriver::build_argv(const CheckRequest& req) const {
    std::vector<std::string> argv{
        cbmc_,
        req.harness_path,
        "--function", req.entry,
        "--unwind", std::to_string(req.unwind),
        "--trace",            // emit a counterexample we can mine for a witness
        "--bounds-check",     // the memory-safety properties we care about
        "--pointer-check",
        "--signed-overflow-check",
    };
    if (!req.property.empty()) {
        argv.emplace_back("--property");
        argv.emplace_back(req.property);
    }
    return argv;
}

CheckResult CbmcDriver::check(const CheckRequest& req) const {
    const auto [code, out] = runner_(build_argv(req), req.timeout_s);
    (void)code;  // CBMC's exit code mirrors the verdict; we parse the text.
    return parse(out);
}

CheckResult CbmcDriver::parse(std::string_view output) {
    CheckResult r;
    r.log.assign(output);
    if (output.find("VERIFICATION SUCCESSFUL") != std::string_view::npos) {
        r.verdict = Verdict::verified;
        return r;
    }
    if (output.find("VERIFICATION FAILED") == std::string_view::npos) {
        r.verdict = Verdict::unknown;  // timeout / parse failure
        return r;
    }
    r.verdict = Verdict::falsified;

    // Best-effort witness recovery. By convention a Pounce harness reads its
    // bytes from a symbolic array named `pounce_input`; CBMC's --trace prints
    // the concrete assignments. We scan for `pounce_input[i]=<value>` lines and
    // reassemble the buffer. If the harness uses another convention, the witness
    // is left empty and the caller falls back to the fuzzer's own inputs.
    Counterexample ce;
    std::size_t pos = 0;
    constexpr std::string_view key = "pounce_input[";
    while ((pos = output.find(key, pos)) != std::string_view::npos) {
        pos += key.size();
        const auto eq = output.find('=', pos);
        if (eq == std::string_view::npos) break;
        int value = 0;
        const char* b = output.data() + eq + 1;
        const char* e = output.data() + output.size();
        while (b < e && (*b == ' ')) ++b;
        std::from_chars(b, e, value);
        ce.input.push_back(static_cast<std::byte>(value & 0xff));
        pos = eq + 1;
    }
    if (!ce.input.empty()) r.witness = std::move(ce);
    return r;
}

CommandRunner CbmcDriver::default_runner() {
    return [](const std::vector<std::string>& argv, unsigned timeout_s)
               -> std::pair<int, std::string> {
        int pipefd[2];
        if (::pipe(pipefd) != 0) return {-1, {}};
        const ::pid_t pid = ::fork();
        if (pid < 0) return {-1, {}};

        if (pid == 0) {  // child: redirect stdout+stderr into the pipe, exec
            ::dup2(pipefd[1], STDOUT_FILENO);
            ::dup2(pipefd[1], STDERR_FILENO);
            ::close(pipefd[0]);
            ::close(pipefd[1]);
            std::vector<char*> c;
            c.reserve(argv.size() + 1);
            for (const auto& a : argv) c.push_back(const_cast<char*>(a.c_str()));
            c.push_back(nullptr);
            ::execvp(c[0], c.data());
            ::_exit(127);  // exec failed
        }

        ::close(pipefd[1]);
        std::string out;
        std::array<char, 4096> buf{};
        // Enforce the timeout by polling waitpid while draining the pipe.
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(timeout_s);
        int status = 0;
        for (;;) {
            const ssize_t n = ::read(pipefd[0], buf.data(), buf.size());
            if (n > 0) out.append(buf.data(), static_cast<std::size_t>(n));
            const ::pid_t w = ::waitpid(pid, &status, WNOHANG);
            if (w == pid) break;
            if (std::chrono::steady_clock::now() > deadline) {
                ::kill(pid, SIGKILL);
                ::waitpid(pid, &status, 0);
                break;
            }
            if (n <= 0) std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        ::close(pipefd[0]);
        const int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        return {code, std::move(out)};
    };
}

}  // namespace pounce::symbolic
