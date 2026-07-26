#pragma once

#include <json.hpp>

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <stdexcept>

using json = nlohmann::json;

namespace idasync {

// ═══════════════════════════════════════════════════════════════════
// Error Types
// ═══════════════════════════════════════════════════════════════════

/// IDA-specific tool error (maps to JSON-RPC -32000)
class IDAError : public std::runtime_error {
public:
    explicit IDAError(const std::string& msg) : std::runtime_error(msg) {}
};

/// Sync/timeout error (maps to JSON-RPC -32603)
class IDASyncError : public std::runtime_error {
public:
    explicit IDASyncError(const std::string& msg) : std::runtime_error(msg) {}
};

// ═══════════════════════════════════════════════════════════════════
// Main Thread Execution
// ═══════════════════════════════════════════════════════════════════

/// Get the default tool timeout in seconds (from IDA_MCP_TOOL_TIMEOUT_SEC env).
double get_tool_timeout_seconds();

/// Execute a function on IDA's main thread using execute_sync(MFF_WRITE).
/// Blocks until completion or timeout.
/// The callable and everything it captures must remain valid independently of
/// the waiting worker. A timed-out request may already be executing in IDA and
/// is therefore allowed to finish after this function returns an error.
json execute_on_main_thread(
    std::function<json()> func,
    std::shared_ptr<std::atomic<bool>> cancel_flag = nullptr,
    double timeout_sec = -1.0 // -1 means use default
);

#ifdef IDA_MCP_TESTING
using TestMainThreadScheduler =
    std::function<int(std::function<void()> callback)>;
using TestMainThreadCanceler = std::function<bool(int request_id)>;

/// Exercise the production timeout/wait contract with an injected scheduler.
json execute_on_main_thread_for_test(
    std::function<json()> func,
    TestMainThreadScheduler scheduler,
    TestMainThreadCanceler canceler,
    double timeout_sec);
#endif

} // namespace idasync
