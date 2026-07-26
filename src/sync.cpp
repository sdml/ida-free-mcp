#ifndef IDA_MCP_TESTING
#include "ida_pre.h"
#endif

#include "sync.h"

#include <algorithm>
#include <future>
#include <string>
#include <thread>

#ifndef IDA_MCP_TESTING

#include <kernwin.hpp>

#include <cstdlib>

namespace idasync {
namespace {

struct MainThreadExecution {
    explicit MainThreadExecution(std::function<json()> callback)
        : func(std::move(callback)) {}

    std::function<json()> func;
    std::promise<json> promise;
};

class AsyncMainThreadRequest final : public exec_request_t {
public:
    explicit AsyncMainThreadRequest(
            std::shared_ptr<MainThreadExecution> execution)
        : execution_(std::move(execution)) {}

    ssize_t idaapi execute() override {
        // Keep the execution state alive independently of the request object:
        // NOWAIT requests self-delete at the end of their UI-thread callback.
        const std::shared_ptr<MainThreadExecution> execution = execution_;
        try {
            execution->promise.set_value(execution->func());
        } catch (...) {
            try {
                execution->promise.set_exception(std::current_exception());
            } catch (...) {
                // The waiting side may already have timed out. There is
                // nothing useful to report from IDA's UI thread in that case.
            }
        }
        delete this;
        return 0;
    }

private:
    std::shared_ptr<MainThreadExecution> execution_;
};

json wait_for_request(
        std::future<json>& future,
        int request_id,
        AsyncMainThreadRequest* request,
        const std::shared_ptr<std::atomic<bool>>& cancel_flag,
        double timeout_sec) {
    const auto started = std::chrono::steady_clock::now();
    const auto deadline = started + std::chrono::duration<double>(timeout_sec);
    constexpr auto poll_interval = std::chrono::milliseconds(25);

    while (true) {
        if (future.wait_for(std::chrono::milliseconds(0))
                == std::future_status::ready) {
            return future.get();
        }

        const bool canceled_by_client =
            cancel_flag != nullptr && cancel_flag->load();
        const auto now = std::chrono::steady_clock::now();
        if (canceled_by_client || (timeout_sec > 0 && now >= deadline)) {
            // A successful cancellation guarantees IDA has not started the
            // request and will no longer access its raw pointer. If it has
            // started, the request owns all callback state and self-destructs.
            const bool removed = cancel_exec_request(request_id);
            if (removed) delete request;

            // Resolve the narrow race where execution completed just before
            // cancel_exec_request() reported that it was already processed.
            if (!removed
                && future.wait_for(std::chrono::milliseconds(0))
                    == std::future_status::ready) {
                return future.get();
            }

            char buffer[320];
            if (canceled_by_client) {
                qsnprintf(
                    buffer, sizeof(buffer),
                    "IDA main-thread request was canceled; queued UI request %s",
                    removed ? "was removed before execution"
                            : "had already started and will finish safely");
            } else {
                qsnprintf(
                    buffer, sizeof(buffer),
                    "IDA main-thread request timed out after %.2fs; UI request %s",
                    timeout_sec,
                    removed ? "was canceled before execution"
                            : "had already started or IDA's UI thread stopped responding");
            }
            throw IDASyncError(buffer);
        }

        auto wait_time = poll_interval;
        if (timeout_sec > 0) {
            const auto remaining =
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
            wait_time = std::min(wait_time, std::max(
                remaining, std::chrono::milliseconds(0)));
        }
        future.wait_for(wait_time);
    }
}

} // namespace

double get_tool_timeout_seconds() {
    const char* val = std::getenv("IDA_MCP_TOOL_TIMEOUT_SEC");
    if (val) {
        try {
            double t = std::stod(val);
            if (t > 0) return t;
        } catch (...) {}
    }
    return 15.0; // Default
}

json execute_on_main_thread(
    std::function<json()> func,
    std::shared_ptr<std::atomic<bool>> cancel_flag,
    double timeout_sec) {

    if (timeout_sec < 0) {
        timeout_sec = get_tool_timeout_seconds();
    }

    auto execution =
        std::make_shared<MainThreadExecution>(std::move(func));
    std::future<json> future = execution->promise.get_future();
    auto* request = new AsyncMainThreadRequest(execution);

    ssize_t scheduled = -1;
    try {
        // MFF_NOWAIT is essential: blocking execute_sync() would prevent this
        // worker from ever reaching its timeout while IDA's UI is stalled.
        scheduled = execute_sync(*request, MFF_WRITE | MFF_NOWAIT);
    } catch (...) {
        delete request;
        throw;
    }
    if (scheduled <= 0) {
        delete request;
        throw IDASyncError(
            "IDA rejected the main-thread execution request");
    }

    return wait_for_request(
        future,
        static_cast<int>(scheduled),
        request,
        cancel_flag,
        timeout_sec);
}

} // namespace idasync

#else // IDA_MCP_TESTING

namespace idasync {
namespace {

json wait_for_test_request(
        std::future<json>& future,
        int request_id,
        const TestMainThreadCanceler& canceler,
        double timeout_sec) {
    const auto timeout = std::chrono::duration<double>(timeout_sec);
    if (future.wait_for(timeout) == std::future_status::ready) {
        return future.get();
    }
    const bool removed = canceler(request_id);
    if (!removed
        && future.wait_for(std::chrono::milliseconds(0))
            == std::future_status::ready) {
        return future.get();
    }
    throw IDASyncError(
        "IDA main-thread request timed out after " +
        std::to_string(timeout_sec) + "s; UI request " +
        (removed ? "was canceled before execution"
                 : "had already started or IDA's UI thread stopped responding"));
}

} // namespace

double get_tool_timeout_seconds() { return 15.0; }

json execute_on_main_thread(
    std::function<json()> func,
    std::shared_ptr<std::atomic<bool>>,
    double) {
    // In test mode, just call directly
    return func();
}

json execute_on_main_thread_for_test(
        std::function<json()> func,
        TestMainThreadScheduler scheduler,
        TestMainThreadCanceler canceler,
        double timeout_sec) {
    auto promise = std::make_shared<std::promise<json>>();
    std::future<json> future = promise->get_future();
    std::function<void()> callback =
        [func = std::move(func), promise]() mutable {
            try {
                promise->set_value(func());
            } catch (...) {
                promise->set_exception(std::current_exception());
            }
        };
    const int request_id = scheduler(std::move(callback));
    if (request_id <= 0) {
        throw IDASyncError(
            "IDA rejected the main-thread execution request");
    }
    return wait_for_test_request(
        future, request_id, canceler, timeout_sec);
}

} // namespace idasync

#endif // IDA_MCP_TESTING
