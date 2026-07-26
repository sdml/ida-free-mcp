#include <doctest.h>

#include "sync.h"

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <thread>

TEST_SUITE("IDA main-thread synchronization") {

TEST_CASE("a stalled queued UI request times out and is canceled promptly") {
    std::function<void()> queued;
    bool canceled = false;
    const auto started = std::chrono::steady_clock::now();

    try {
        (void) idasync::execute_on_main_thread_for_test(
            [] { return json{{"ok", true}}; },
            [&](std::function<void()> callback) {
                queued = std::move(callback);
                return 41;
            },
            [&](int request_id) {
                CHECK(request_id == 41);
                canceled = true;
                queued = {};
                return true;
            },
            0.02);
        FAIL("expected IDASyncError");
    } catch (const idasync::IDASyncError& error) {
        CHECK(std::string(error.what()).find("timed out")
              != std::string::npos);
        CHECK(std::string(error.what()).find("canceled before execution")
              != std::string::npos);
    }

    const auto elapsed = std::chrono::steady_clock::now() - started;
    CHECK(canceled);
    CHECK(elapsed < std::chrono::milliseconds(500));
}

TEST_CASE("a callback already running retains owned state after waiter timeout") {
    auto completed = std::make_shared<std::atomic<bool>>(false);
    std::thread callback_thread;

    CHECK_THROWS_AS(
        idasync::execute_on_main_thread_for_test(
            [completed] {
                std::this_thread::sleep_for(std::chrono::milliseconds(80));
                completed->store(true);
                return json{{"ok", true}};
            },
            [&](std::function<void()> callback) {
                callback_thread = std::thread(std::move(callback));
                return 42;
            },
            [](int) { return false; },
            0.01),
        idasync::IDASyncError);

    REQUIRE(callback_thread.joinable());
    callback_thread.join();
    CHECK(completed->load());
}

TEST_CASE("main-thread callback exceptions propagate to the waiting request") {
    CHECK_THROWS_WITH_AS(
        idasync::execute_on_main_thread_for_test(
            []() -> json { throw std::runtime_error("UI callback failed"); },
            [](std::function<void()> callback) {
                callback();
                return 43;
            },
            [](int) { return false; },
            1.0),
        "UI callback failed",
        std::runtime_error);
}

} // TEST_SUITE
