#pragma once

#ifndef IDA_MCP_TESTING

#include "rename_common.h"

#include <kernwin.hpp>

#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace pseudocode_gui {

/// Shared lock for every operation that navigates or manipulates IDA's
/// pseudocode widgets.
std::timed_mutex& operation_mutex();

struct Snapshot {
    TWidget* widget = nullptr;
    std::string widget_name;
    rename_tool::PseudocodeDocument document;
    std::vector<place_t*> line_places;

    Snapshot() = default;
    ~Snapshot();
    Snapshot(const Snapshot&) = delete;
    Snapshot& operator=(const Snapshot&) = delete;
    Snapshot(Snapshot&& other) noexcept;
    Snapshot& operator=(Snapshot&& other) noexcept;

    void clear();
    /// Forget retained IDA place clones without freeing them. This is an
    /// emergency-only fallback when IDA's UI thread is unavailable and their
    /// thread-affine cleanup cannot be scheduled safely.
    void abandon();
    std::string text() const;
};

enum class OpenMode {
    /// Reuse and navigate a healthy existing pseudocode widget when possible.
    reuse_existing,
    /// Generate a fresh view after a lifecycle-verified close. Persistence
    /// verification uses this mode so it cannot succeed from a stale view.
    force_generate,
};

/// Navigate to a function, invoke IDA Free's F5 action, and read the resulting
/// pseudocode widget with core custom-viewer APIs. Ordinary callers reuse one
/// healthy view; persistence verification explicitly requests force_generate.
bool open(ea_t function_address,
          Snapshot& snapshot,
          std::string& error,
          OpenMode mode = OpenMode::reuse_existing);

/// Refresh and read the current pseudocode widget.
bool refresh(Snapshot& snapshot, std::string& error);

/// Put the pseudocode cursor on an exact whole-identifier token.
bool move_cursor(const Snapshot& snapshot,
                 const rename_tool::IdentifierLocation& location,
                 std::string& error);

/// Put the pseudocode cursor on an exact zero-based visible line and column.
bool move_cursor(const Snapshot& snapshot,
                 size_t line,
                 size_t column,
                 std::string& error);

/// Explicitly activate an existing (or fallback) disassembly widget, then
/// force address navigation through UIJMP_IDAVIEW. Never let global jumpto()
/// select a current or closing pseudocode view.
bool activate_stable_idaview(ea_t address, std::string& error);

struct WidgetCloseState;
using WidgetCloseHandle = std::shared_ptr<WidgetCloseState>;

/// Close an inactive pseudocode view and begin tracked teardown. A stable
/// non-pseudocode view must already be current.
bool close_for_reopen(Snapshot& snapshot,
                      WidgetCloseHandle& handle,
                      std::string& error);

/// Wait on the MCP worker until IDA reports ui_widget_invisible and a
/// subsequent idle-loop barrier has run. This function does not call IDA APIs.
bool wait_for_close(const WidgetCloseHandle& handle,
                    double timeout_seconds,
                    std::string& error);

} // namespace pseudocode_gui

#endif // !IDA_MCP_TESTING
