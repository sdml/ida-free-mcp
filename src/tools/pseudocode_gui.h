#pragma once

#ifndef IDA_MCP_TESTING

#include "rename_common.h"

#include <kernwin.hpp>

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

/// Navigate to a function, invoke IDA Free's F5 action, and read the resulting
/// pseudocode widget with core custom-viewer APIs.
bool open(ea_t function_address, Snapshot& snapshot, std::string& error);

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

/// Close the current pseudocode view and release its retained cursor places.
/// The caller must return to IDA's UI loop before navigating or opening
/// pseudocode again. Hex-Rays can still be tearing down the current view until
/// the callback that called close_widget() has returned.
void close_for_reopen(Snapshot& snapshot);

} // namespace pseudocode_gui

#endif // !IDA_MCP_TESTING
