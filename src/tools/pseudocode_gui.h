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
std::mutex& operation_mutex();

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

/// Close and reopen the pseudocode view so persistence can be verified from a
/// fresh GUI view instead of from the just-edited widget.
bool reopen(ea_t function_address, Snapshot& snapshot, std::string& error);

} // namespace pseudocode_gui

#endif // !IDA_MCP_TESTING
