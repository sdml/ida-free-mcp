#pragma once

#ifndef IDA_MCP_TESTING

#include "rename_common.h"
#include "pseudocode_identity.h"
#include "pseudocode_lifecycle.h"

#include <kernwin.hpp>

#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

/// IDA Free pseudocode through GUI actions and ordinary custom-viewer APIs.
///
/// Pseudocode viewers are never closed. Like disassembly views, any open
/// pseudocode viewer (the user's or the MCP's) may be navigated to another
/// function. An existing viewer is moved by jumping inside it; a new viewer is
/// generated with hx:GenPseudo on a disassembly view only when no pseudocode
/// viewer is open, and it is then kept and reused by later calls.
namespace pseudocode_gui {

struct GenerationState;
using GenerationHandle = std::shared_ptr<GenerationState>;

/// Shared lock for every operation that navigates or manipulates IDA's
/// pseudocode widgets.
std::timed_mutex& operation_mutex();

/// How a pending generation produces the requested listing.
enum class GenerationKind {
    none,
    /// hx:GenPseudo on a disassembly view; no pseudocode viewer was open.
    create_from_disassembly,
    /// Jump inside an existing pseudocode viewer to the requested function.
    navigate,
    /// hx:GenPseudo inside a viewer that already shows the requested function.
    regenerate,
};

struct Snapshot {
    TWidget* widget = nullptr;
    std::string widget_name;
    rename_tool::PseudocodeDocument document;
    std::vector<place_t*> line_places;

    bool lifecycle_started = false;
    ea_t function_address = BADADDR;
    TWidget* previous_widget = nullptr;
    std::string previous_widget_name;
    struct GenerationStatus {
        GenerationHandle handle;
        GenerationKind kind = GenerationKind::none;
        /// Function the navigated viewer showed before the jump.
        pseudocode_identity::FunctionHeader prior_header;
        std::chrono::steady_clock::time_point submitted_at{};
        bool action_accepted = false;
        bool pending = false;
        bool needs_generation = false;
        std::string code;
        std::vector<std::string> widget_titles;
        std::vector<std::string> listing_preview;
        bool displayed_callee = false;
        bool displayed_wrapper = false;
        std::string displayed_function_name;
        ea_t displayed_function_address = BADADDR;
    } generation;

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
    /// Read a viewer that already shows the function without activating it;
    /// otherwise navigate a viewer (or create one) to it.
    reuse_existing,
    /// Like reuse_existing, but leave the chosen viewer active so a cursor
    /// action can follow. Interactive tools use this mode.
    interactive,
    /// Re-decompile the function inside its viewer (hx:GenPseudo there), or
    /// navigate a viewer to it. Persistence verification uses this mode.
    regenerate,
};

enum class FinishPolicy {
    /// Interactive tools and persistence checks require the requested
    /// function or its unique-callee wrapper listing.
    exact_function,
    /// Read-only decompile may also return a callee listing produced for a
    /// tiny wrapper.
    allow_callee,
};

/// First UI turn: capture the active widget, then either read a viewer that
/// already shows the function, activate the viewer to navigate, or (with no
/// pseudocode viewer open) activate a disassembly view at the function.
/// Never invokes an action: IDA processes at most one process_ui_action()
/// per UI request, and activation settles only on the next UI turn.
bool open(ea_t function_address,
          Snapshot& snapshot,
          std::string& error,
          OpenMode mode = OpenMode::reuse_existing);

/// Second UI turn: verify the activation from open() took effect, then jump
/// inside the pseudocode viewer, run hx:GenPseudo in it, or run hx:GenPseudo
/// on the disassembly view. No-op when open() already read a listing.
bool submit_generation(Snapshot& snapshot, std::string& error);

/// Wait on the MCP worker for the idle-loop turn queued immediately after
/// the generation action. This function does not call IDA APIs.
bool wait_for_generation(Snapshot& snapshot,
                         double timeout_seconds,
                         std::string& error);

/// In a UI request after wait_for_generation(), read the viewer and check it
/// shows the request. With `retry_identity`, a listing that is not ready yet
/// returns false with an empty error so the worker can poll again.
bool finish_open(ea_t function_address,
                 Snapshot& snapshot,
                 std::string& error,
                 FinishPolicy policy = FinishPolicy::exact_function,
                 bool retry_identity = false);

/// MCP-worker orchestration of open, submit_generation, the idle barrier and
/// polling finish_open until the cloud decompiler's output arrives. If the
/// activation from open() has not settled, one more activate+submit pair is
/// attempted. `run_on_main` must execute the callback on IDA's main thread.
using UiCallback = std::function<bool(std::string& error)>;
using UiRunner = std::function<bool(const UiCallback& callback, std::string& error)>;

bool open_generated(ea_t function_address,
                    Snapshot& snapshot,
                    std::string& error,
                    OpenMode mode,
                    FinishPolicy policy,
                    const UiRunner& run_on_main);

/// Refresh and read the snapshot's pseudocode widget.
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
/// force address navigation through UIJMP_IDAVIEW.
bool activate_stable_idaview(ea_t address, std::string& error);

/// End an operation in a UI request after wait_for_generation(): free the
/// retained cursor places and reactivate the widget that was active before
/// the operation began. Never closes a viewer.
void release(Snapshot& snapshot);

} // namespace pseudocode_gui

#endif // !IDA_MCP_TESTING
