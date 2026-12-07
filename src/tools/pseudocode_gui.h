#pragma once

#ifndef IDA_MCP_TESTING

#include "rename_common.h"
#include "pseudocode_lifecycle.h"

#include <kernwin.hpp>

#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace pseudocode_gui {

struct GenerationState;
using GenerationHandle = std::shared_ptr<GenerationState>;

/// Shared lock for every operation that navigates or manipulates IDA's
/// pseudocode widgets.
std::timed_mutex& operation_mutex();

struct Snapshot {
    TWidget* widget = nullptr;
    std::string widget_name;
    rename_tool::PseudocodeDocument document;
    std::vector<place_t*> line_places;

    // Per-operation viewer lease. A user-owned viewer may be read but must
    // never be closed. An MCP temporary is always closed by the caller's
    // finally-style cleanup path.
    bool lifecycle_started = false;
    pseudocode_lifecycle::Ownership ownership =
        pseudocode_lifecycle::Ownership::user_owned;
    ea_t function_address = BADADDR;
    TWidget* previous_widget = nullptr;
    std::string previous_widget_name;
    struct GenerationStatus {
        GenerationHandle handle;
        std::vector<pseudocode_lifecycle::ViewerToken> pre_generation_viewers;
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
    /// Read a matching pre-existing viewer without navigating or changing it.
    /// Generate an MCP-owned temporary viewer when no exact match exists.
    reuse_existing,
    /// Always operate on an MCP-owned temporary viewer. Interactive tools use
    /// this mode so user-owned pseudocode state is never modified.
    temporary,
    /// Generate a fresh view after a lifecycle-verified close. Persistence
    /// verification uses this mode so it cannot succeed from a stale view.
    force_generate,
};

enum class FinishPolicy {
    /// Interactive tools and persistence checks require an MCP-owned viewer
    /// of the requested function.
    exact_function,
    /// Read-only decompile may return a callee listing produced by F5 on a
    /// tiny wrapper, and may read a matching user-owned viewer without
    /// closing it.
    allow_callee,
};

/// First UI turn of generation: reuse a matching viewer or navigate to a
/// stable disassembly view. Never invokes hx:GenPseudo. IDA processes at most
/// one process_ui_action() per UI request, and a restored pseudocode tab can
/// still be current until the next turn.
bool open(ea_t function_address,
          Snapshot& snapshot,
          std::string& error,
          OpenMode mode = OpenMode::reuse_existing);

/// Second UI turn of generation: require the current widget to be disassembly
/// of the requested function, then invoke hx:GenPseudo. Refuses to start F5
/// while MCP-owned pseudocode teardown is still pending. No-op when open()
/// already borrowed or reused a listing.
bool submit_generation(Snapshot& snapshot, std::string& error);

/// Wait on the MCP worker for the idle-loop turn queued immediately after
/// hx:GenPseudo. This lets modal/error UI work settle before another action or
/// cleanup request is submitted. This function does not call IDA APIs.
bool wait_for_generation(Snapshot& snapshot,
                         double timeout_seconds,
                         std::string& error);

/// In a UI request after wait_for_generation(), identify and read the viewer
/// created by hx:GenPseudo. This separation is required because IDA
/// materializes pseudocode viewers after the action callback returns.
/// FinishPolicy::allow_callee returns a wrapper's callee listing instead of a
/// generic identity failure.
bool finish_open(ea_t function_address,
                 Snapshot& snapshot,
                 std::string& error,
                 FinishPolicy policy = FinishPolicy::exact_function,
                 bool retry_identity = false);

/// MCP-worker orchestration: open (navigate), submit_generation (F5) in a
/// later UI turn, wait for the idle barrier, then finish_open. If the widget
/// is still not disassembly after open(), one extra activate+submit pair is
/// attempted. After the barrier, the worker can retry until output arrives.
/// `run_on_main` must execute the callback on IDA's main thread.
using UiCallback = std::function<bool(std::string& error)>;
using UiRunner = std::function<bool(const UiCallback& callback, std::string& error)>;

bool open_generated(ea_t function_address,
                    Snapshot& snapshot,
                    std::string& error,
                    OpenMode mode,
                    FinishPolicy policy,
                    const UiRunner& run_on_main);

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

/// First cleanup stage. User-owned viewers are released and the previous
/// widget is restored immediately. MCP-owned viewers are made inactive in a
/// stable disassembly view and report needs_close=true; close_temporary()
/// must then run in a later UI request.
bool prepare_cleanup(Snapshot& snapshot,
                     bool& needs_close,
                     std::string& error);

/// Close an MCP-owned viewer and begin tracked deferred teardown. After the
/// idle barrier, restore_after_close() restores the pre-operation widget.
bool close_temporary(Snapshot& snapshot,
                     WidgetCloseHandle& handle,
                     std::string& error);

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

/// Restore the pre-operation widget in a separate UI request after
/// wait_for_close() has observed the idle-loop barrier. Never activate a
/// widget from inside the close barrier itself.
bool restore_after_close(const WidgetCloseHandle& handle,
                         std::string& error);

} // namespace pseudocode_gui

#endif // !IDA_MCP_TESTING
