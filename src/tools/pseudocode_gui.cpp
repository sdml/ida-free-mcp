#ifndef IDA_MCP_TESTING
#include "../ida_pre.h"
#endif

#include "pseudocode_gui.h"

#ifndef IDA_MCP_TESTING

#include <idp.hpp>
#include <funcs.hpp>
#include <lines.hpp>
#include <netnode.hpp>
#include <moves.hpp>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <utility>

namespace pseudocode_gui {

struct WidgetCloseState {
    std::mutex mutex;
    std::condition_variable changed;
    TWidget* widget = nullptr;
    std::string widget_name;
    bool closing_seen = false;
    bool invisible_seen = false;
    bool idle_barrier_scheduled = false;
    bool idle_barrier_complete = false;
    bool idle_barrier_failed = false;
};

namespace {

constexpr int kMaxPlaces = 50000;
constexpr int kMaxGeneratedLines = 5000;

std::timed_mutex g_operation_mutex;
std::mutex g_close_state_mutex;
std::shared_ptr<WidgetCloseState> g_active_close;

void release_active_close(const std::shared_ptr<WidgetCloseState>& state) {
    std::lock_guard<std::mutex> lock(g_close_state_mutex);
    if (g_active_close == state) g_active_close.reset();
}

class CloseIdleBarrier final : public ui_request_t {
public:
    explicit CloseIdleBarrier(std::shared_ptr<WidgetCloseState> state)
        : state_(std::move(state)) {}

    bool idaapi run() override {
        {
            std::lock_guard<std::mutex> lock(state_->mutex);
            state_->idle_barrier_complete = true;
        }
        state_->changed.notify_all();
        msg(
            "[MCP][pseudocode.lifecycle] idle barrier complete for %s\n",
            state_->widget_name.empty()
                ? "<unnamed pseudocode widget>"
                : state_->widget_name.c_str());
        release_active_close(state_);
        return false;
    }

private:
    std::shared_ptr<WidgetCloseState> state_;
};

struct LifecycleListener final : public event_listener_t {
    ssize_t idaapi on_event(ssize_t code, va_list arguments) override {
        if (code != ui_widget_closing && code != ui_widget_invisible) return 0;

        TWidget* widget = va_arg(arguments, TWidget*);
        std::shared_ptr<WidgetCloseState> state;
        {
            std::lock_guard<std::mutex> lock(g_close_state_mutex);
            state = g_active_close;
        }
        if (state == nullptr || state->widget != widget) return 0;

        if (code == ui_widget_closing) {
            {
                std::lock_guard<std::mutex> lock(state->mutex);
                state->closing_seen = true;
            }
            state->changed.notify_all();
            msg(
                "[MCP][pseudocode.lifecycle] widget closing: %s\n",
                state->widget_name.c_str());
            return 0;
        }

        bool schedule_barrier = false;
        {
            std::lock_guard<std::mutex> lock(state->mutex);
            state->invisible_seen = true;
            if (!state->idle_barrier_scheduled) {
                state->idle_barrier_scheduled = true;
                schedule_barrier = true;
            }
        }
        state->changed.notify_all();
        msg(
            "[MCP][pseudocode.lifecycle] widget invisible: %s\n",
            state->widget_name.c_str());

        if (schedule_barrier) {
            auto* barrier = new CloseIdleBarrier(state);
            const int request_id = execute_ui_requests(barrier, nullptr);
            if (request_id <= 0) {
                // The SDK transfers ownership of ui_request_t objects to
                // execute_ui_requests(), including its error path. Do not
                // reclaim the request here: IDA may still own it even when
                // the returned request id reports failure.
                {
                    std::lock_guard<std::mutex> lock(state->mutex);
                    state->idle_barrier_failed = true;
                }
                state->changed.notify_all();
                release_active_close(state);
            }
        }
        return 0;
    }
};

LifecycleListener g_lifecycle_listener;
bool g_lifecycle_hooked = false;

bool is_pseudocode_widget(TWidget* widget) {
    return widget != nullptr && get_widget_type(widget) == BWN_PSEUDOCODE;
}

TWidget* current_pseudocode_widget() {
    TWidget* widget = get_current_widget();
    if (is_pseudocode_widget(widget)) return widget;

    widget = get_current_viewer();
    if (is_pseudocode_widget(widget)) return widget;

    for (char suffix = 'A'; suffix <= 'Z'; ++suffix) {
        char name[32];
        qsnprintf(name, sizeof(name), "Pseudocode-%c", suffix);
        widget = find_widget(name);
        if (is_pseudocode_widget(widget)) return widget;
    }
    return nullptr;
}

TWidget* find_disassembly_widget() {
    for (char suffix = 'A'; suffix <= 'Z'; ++suffix) {
        char name[32];
        qsnprintf(name, sizeof(name), "IDA View-%c", suffix);
        TWidget* widget = find_widget(name);
        if (widget != nullptr && get_widget_type(widget) == BWN_DISASM) {
            return widget;
        }
    }
    return nullptr;
}

bool read_widget(TWidget* widget, Snapshot& output, std::string& error) {
    if (!is_pseudocode_widget(widget)) {
        error = "Pseudocode widget not found";
        return false;
    }

    lochist_entry_t location;
    if (!get_custom_viewer_location(&location, widget, false) || location.place() == nullptr) {
        error = "Could not read the pseudocode widget location";
        return false;
    }

    void* viewer_data = get_viewer_user_data(widget);
    place_t* current = location.place()->clone();
    if (current == nullptr) {
        error = "Could not clone the pseudocode widget location";
        return false;
    }

    int rewind_count = 0;
    while (!current->beginning(viewer_data) && rewind_count < kMaxPlaces) {
        if (!current->prev(viewer_data)) break;
        ++rewind_count;
    }

    Snapshot next;
    next.widget = widget;
    qstring title;
    if (get_widget_title(&title, widget)) next.widget_name = title.c_str();

    int place_count = 0;
    while (place_count < kMaxPlaces) {
        qstrvec_t generated;
        int default_line = 0;
        color_t prefix_color = 0;
        bgcolor_t background = 0;
        const int count = current->generate(
            &generated,
            &default_line,
            &prefix_color,
            &background,
            viewer_data,
            kMaxGeneratedLines);
        if (count <= 0) break;

        const size_t available = std::min(generated.size(), static_cast<size_t>(count));
        for (size_t line_index = 0; line_index < available; ++line_index) {
            qstring clean;
            tag_remove(&clean, generated[line_index]);
            next.document.lines.emplace_back(clean.c_str());

            place_t* line_place = current->clone();
            if (line_place == nullptr) {
                qfree(current);
                error = "Could not retain a pseudocode line location";
                return false;
            }
            line_place->lnnum = static_cast<int>(line_index);
            next.line_places.push_back(line_place);
        }

        ++place_count;
        if (current->ending(viewer_data) || !current->next(viewer_data)) break;
    }
    qfree(current);

    if (next.document.lines.empty()) {
        error = "Could not read pseudocode from the widget";
        return false;
    }
    if (next.document.lines.size() != next.line_places.size()) {
        error = "Pseudocode text and cursor locations are inconsistent";
        return false;
    }

    output = std::move(next);
    return true;
}

bool snapshot_matches_function(const Snapshot& snapshot, ea_t function_address) {
    // get_screen_ea() is global UI state. It may already reflect the target
    // disassembly address while an older pseudocode tab is still visible, so
    // use it only when this snapshot's viewer is actually current.
    TWidget* current = get_current_widget();
    TWidget* viewer = get_current_viewer();
    if (current == snapshot.widget || viewer == snapshot.widget) {
        const ea_t screen_address = get_screen_ea();
        func_t* screen_function = get_func(screen_address);
        if (screen_function != nullptr
            && screen_function->start_ea == function_address) {
            return true;
        }
    }

    qstring function_name;
    if (get_func_name(&function_name, function_address) <= 0) return false;
    return rename_tool::contains_identifier(
        snapshot.document, std::string(function_name.c_str()));
}

bool ensure_lifecycle_hook(std::string& error) {
    if (g_lifecycle_hooked) return true;
    if (!hook_event_listener(HT_UI, &g_lifecycle_listener, nullptr)) {
        error = "Could not install the pseudocode widget lifecycle hook";
        return false;
    }
    g_lifecycle_hooked = true;
    return true;
}

bool pseudocode_teardown_pending() {
    std::lock_guard<std::mutex> lock(g_close_state_mutex);
    return g_active_close != nullptr;
}

bool try_reuse_pseudocode(ea_t function_address,
                          Snapshot& snapshot,
                          std::string& error) {
    if (pseudocode_teardown_pending()) {
        error = "Cannot reuse pseudocode while a widget teardown is pending";
        return false;
    }

    TWidget* widget = current_pseudocode_widget();
    if (widget == nullptr) return false;

    activate_widget(widget, true);

    Snapshot candidate;
    std::string read_error;
    if (read_widget(widget, candidate, read_error)
        && snapshot_matches_function(candidate, function_address)) {
        msg(
            "[MCP][pseudocode.open] reused %s at %s\n",
            candidate.widget_name.empty()
                ? "<unnamed pseudocode widget>"
                : candidate.widget_name.c_str(),
            utils::hex_str(function_address).c_str());
        snapshot = std::move(candidate);
        return true;
    }

    // A live pseudocode viewer is an ea_t-capable navigation target. This is
    // safe only while no tracked close is pending; the lifecycle gate keeps
    // MCP operations from interleaving with close/reopen verification.
    const int jump_flags = UIJMP_ACTIVATE | UIJMP_DONTPUSH | UIJMP_ANYVIEW;
    if (!jumpto(function_address, -1, jump_flags)) return false;

    Snapshot navigated;
    read_error.clear();
    if (!read_widget(widget, navigated, read_error)
        || !snapshot_matches_function(navigated, function_address)) {
        return false;
    }

    msg(
        "[MCP][pseudocode.open] navigated existing %s to %s\n",
        navigated.widget_name.empty()
            ? "<unnamed pseudocode widget>"
            : navigated.widget_name.c_str(),
        utils::hex_str(function_address).c_str());
    snapshot = std::move(navigated);
    return true;
}

} // namespace

std::timed_mutex& operation_mutex() {
    return g_operation_mutex;
}

Snapshot::~Snapshot() {
    clear();
}

Snapshot::Snapshot(Snapshot&& other) noexcept
    : widget(other.widget),
      widget_name(std::move(other.widget_name)),
      document(std::move(other.document)),
      line_places(std::move(other.line_places)) {
    other.widget = nullptr;
    other.line_places.clear();
}

Snapshot& Snapshot::operator=(Snapshot&& other) noexcept {
    if (this == &other) return *this;
    clear();
    widget = other.widget;
    widget_name = std::move(other.widget_name);
    document = std::move(other.document);
    line_places = std::move(other.line_places);
    other.widget = nullptr;
    other.line_places.clear();
    return *this;
}

void Snapshot::clear() {
    for (place_t* place : line_places) qfree(place);
    abandon();
}

void Snapshot::abandon() {
    line_places.clear();
    document.lines.clear();
    widget_name.clear();
    widget = nullptr;
}

std::string Snapshot::text() const {
    std::string result;
    for (size_t index = 0; index < document.lines.size(); ++index) {
        if (index != 0) result.push_back('\n');
        result += document.lines[index];
    }
    return result;
}

bool open(ea_t function_address,
          Snapshot& snapshot,
          std::string& error,
          OpenMode mode) {
    if (mode == OpenMode::reuse_existing) {
        std::string reuse_error;
        if (try_reuse_pseudocode(function_address, snapshot, reuse_error)) {
            return true;
        }
        if (!reuse_error.empty()) {
            error = std::move(reuse_error);
            return false;
        }
    }

    if (!activate_stable_idaview(function_address, error)) return false;
    bool generated = process_ui_action("hx:GenPseudo");
    if (!generated) {
        // Desktop restoration can leave a valid pseudocode widget visible
        // before hx:GenPseudo's action context is enabled. Retry through a
        // healthy restored widget only in ordinary reuse mode. Forced
        // generation must never satisfy persistence from an older view.
        TWidget* restored = mode == OpenMode::reuse_existing
            ? current_pseudocode_widget()
            : nullptr;
        if (restored != nullptr && !pseudocode_teardown_pending()) {
            activate_widget(restored, true);
            Snapshot candidate;
            std::string read_error;
            if (read_widget(restored, candidate, read_error)
                && snapshot_matches_function(candidate, function_address)) {
                snapshot = std::move(candidate);
                return true;
            }
        }
        if (!generated) {
            error = "Pseudocode generation failed: hx:GenPseudo action unavailable or rejected";
            return false;
        }
    }

    TWidget* widget = current_pseudocode_widget();
    if (widget == nullptr) {
        error = "Pseudocode generation failed: no pseudocode widget appeared";
        return false;
    }
    activate_widget(widget, true);
    if (!read_widget(widget, snapshot, error)) {
        error = "Pseudocode generation failed: " + error;
        return false;
    }
    if (!snapshot_matches_function(snapshot, function_address)) {
        snapshot.clear();
        error = "Pseudocode generation failed: the activated widget does not "
                "display the requested function";
        return false;
    }
    return true;
}

bool refresh(Snapshot& snapshot, std::string& error) {
    TWidget* widget = snapshot.widget;
    if (!is_pseudocode_widget(widget)) widget = current_pseudocode_widget();
    if (widget == nullptr) {
        error = "Pseudocode refresh timeout: widget disappeared";
        return false;
    }

    refresh_custom_viewer(widget);
    Snapshot refreshed;
    if (!read_widget(widget, refreshed, error)) {
        error = "Pseudocode refresh timeout: " + error;
        return false;
    }
    snapshot = std::move(refreshed);
    return true;
}

bool move_cursor(const Snapshot& snapshot,
                 const rename_tool::IdentifierLocation& location,
                 std::string& error) {
    return move_cursor(snapshot, location.line, location.column, error);
}

bool move_cursor(const Snapshot& snapshot,
                 size_t line,
                 size_t column,
                 std::string& error) {
    if (!is_pseudocode_widget(snapshot.widget)) {
        error = "Pseudocode widget disappeared before the requested action";
        return false;
    }
    if (line >= snapshot.line_places.size()) {
        error = "Pseudocode cursor line is out of range";
        return false;
    }

    activate_widget(snapshot.widget, true);
    if (!jumpto(snapshot.widget,
                snapshot.line_places[line],
                static_cast<int>(column),
                0)) {
        error = "Could not move the pseudocode cursor";
        return false;
    }
    return true;
}

bool activate_stable_idaview(ea_t address, std::string& error) {
    // UIJMP_IDAVIEW chooses an IDA view for the address, but IDA Free can
    // leave a desktop-restored pseudocode tab current until the next UI turn.
    // Explicitly activate a concrete disassembly widget first. The close path
    // runs in a later callback and verifies that this activation has settled.
    TWidget* idaview = find_disassembly_widget();
    if (idaview == nullptr) {
        idaview = open_disasm_window("MCP Navigation");
    }
    if (idaview == nullptr || get_widget_type(idaview) != BWN_DISASM) {
        error = "Could not locate or open a stable IDA disassembly view";
        return false;
    }
    activate_widget(idaview, true);

    const int jump_flags =
        UIJMP_ACTIVATE | UIJMP_DONTPUSH | UIJMP_IDAVIEW;
    if (!jumpto(address, -1, jump_flags)) {
        error = "Could not navigate to a stable IDA disassembly view at "
            + utils::hex_str(address);
        return false;
    }
    return true;
}

bool close_for_reopen(Snapshot& snapshot,
                      WidgetCloseHandle& handle,
                      std::string& error) {
    if (!is_pseudocode_widget(snapshot.widget)) {
        error = "Pseudocode widget disappeared before close";
        return false;
    }
    if (!ensure_lifecycle_hook(error)) return false;

    TWidget* current = get_current_widget();
    if (current == snapshot.widget
        || (current != nullptr && get_widget_type(current) == BWN_PSEUDOCODE)) {
        error = "Refusing to close pseudocode while it is still IDA's current view";
        return false;
    }

    auto state = std::make_shared<WidgetCloseState>();
    state->widget = snapshot.widget;
    state->widget_name = snapshot.widget_name;
    {
        std::lock_guard<std::mutex> lock(g_close_state_mutex);
        if (g_active_close != nullptr) {
            error = "Another pseudocode widget teardown is still pending";
            return false;
        }
        g_active_close = state;
    }

    TWidget* widget = snapshot.widget;
    snapshot.clear();
    handle = state;
    close_widget(widget, WCLS_SAVE | WCLS_NO_CONTEXT);
    return true;
}

bool wait_for_close(const WidgetCloseHandle& handle,
                    double timeout_seconds,
                    std::string& error) {
    if (handle == nullptr) {
        error = "Pseudocode close wait handle is missing";
        return false;
    }

    std::unique_lock<std::mutex> lock(handle->mutex);
    const bool signaled = handle->changed.wait_for(
        lock,
        std::chrono::duration<double>(timeout_seconds),
        [&handle]() {
            return handle->idle_barrier_complete
                || handle->idle_barrier_failed;
        });
    if (!signaled) {
        error = "Pseudocode widget teardown timed out waiting for "
            "ui_widget_invisible and the idle-loop barrier"
            " (closing=" + std::string(handle->closing_seen ? "yes" : "no")
            + ", invisible="
            + std::string(handle->invisible_seen ? "yes" : "no") + ")";
        return false;
    }
    if (handle->idle_barrier_failed) {
        error = "IDA rejected the pseudocode teardown idle-loop barrier";
        return false;
    }

    return true;
}

} // namespace pseudocode_gui

#endif // !IDA_MCP_TESTING
