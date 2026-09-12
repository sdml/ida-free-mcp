#ifndef IDA_MCP_TESTING
#include "../ida_pre.h"
#endif

#include "pseudocode_gui.h"
#include "pseudocode_identity.h"
#include "call_targets.h"
#include "../dialog_suppress.h"

#ifndef IDA_MCP_TESTING

#include <idp.hpp>
#include <funcs.hpp>
#include <lines.hpp>
#include <netnode.hpp>
#include <moves.hpp>
#include <bytes.hpp>
#include <xref.hpp>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>

namespace pseudocode_gui {

struct GenerationState {
    std::mutex mutex;
    std::condition_variable changed;
    bool idle_barrier_complete = false;
    bool idle_barrier_failed = false;
    std::shared_ptr<idasync::SuppressDialogs> dialog_suppression;
};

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
    bool restore_previous = false;
    TWidget* previous_widget = nullptr;
    std::string previous_widget_name;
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

class GenerationIdleBarrier final : public ui_request_t {
public:
    explicit GenerationIdleBarrier(std::shared_ptr<GenerationState> state)
        : state_(std::move(state)) {}

    bool idaapi run() override {
        // Keep dialog suppression active until this post-action idle turn.
        state_->dialog_suppression.reset();
        {
            std::lock_guard<std::mutex> lock(state_->mutex);
            state_->idle_barrier_complete = true;
        }
        state_->changed.notify_all();
        msg("[MCP][pseudocode.lifecycle] generation idle barrier complete\n");
        return false;
    }

private:
    std::shared_ptr<GenerationState> state_;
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

using ViewerToken = pseudocode_lifecycle::ViewerToken;

ViewerToken viewer_token(TWidget* widget) {
    return reinterpret_cast<ViewerToken>(widget);
}

std::vector<TWidget*> pseudocode_widgets() {
    std::vector<TWidget*> widgets;
    const auto add = [&widgets](TWidget* widget) {
        if (!is_pseudocode_widget(widget)) return;
        if (std::find(widgets.begin(), widgets.end(), widget) == widgets.end()) {
            widgets.push_back(widget);
        }
    };

    add(get_current_widget());
    add(get_current_viewer());
    for (char suffix = 'A'; suffix <= 'Z'; ++suffix) {
        char name[32];
        qsnprintf(name, sizeof(name), "Pseudocode-%c", suffix);
        add(find_widget(name));
    }
    // IDA normally uses single-letter captions, but include the natural
    // rollover forms so a long-lived database cannot make an old user tab
    // look newly created merely because it lies beyond Pseudocode-Z.
    for (char first = 'A'; first <= 'Z'; ++first) {
        for (char second = 'A'; second <= 'Z'; ++second) {
            char name[32];
            qsnprintf(
                name, sizeof(name), "Pseudocode-%c%c", first, second);
            add(find_widget(name));
        }
    }
    for (int suffix = 1; suffix <= 100; ++suffix) {
        char name[32];
        qsnprintf(name, sizeof(name), "Pseudocode-%d", suffix);
        add(find_widget(name));
    }
    return widgets;
}

std::vector<ViewerToken> viewer_tokens(const std::vector<TWidget*>& widgets) {
    std::vector<ViewerToken> tokens;
    tokens.reserve(widgets.size());
    for (TWidget* widget : widgets) tokens.push_back(viewer_token(widget));
    return tokens;
}

TWidget* exact_current_pseudocode_widget() {
    TWidget* widget = get_current_widget();
    if (is_pseudocode_widget(widget)) return widget;
    widget = get_current_viewer();
    return is_pseudocode_widget(widget) ? widget : nullptr;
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

void capture_previous_widget(Snapshot& snapshot) {
    if (snapshot.lifecycle_started) return;
    snapshot.lifecycle_started = true;
    snapshot.previous_widget = get_current_widget();
    if (snapshot.previous_widget == nullptr) {
        snapshot.previous_widget = get_current_viewer();
    }
    if (snapshot.previous_widget != nullptr) {
        qstring title;
        if (get_widget_title(&title, snapshot.previous_widget)) {
            snapshot.previous_widget_name = title.c_str();
        }
    }
}

void copy_lifecycle(const Snapshot& source, Snapshot& destination) {
    destination.lifecycle_started = source.lifecycle_started;
    destination.ownership = source.ownership;
    destination.function_address = source.function_address;
    destination.previous_widget = source.previous_widget;
    destination.previous_widget_name = source.previous_widget_name;
    destination.generation = source.generation;
}

void replace_listing(Snapshot& destination, Snapshot&& listing) {
    const bool lifecycle_started = destination.lifecycle_started;
    const pseudocode_lifecycle::Ownership ownership = destination.ownership;
    const ea_t function_address = destination.function_address;
    TWidget* previous_widget = destination.previous_widget;
    std::string previous_widget_name = destination.previous_widget_name;
    Snapshot::GenerationStatus generation = destination.generation;
    destination = std::move(listing);
    destination.lifecycle_started = lifecycle_started;
    destination.ownership = ownership;
    destination.function_address = function_address;
    destination.previous_widget = previous_widget;
    destination.previous_widget_name = std::move(previous_widget_name);
    destination.generation = std::move(generation);
}

TWidget* resolve_snapshot_widget(const Snapshot& snapshot) {
    if (snapshot.widget == nullptr) return nullptr;
    if (!snapshot.widget_name.empty()) {
        TWidget* resolved = find_widget(snapshot.widget_name.c_str());
        if (resolved == snapshot.widget && is_pseudocode_widget(resolved)) {
            return resolved;
        }
    }
    // Widget titles should be available, but an untitled temporary must not
    // escape cleanup. Confirm the retained pointer is still in IDA's current
    // pseudocode-widget inventory before using it.
    for (TWidget* widget : pseudocode_widgets()) {
        if (widget == snapshot.widget) return widget;
    }
    return nullptr;
}

void restore_previous_widget(const Snapshot& snapshot) {
    if (!snapshot.lifecycle_started || snapshot.previous_widget_name.empty()) return;
    TWidget* previous = find_widget(snapshot.previous_widget_name.c_str());
    if (previous != nullptr && previous == snapshot.previous_widget) {
        activate_widget(previous, true);
    }
}

bool snapshot_matches_function(const Snapshot& snapshot, ea_t function_address) {
    // Identity is the visible listing's function header (prototype name and/or
    // Hex-Rays banner address). A callee name anywhere in the body, or
    // get_screen_ea() after jumpto(), is not proof that this view displays
    // the requested function.
    std::string function_name;
    qstring name;
    if (get_func_name(&name, function_address) > 0) {
        function_name = name.c_str();
    }
    return pseudocode_identity::listing_displays_function(
        snapshot.document, function_name, function_address);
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

bool schedule_generation_barrier(Snapshot& snapshot, std::string& error) {
    auto state = std::make_shared<GenerationState>();
    state->dialog_suppression =
        std::make_shared<idasync::SuppressDialogs>();
    auto* barrier = new GenerationIdleBarrier(state);
    const int request_id = execute_ui_requests(barrier, nullptr);
    if (request_id <= 0) {
        // execute_ui_requests() owns the request even on its reported error
        // path. Release only our independent state and never delete barrier.
        state->dialog_suppression.reset();
        {
            std::lock_guard<std::mutex> lock(state->mutex);
            state->idle_barrier_failed = true;
        }
        state->changed.notify_all();
        snapshot.generation.handle = std::move(state);
        error = "IDA rejected the pseudocode generation idle-loop barrier";
        return false;
    }
    snapshot.generation.handle = std::move(state);
    return true;
}

bool pseudocode_teardown_pending() {
    std::lock_guard<std::mutex> lock(g_close_state_mutex);
    return g_active_close != nullptr;
}

std::string widget_title(TWidget* widget) {
    if (widget == nullptr) return {};
    qstring title;
    if (get_widget_title(&title, widget)) return title.c_str();
    return {};
}

std::string current_widget_title() {
    const std::string title = widget_title(get_current_widget());
    return title.empty() ? std::string("<none>") : title;
}

bool current_widget_is_disassembly() {
    TWidget* widget = get_current_widget();
    return widget != nullptr && get_widget_type(widget) == BWN_DISASM;
}

bool screen_is_requested_function(ea_t function_address) {
    func_t* function = get_func(get_screen_ea());
    return function != nullptr && function->start_ea == function_address;
}

pseudocode_identity::FunctionHeader requested_header(ea_t function_address) {
    pseudocode_identity::FunctionHeader header;
    header.start_ea = function_address;
    qstring name;
    if (get_func_name(&name, function_address) > 0) {
        header.name = name.c_str();
    }
    return header;
}

std::vector<std::string> collect_widget_titles(const std::vector<TWidget*>& widgets) {
    std::vector<std::string> titles;
    for (TWidget* widget : widgets) {
        const std::string title = widget_title(widget);
        titles.push_back(title.empty() ? std::string("<unnamed>") : title);
    }
    return titles;
}

std::vector<std::string> collect_listing_preview(const std::vector<TWidget*>& widgets) {
    for (TWidget* widget : widgets) {
        Snapshot listing;
        std::string ignored;
        if (!read_widget(widget, listing, ignored)) continue;
        const std::vector<std::string> preview =
            pseudocode_identity::first_listing_lines(listing.document);
        if (!preview.empty()) return preview;
    }
    return {};
}

std::vector<TWidget*> prefer_new_or_current(
        const std::vector<TWidget*>& widgets,
        const std::vector<ViewerToken>& before) {
    std::vector<TWidget*> preferred;
    TWidget* current = exact_current_pseudocode_widget();
    for (TWidget* widget : widgets) {
        if (!pseudocode_lifecycle::existed_before(before, viewer_token(widget))) {
            preferred.push_back(widget);
        }
    }
    if (preferred.empty() && current != nullptr) preferred.push_back(current);
    if (preferred.empty()) return widgets;
    return preferred;
}

void record_generation_failure(
        Snapshot& snapshot,
        std::string& error,
        const char* code,
        ea_t function_address,
        const std::string& detail = {}) {
    const std::vector<TWidget*> widgets = pseudocode_widgets();
    snapshot.generation.code = code == nullptr ? std::string() : code;
    snapshot.generation.widget_titles = collect_widget_titles(widgets);
    snapshot.generation.listing_preview = collect_listing_preview(
        prefer_new_or_current(widgets, snapshot.generation.pre_generation_viewers));
    error = pseudocode_identity::format_generation_error(
        code,
        requested_header(function_address),
        current_widget_title(),
        snapshot.generation.widget_titles,
        snapshot.generation.listing_preview,
        detail);
}

std::vector<pseudocode_identity::FunctionHeader> function_callees(
        ea_t function_address) {
    func_t* function = get_func(function_address);
    if (function == nullptr) return {};

    std::vector<call_targets::OutgoingXref> xrefs;
    ea_t current = function->start_ea;
    while (current < function->end_ea && current != BADADDR) {
        xrefblk_t xb;
        for (bool ok = xb.first_from(current, XREF_FAR); ok; ok = xb.next_from()) {
            xrefs.push_back({current, xb.to, static_cast<int>(xb.type)});
        }
        current = next_head(current, function->end_ea);
    }

    std::vector<pseudocode_identity::FunctionHeader> callees;
    for (ea_t target : call_targets::unique_call_targets(
             function->start_ea, function->end_ea, xrefs)) {
        func_t* callee_fn = get_func(target);
        const ea_t start = call_targets::callgraph_node_ea(
            target, callee_fn == nullptr ? BADADDR : callee_fn->start_ea);
        callees.push_back(requested_header(start == BADADDR ? target : start));
    }
    return callees;
}

std::string callee_detail(const pseudocode_identity::FunctionHeader& header) {
    std::string detail = "listing displays callee ";
    detail += header.name.empty() ? "<unnamed>" : header.name;
    detail += " (";
    detail += utils::hex_str(header.start_ea);
    detail += ") rather than the requested function";
    return detail;
}

bool try_reuse_pseudocode(ea_t function_address,
                          Snapshot& snapshot,
                          std::string& error) {
    if (pseudocode_teardown_pending()) {
        record_generation_failure(
            snapshot,
            error,
            pseudocode_identity::kCodeTeardownPending,
            function_address);
        return false;
    }

    // Never activate or navigate a user viewer. Reading an exact match is
    // non-mutating and avoids generating a redundant temporary tab.
    for (TWidget* widget : pseudocode_widgets()) {
        Snapshot candidate;
        std::string read_error;
        if (!read_widget(widget, candidate, read_error)
            || !snapshot_matches_function(candidate, function_address)) {
            continue;
        }

        copy_lifecycle(snapshot, candidate);
        candidate.ownership = pseudocode_lifecycle::Ownership::user_owned;
        candidate.function_address = function_address;
        msg(
            "[MCP][pseudocode.open] borrowed matching user viewer %s at %s\n",
            candidate.widget_name.empty()
                ? "<unnamed pseudocode widget>"
                : candidate.widget_name.c_str(),
            utils::hex_str(function_address).c_str());
        snapshot = std::move(candidate);
        return true;
    }
    return false;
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
      line_places(std::move(other.line_places)),
      lifecycle_started(other.lifecycle_started),
      ownership(other.ownership),
      function_address(other.function_address),
      previous_widget(other.previous_widget),
      previous_widget_name(std::move(other.previous_widget_name)),
      generation(std::move(other.generation)) {
    other.widget = nullptr;
    other.line_places.clear();
    other.lifecycle_started = false;
    other.function_address = BADADDR;
    other.previous_widget = nullptr;
}

Snapshot& Snapshot::operator=(Snapshot&& other) noexcept {
    if (this == &other) return *this;
    clear();
    widget = other.widget;
    widget_name = std::move(other.widget_name);
    document = std::move(other.document);
    line_places = std::move(other.line_places);
    lifecycle_started = other.lifecycle_started;
    ownership = other.ownership;
    function_address = other.function_address;
    previous_widget = other.previous_widget;
    previous_widget_name = std::move(other.previous_widget_name);
    generation = std::move(other.generation);
    other.widget = nullptr;
    other.line_places.clear();
    other.lifecycle_started = false;
    other.function_address = BADADDR;
    other.previous_widget = nullptr;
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
    lifecycle_started = false;
    ownership = pseudocode_lifecycle::Ownership::user_owned;
    function_address = BADADDR;
    previous_widget = nullptr;
    previous_widget_name.clear();
    generation = {};
}

std::string Snapshot::text() const {
    std::string result;
    for (size_t index = 0; index < document.lines.size(); ++index) {
        if (index != 0) result.push_back('\n');
        result += document.lines[index];
    }
    return result;
}

void finish_generation_request(Snapshot& snapshot) {
    snapshot.generation.pre_generation_viewers.clear();
    snapshot.generation.action_accepted = false;
    snapshot.generation.pending = false;
    snapshot.generation.needs_generation = false;
}

void claim_created_for_cleanup(
        Snapshot& snapshot,
        const std::vector<TWidget*>& after_widgets,
        const std::vector<ViewerToken>& after,
        ViewerToken current_token,
        ea_t function_address) {
    const ViewerToken cleanup_token =
        pseudocode_lifecycle::select_created_for_cleanup(
            snapshot.generation.pre_generation_viewers, after, current_token);
    if (cleanup_token == 0) return;
    for (TWidget* widget : after_widgets) {
        if (viewer_token(widget) != cleanup_token) continue;
        snapshot.widget = widget;
        snapshot.widget_name = widget_title(widget);
        snapshot.ownership = pseudocode_lifecycle::Ownership::mcp_temporary;
        snapshot.function_address = function_address;
        return;
    }
}

TWidget* widget_for_token(
        const std::vector<TWidget*>& widgets,
        ViewerToken token) {
    for (TWidget* widget : widgets) {
        if (viewer_token(widget) == token) return widget;
    }
    return nullptr;
}

bool open(ea_t function_address,
          Snapshot& snapshot,
          std::string& error,
          OpenMode mode) {
    capture_previous_widget(snapshot);
    snapshot.generation.needs_generation = false;
    snapshot.generation.displayed_callee = false;
    snapshot.generation.displayed_wrapper = false;
    snapshot.generation.displayed_function_name.clear();
    snapshot.generation.displayed_function_address = BADADDR;
    snapshot.generation.code.clear();
    snapshot.generation.widget_titles.clear();
    snapshot.generation.listing_preview.clear();

    // A retry within one interactive operation should keep using its own
    // healthy viewer instead of generating another one.
    if (resolve_snapshot_widget(snapshot) != nullptr) {
        Snapshot current_listing;
        std::string read_error;
        if (read_widget(snapshot.widget, current_listing, read_error)
            && snapshot_matches_function(current_listing, function_address)) {
            replace_listing(snapshot, std::move(current_listing));
            snapshot.function_address = function_address;
            if (mode != OpenMode::reuse_existing) {
                activate_widget(snapshot.widget, true);
            }
            return true;
        }
        if (snapshot.ownership ==
                pseudocode_lifecycle::Ownership::mcp_temporary) {
            error = "The MCP-owned pseudocode viewer no longer displays the "
                    "requested function; clean it up before opening another";
            return false;
        }
    }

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

    if (pseudocode_teardown_pending()) {
        record_generation_failure(
            snapshot,
            error,
            pseudocode_identity::kCodeTeardownPending,
            function_address);
        return false;
    }

    snapshot.function_address = function_address;
    snapshot.generation.pre_generation_viewers =
        viewer_tokens(pseudocode_widgets());
    if (!activate_stable_idaview(function_address, error)) return false;
    snapshot.generation.needs_generation = true;
    return true;
}

bool submit_generation(Snapshot& snapshot, std::string& error) {
    if (!snapshot.generation.needs_generation) return true;
    if (snapshot.generation.pending) return true;

    const ea_t function_address = snapshot.function_address;
    if (pseudocode_teardown_pending()) {
        snapshot.generation.needs_generation = false;
        record_generation_failure(
            snapshot,
            error,
            pseudocode_identity::kCodeTeardownPending,
            function_address);
        return false;
    }

    if (!current_widget_is_disassembly()
        || !screen_is_requested_function(function_address)) {
        const std::string detail = current_widget_is_disassembly()
            ? "disassembly is not at the requested function"
            : "current widget is not disassembly";
        record_generation_failure(
            snapshot,
            error,
            pseudocode_identity::kCodeNotDisassembly,
            function_address,
            detail);
        return false;
    }

    snapshot.generation.pre_generation_viewers =
        viewer_tokens(pseudocode_widgets());

    // Unsupported architectures and per-function decompilation failures can
    // raise a modal ui_mbox from hx:GenPseudo. A modal left behind blocks the
    // next MCP UI request indefinitely, so dismiss it semantically through
    // the installed UI notification hook while the action is active.
    idasync::SuppressDialogs suppress_dialogs;
    snapshot.generation.action_accepted = process_ui_action("hx:GenPseudo");
    snapshot.generation.pending = true;
    snapshot.generation.needs_generation = false;
    if (!schedule_generation_barrier(snapshot, error)) return false;
    return true;
}

bool finish_open(ea_t function_address,
                 Snapshot& snapshot,
                 std::string& error,
                 FinishPolicy policy,
                 bool retry_identity) {
    if (!snapshot.generation.pending) {
        if (resolve_snapshot_widget(snapshot) == nullptr
            || !snapshot_matches_function(snapshot, function_address)) {
            error = "Pseudocode viewer disappeared before it could be read";
            return false;
        }
        return true;
    }

    const std::vector<TWidget*> after_widgets = pseudocode_widgets();
    const std::vector<ViewerToken> after = viewer_tokens(after_widgets);
    TWidget* exact_current = exact_current_pseudocode_widget();
    const ViewerToken current_token = viewer_token(exact_current);
    const auto callees = function_callees(function_address);
    const auto requested = requested_header(function_address);

    struct ReadCandidate {
        TWidget* widget = nullptr;
        Snapshot listing;
        bool readable = false;
        pseudocode_identity::ListingClassification classified;
    };
    std::vector<ReadCandidate> reads;
    reads.reserve(after_widgets.size());
    std::vector<pseudocode_lifecycle::Candidate> requested_candidates;
    std::vector<pseudocode_lifecycle::Candidate> callee_candidates;
    std::vector<pseudocode_lifecycle::Candidate> wrapper_candidates;
    requested_candidates.reserve(after_widgets.size());
    callee_candidates.reserve(after_widgets.size());
    wrapper_candidates.reserve(after_widgets.size());
    std::vector<std::string> preview_source;
    for (TWidget* widget : after_widgets) {
        ReadCandidate read;
        read.widget = widget;
        std::string read_error;
        read.readable = read_widget(widget, read.listing, read_error);
        if (read.readable) {
            read.classified = pseudocode_identity::classify_listing(
                read.listing.document, requested, callees);
            if (preview_source.empty()) {
                preview_source = pseudocode_identity::first_listing_lines(
                    read.listing.document);
            }
        }
        requested_candidates.push_back({
            viewer_token(widget),
            read.classified.kind == pseudocode_identity::ListingKind::requested,
        });
        callee_candidates.push_back({
            viewer_token(widget),
            read.classified.kind == pseudocode_identity::ListingKind::callee,
        });
        wrapper_candidates.push_back({
            viewer_token(widget),
            read.classified.kind == pseudocode_identity::ListingKind::wrapper,
        });
        reads.push_back(std::move(read));
    }

    snapshot.generation.widget_titles = collect_widget_titles(after_widgets);
    if (preview_source.empty()) {
        snapshot.generation.listing_preview = collect_listing_preview(
            prefer_new_or_current(
                after_widgets, snapshot.generation.pre_generation_viewers));
    } else {
        snapshot.generation.listing_preview = std::move(preview_source);
    }

    auto select = [&](const std::vector<pseudocode_lifecycle::Candidate>& pool)
            -> pseudocode_lifecycle::Selection {
        return pseudocode_lifecycle::select_generated(
            snapshot.generation.pre_generation_viewers, pool, current_token);
    };

    pseudocode_lifecycle::Selection selected = select(requested_candidates);
    bool displayed_callee = false;
    bool displayed_wrapper = false;
    if (!selected && policy == FinishPolicy::allow_callee) {
        selected = select(callee_candidates);
        displayed_callee = static_cast<bool>(selected);
    }
    if (!selected) {
        selected = select(wrapper_candidates);
        displayed_wrapper = static_cast<bool>(selected);
    }
    if (!selected && snapshot.generation.action_accepted
        && policy == FinishPolicy::allow_callee && retry_identity) {
        return false;
    }
    if (!selected && snapshot.generation.action_accepted
        && policy == FinishPolicy::exact_function) {
        const ViewerToken created = pseudocode_lifecycle::select_created_for_cleanup(
            snapshot.generation.pre_generation_viewers, after, current_token);
        if (created != 0) {
            selected = {
                created,
                pseudocode_lifecycle::Ownership::mcp_temporary,
            };
            for (const ReadCandidate& read : reads) {
                if (viewer_token(read.widget) != created) continue;
                displayed_callee = read.classified.kind ==
                    pseudocode_identity::ListingKind::callee;
                displayed_wrapper = read.classified.kind ==
                    pseudocode_identity::ListingKind::wrapper;
                break;
            }
        }
    }

    const bool allow_user_owned = policy == FinishPolicy::allow_callee;
    if (selected
        && selected.ownership !=
            pseudocode_lifecycle::Ownership::mcp_temporary
        && !allow_user_owned) {
        claim_created_for_cleanup(
            snapshot, after_widgets, after, current_token, function_address);
        record_generation_failure(
            snapshot,
            error,
            pseudocode_identity::kCodeIdentityMismatch,
            function_address,
            "generation selected a pre-existing user-owned viewer; refusing "
            "to repurpose or close it");
        finish_generation_request(snapshot);
        return false;
    }

    if (!selected) {
        claim_created_for_cleanup(
            snapshot, after_widgets, after, current_token, function_address);
        std::string detail;
        for (const ReadCandidate& read : reads) {
            if (read.classified.kind ==
                    pseudocode_identity::ListingKind::callee) {
                detail = callee_detail(read.classified.header);
                break;
            }
            if (detail.empty()
                && read.classified.kind ==
                    pseudocode_identity::ListingKind::wrapper) {
                detail = "listing is a unique-callee wrapper named "
                    + (read.classified.header.name.empty()
                        ? std::string("<unnamed>")
                        : read.classified.header.name);
            }
        }
        const char* code = snapshot.generation.action_accepted
            ? pseudocode_identity::kCodeIdentityMismatch
            : pseudocode_identity::kCodeActionRejected;
        record_generation_failure(
            snapshot, error, code, function_address, detail);
        finish_generation_request(snapshot);
        return false;
    }

    TWidget* selected_widget = widget_for_token(after_widgets, selected.token);
    if (selected_widget == nullptr) {
        finish_generation_request(snapshot);
        record_generation_failure(
            snapshot,
            error,
            pseudocode_identity::kCodeIdentityMismatch,
            function_address,
            "selected viewer disappeared");
        return false;
    }

    // Set ownership before replacing the listing so partial failures still
    // clean up a newly-created viewer.
    snapshot.widget = selected_widget;
    snapshot.widget_name = widget_title(selected_widget);
    snapshot.ownership = selected.ownership;
    snapshot.function_address = function_address;
    snapshot.generation.displayed_callee = displayed_callee;
    snapshot.generation.displayed_wrapper = displayed_wrapper;

    for (ReadCandidate& read : reads) {
        if (read.widget != selected_widget) continue;
        snapshot.generation.displayed_function_name =
            read.classified.header.name;
        snapshot.generation.displayed_function_address =
            read.classified.header.start_ea;
        if (displayed_callee || displayed_wrapper) {
            msg(
                "[MCP][pseudocode.open] hx:GenPseudo displayed %s %s at %s "
                "for requested %s at %s\n",
                displayed_callee ? "callee" : "wrapper",
                read.classified.header.name.empty()
                    ? "<unnamed>"
                    : read.classified.header.name.c_str(),
                utils::hex_str(read.classified.header.start_ea).c_str(),
                requested.name.empty() ? "<unnamed>" : requested.name.c_str(),
                utils::hex_str(function_address).c_str());
        }
        if (read.readable) {
            replace_listing(snapshot, std::move(read.listing));
            finish_generation_request(snapshot);
            return true;
        }
        break;
    }

    Snapshot listing;
    if (!read_widget(selected_widget, listing, error)) {
        error = "Pseudocode generation failed: " + error;
        finish_generation_request(snapshot);
        return false;
    }
    replace_listing(snapshot, std::move(listing));
    finish_generation_request(snapshot);
    return true;
}

bool open_generated(ea_t function_address,
                    Snapshot& snapshot,
                    std::string& error,
                    OpenMode mode,
                    FinishPolicy policy,
                    const UiRunner& run_on_main) {
    if (!run_on_main(
            [&](std::string& inner) {
                return open(function_address, snapshot, inner, mode);
            },
            error)) {
        return false;
    }

    if (snapshot.generation.needs_generation) {
        auto submit = [&](std::string& inner) {
            return submit_generation(snapshot, inner);
        };
        if (!run_on_main(submit, error)) {
            if (snapshot.generation.code ==
                    pseudocode_identity::kCodeNotDisassembly) {
                std::string activate_error;
                run_on_main(
                    [&](std::string& inner) {
                        return activate_stable_idaview(
                            function_address, inner);
                    },
                    activate_error);
                if (!run_on_main(submit, error)) return false;
            } else {
                return false;
            }
        }
    }

    if (snapshot.generation.pending) {
        if (!wait_for_generation(snapshot, 15.0, error)) return false;
    }

    // The idle barrier only signals that IDA yielded after F5. The cloud
    // decompiler can still be working, so wait on the MCP worker between reads.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(45);
    while (true) {
        const bool retry_identity = policy == FinishPolicy::allow_callee
            && std::chrono::steady_clock::now() < deadline;
        const bool opened = run_on_main(
            [function_address, &snapshot, policy, retry_identity](std::string& inner) {
                return finish_open(
                    function_address, snapshot, inner, policy, retry_identity);
            },
            error);
        if (opened || !retry_identity || !snapshot.generation.pending
            || !snapshot.generation.action_accepted || !error.empty()) {
            return opened;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

bool wait_for_generation(Snapshot& snapshot,
                         double timeout_seconds,
                         std::string& error) {
    const GenerationHandle handle = snapshot.generation.handle;
    if (handle == nullptr) return true;

    std::unique_lock<std::mutex> lock(handle->mutex);
    const bool signaled = handle->changed.wait_for(
        lock,
        std::chrono::duration<double>(timeout_seconds),
        [&handle]() {
            return handle->idle_barrier_complete
                || handle->idle_barrier_failed;
        });
    if (!signaled) {
        snapshot.generation.handle.reset();
        error = "Pseudocode generation timed out waiting for its idle-loop barrier";
        return false;
    }
    if (handle->idle_barrier_failed) {
        lock.unlock();
        snapshot.generation.handle.reset();
        error = "IDA rejected the pseudocode generation idle-loop barrier";
        return false;
    }
    lock.unlock();
    snapshot.generation.handle.reset();
    return true;
}

bool refresh(Snapshot& snapshot, std::string& error) {
    TWidget* widget = resolve_snapshot_widget(snapshot);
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
    replace_listing(snapshot, std::move(refreshed));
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
    TWidget* widget = resolve_snapshot_widget(snapshot);
    if (widget == nullptr) {
        error = "Pseudocode widget disappeared before the requested action";
        return false;
    }
    if (line >= snapshot.line_places.size()) {
        error = "Pseudocode cursor line is out of range";
        return false;
    }

    activate_widget(widget, true);
    if (!jumpto(widget,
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

bool prepare_cleanup(Snapshot& snapshot,
                     bool& needs_close,
                     std::string& error) {
    needs_close = false;
    if (!snapshot.lifecycle_started) {
        snapshot.clear();
        return true;
    }

    // Even when the generation barrier was rejected or timed out, this later
    // UI callback can still discover a viewer that appeared after the action.
    // Ignore the read result here; finish_open() retains unambiguous ownership
    // specifically so the finally path can close a partially-created viewer.
    if (snapshot.generation.pending) {
        std::string ignored_finish_error;
        finish_open(
            snapshot.function_address, snapshot, ignored_finish_error);
    }

    if (!pseudocode_lifecycle::should_close(snapshot.ownership)) {
        restore_previous_widget(snapshot);
        snapshot.clear();
        return true;
    }

    if (resolve_snapshot_widget(snapshot) == nullptr) {
        restore_previous_widget(snapshot);
        snapshot.clear();
        return true;
    }

    const ea_t address = snapshot.function_address == BADADDR
        ? get_screen_ea()
        : snapshot.function_address;
    if (!activate_stable_idaview(address, error)) return false;
    needs_close = true;
    return true;
}

bool close_temporary(Snapshot& snapshot,
                     WidgetCloseHandle& handle,
                     std::string& error) {
    if (!pseudocode_lifecycle::should_close(snapshot.ownership)) {
        error = "Refusing to close a user-owned pseudocode viewer";
        return false;
    }
    TWidget* widget = resolve_snapshot_widget(snapshot);
    if (widget == nullptr) {
        restore_previous_widget(snapshot);
        snapshot.clear();
        return true;
    }
    if (!ensure_lifecycle_hook(error)) return false;

    TWidget* current = get_current_widget();
    if (current == widget
        || (current != nullptr && get_widget_type(current) == BWN_PSEUDOCODE)) {
        error = "Refusing to close temporary pseudocode while it is still "
                "IDA's current view";
        return false;
    }

    auto state = std::make_shared<WidgetCloseState>();
    state->widget = widget;
    state->widget_name = snapshot.widget_name;
    state->restore_previous = true;
    state->previous_widget = snapshot.previous_widget;
    state->previous_widget_name = snapshot.previous_widget_name;
    {
        std::lock_guard<std::mutex> lock(g_close_state_mutex);
        if (g_active_close != nullptr) {
            error = "Another pseudocode widget teardown is still pending";
            return false;
        }
        g_active_close = state;
    }

    snapshot.clear();
    handle = state;
    close_widget(widget, WCLS_SAVE | WCLS_NO_CONTEXT);
    return true;
}

bool close_for_reopen(Snapshot& snapshot,
                      WidgetCloseHandle& handle,
                      std::string& error) {
    if (!pseudocode_lifecycle::should_close(snapshot.ownership)) {
        error = "Refusing persistence close on a user-owned pseudocode viewer";
        return false;
    }
    TWidget* widget = resolve_snapshot_widget(snapshot);
    if (widget == nullptr) {
        error = "Pseudocode widget disappeared before close";
        return false;
    }
    if (!ensure_lifecycle_hook(error)) return false;

    TWidget* current = get_current_widget();
    if (current == widget
        || (current != nullptr && get_widget_type(current) == BWN_PSEUDOCODE)) {
        error = "Refusing to close pseudocode while it is still IDA's current view";
        return false;
    }

    auto state = std::make_shared<WidgetCloseState>();
    state->widget = widget;
    state->widget_name = snapshot.widget_name;
    {
        std::lock_guard<std::mutex> lock(g_close_state_mutex);
        if (g_active_close != nullptr) {
            error = "Another pseudocode widget teardown is still pending";
            return false;
        }
        g_active_close = state;
    }

    const bool lifecycle_started = snapshot.lifecycle_started;
    TWidget* previous_widget = snapshot.previous_widget;
    std::string previous_widget_name = snapshot.previous_widget_name;
    snapshot.clear();
    // Persistence verification reopens before final cleanup. Preserve the
    // original user-active widget across the intermediate close/reopen.
    snapshot.lifecycle_started = lifecycle_started;
    snapshot.previous_widget = previous_widget;
    snapshot.previous_widget_name = std::move(previous_widget_name);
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

bool restore_after_close(const WidgetCloseHandle& handle,
                         std::string& error) {
    if (handle == nullptr) {
        error = "Pseudocode close restoration handle is missing";
        return false;
    }

    bool barrier_complete = false;
    bool restore_previous = false;
    TWidget* previous_widget = nullptr;
    std::string previous_widget_name;
    {
        std::lock_guard<std::mutex> lock(handle->mutex);
        barrier_complete = handle->idle_barrier_complete;
        restore_previous = handle->restore_previous;
        previous_widget = handle->previous_widget;
        previous_widget_name = handle->previous_widget_name;
    }
    if (!barrier_complete) {
        error = "Refusing to restore a widget before pseudocode teardown "
                "reached its idle-loop barrier";
        return false;
    }
    if (!restore_previous || previous_widget_name.empty()) return true;

    TWidget* resolved = find_widget(previous_widget_name.c_str());
    if (resolved == nullptr || resolved != previous_widget) {
        msg(
            "[MCP][pseudocode.lifecycle] previous widget disappeared: %s\n",
            previous_widget_name.c_str());
        return true;
    }

    activate_widget(resolved, true);
    msg(
        "[MCP][pseudocode.lifecycle] restored active widget: %s\n",
        previous_widget_name.c_str());
    return true;
}

} // namespace pseudocode_gui

#endif // !IDA_MCP_TESTING
