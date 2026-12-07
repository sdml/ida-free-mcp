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
#include <name.hpp>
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

namespace {

constexpr int kMaxPlaces = 50000;
constexpr int kMaxGeneratedLines = 5000;

// A substitute listing (callee or wrapper) that is still what the viewer
// showed before the jump is given this long to be replaced before it is
// accepted, so re-requesting a wrapper whose callee is displayed stays quick.
constexpr auto kPriorSubstituteWait = std::chrono::seconds(5);

std::timed_mutex g_operation_mutex;

// The pseudocode viewer the MCP created when none was open. It is kept open
// and preferred for later navigation so user viewers move less often.
TWidget* g_mcp_viewer = nullptr;
std::string g_mcp_viewer_name;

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
        msg("[MCP][pseudocode] generation idle barrier complete\n");
        return false;
    }

private:
    std::shared_ptr<GenerationState> state_;
};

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
    // IDA normally uses single-letter captions; include the natural rollover
    // forms so a viewer beyond Pseudocode-Z is still found.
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

/// Replace the snapshot's listing and widget with `listing`, keeping the
/// operation state (previous widget, requested function, generation status).
void replace_listing(Snapshot& destination, Snapshot&& listing) {
    const bool lifecycle_started = destination.lifecycle_started;
    const ea_t function_address = destination.function_address;
    TWidget* previous_widget = destination.previous_widget;
    std::string previous_widget_name = destination.previous_widget_name;
    Snapshot::GenerationStatus generation = destination.generation;
    destination = std::move(listing);
    destination.lifecycle_started = lifecycle_started;
    destination.function_address = function_address;
    destination.previous_widget = previous_widget;
    destination.previous_widget_name = std::move(previous_widget_name);
    destination.generation = std::move(generation);
}

/// Free the retained listing but keep the widget and operation state.
void drop_listing(Snapshot& snapshot) {
    for (place_t* place : snapshot.line_places) qfree(place);
    snapshot.line_places.clear();
    snapshot.document.lines.clear();
}

TWidget* resolve_widget(TWidget* widget, const std::string& name) {
    if (widget == nullptr) return nullptr;
    if (!name.empty()) {
        TWidget* resolved = find_widget(name.c_str());
        if (resolved == widget && is_pseudocode_widget(resolved)) return resolved;
    }
    // Titles should be available, but confirm an untitled pointer is still
    // in IDA's pseudocode-widget inventory before using it.
    for (TWidget* candidate : pseudocode_widgets()) {
        if (candidate == widget) return candidate;
    }
    return nullptr;
}

TWidget* resolve_snapshot_widget(const Snapshot& snapshot) {
    return resolve_widget(snapshot.widget, snapshot.widget_name);
}

TWidget* mcp_viewer() {
    TWidget* viewer = resolve_widget(g_mcp_viewer, g_mcp_viewer_name);
    if (viewer == nullptr) {
        g_mcp_viewer = nullptr;
        g_mcp_viewer_name.clear();
    }
    return viewer;
}

std::string widget_title(TWidget* widget);

/// Keep the MCP's viewer synchronized with a disassembly view, as a viewer
/// opened with F5 normally is, so navigating the disassembly also moves it.
/// A viewer already synced with any disassembly view is left as it is.
void ensure_synced_with_disassembly(TWidget* viewer) {
    if (viewer == nullptr) return;
    if (const synced_group_t* group = get_synced_group(viewer)) {
        for (const sync_source_t& source : *group) {
            if (!source.is_widget()) continue;
            TWidget* member = const_cast<TWidget*>(source.get_widget());
            if (member != viewer && member != nullptr
                && get_widget_type(member) == BWN_DISASM) {
                return;
            }
        }
    }
    TWidget* idaview = find_disassembly_widget();
    if (idaview == nullptr) return;
    const bool synced = sync_sources(sync_source_t(viewer), sync_source_t(idaview), true);
    msg("[MCP][pseudocode] %s %s with %s\n",
        synced ? "synchronized" : "could not synchronize",
        widget_title(viewer).c_str(),
        widget_title(idaview).c_str());
}

void restore_previous_widget(const Snapshot& snapshot) {
    if (!snapshot.lifecycle_started || snapshot.previous_widget_name.empty()) return;
    TWidget* previous = find_widget(snapshot.previous_widget_name.c_str());
    if (previous != nullptr && previous == snapshot.previous_widget) {
        activate_widget(previous, true);
    }
}

pseudocode_identity::FunctionHeader requested_header(ea_t function_address) {
    pseudocode_identity::FunctionHeader header;
    header.start_ea = function_address;
    qstring name;
    if (get_func_name(&name, function_address) > 0) {
        header.name = name.c_str();
    }
    if (get_short_name(&name, function_address) > 0) {
        const std::string short_name = name.c_str();
        header.short_name = utils::trim(short_name.substr(0, short_name.find('(')));
    }
    return header;
}

bool snapshot_matches_function(const Snapshot& snapshot, ea_t function_address) {
    return pseudocode_identity::headers_match(
        pseudocode_identity::parse_first_header(snapshot.document),
        requested_header(function_address));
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

/// The current pseudocode viewer first, then the rest, for diagnostics.
std::vector<TWidget*> current_first(const std::vector<TWidget*>& widgets) {
    TWidget* current = exact_current_pseudocode_widget();
    std::vector<TWidget*> ordered;
    if (current != nullptr) ordered.push_back(current);
    for (TWidget* widget : widgets) {
        if (widget != current) ordered.push_back(widget);
    }
    return ordered;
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
        current_first(widgets));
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

TWidget* widget_for_token(
        const std::vector<TWidget*>& widgets,
        ViewerToken token) {
    for (TWidget* widget : widgets) {
        if (viewer_token(widget) == token) return widget;
    }
    return nullptr;
}

void finish_generation_request(Snapshot& snapshot) {
    snapshot.generation.action_accepted = false;
    snapshot.generation.pending = false;
    snapshot.generation.needs_generation = false;
}

void record_displayed(Snapshot& snapshot,
                      const pseudocode_identity::ListingClassification& classified,
                      ea_t function_address) {
    const bool displayed_callee =
        classified.kind == pseudocode_identity::ListingKind::callee;
    const bool displayed_wrapper =
        classified.kind == pseudocode_identity::ListingKind::wrapper;
    snapshot.generation.displayed_callee = displayed_callee;
    snapshot.generation.displayed_wrapper = displayed_wrapper;
    snapshot.generation.displayed_function_name = classified.header.name;
    snapshot.generation.displayed_function_address = classified.header.start_ea;
    if (!displayed_callee && !displayed_wrapper) return;
    const auto requested = requested_header(function_address);
    msg(
        "[MCP][pseudocode.open] viewer displayed %s %s at %s for requested %s at %s\n",
        displayed_callee ? "callee" : "wrapper",
        classified.header.name.empty() ? "<unnamed>" : classified.header.name.c_str(),
        utils::hex_str(classified.header.start_ea).c_str(),
        requested.name.empty() ? "<unnamed>" : requested.name.c_str(),
        utils::hex_str(function_address).c_str());
}

std::string mismatch_detail(
        const pseudocode_identity::ListingClassification& classified) {
    if (classified.kind == pseudocode_identity::ListingKind::callee) {
        return callee_detail(classified.header);
    }
    if (classified.kind == pseudocode_identity::ListingKind::wrapper) {
        return "listing is a unique-callee wrapper named "
            + (classified.header.name.empty()
                ? std::string("<unnamed>")
                : classified.header.name);
    }
    return {};
}

bool finish_navigated(ea_t function_address,
                      Snapshot& snapshot,
                      std::string& error,
                      FinishPolicy policy,
                      bool retry_identity);

/// Finish a generation that created a viewer from a disassembly view.
bool finish_created(ea_t function_address,
                    Snapshot& snapshot,
                    std::string& error,
                    FinishPolicy policy,
                    bool retry_identity) {
    // No pseudocode viewer was open before hx:GenPseudo, so the one it
    // created is IDA's current pseudocode viewer, or else the only one open.
    TWidget* created = exact_current_pseudocode_widget();
    if (created == nullptr) {
        const std::vector<TWidget*> widgets = pseudocode_widgets();
        if (!widgets.empty()) created = widgets.front();
    }
    if (created == nullptr) {
        if (retry_identity && snapshot.generation.action_accepted) return false;
        const char* code = snapshot.generation.action_accepted
            ? pseudocode_identity::kCodeIdentityMismatch
            : pseudocode_identity::kCodeActionRejected;
        record_generation_failure(snapshot, error, code, function_address,
            "no pseudocode viewer appeared");
        finish_generation_request(snapshot);
        return false;
    }

    // Keep the created viewer even when its listing turns out wrong, so the
    // next call navigates it instead of generating another viewer.
    if (created != mcp_viewer()) {
        g_mcp_viewer = created;
        g_mcp_viewer_name = widget_title(created);
        ensure_synced_with_disassembly(created);
    }
    snapshot.widget = created;
    snapshot.widget_name = widget_title(created);
    return finish_navigated(function_address, snapshot, error, policy, retry_identity);
}

/// Finish a jump inside, or a regeneration of, the snapshot's viewer.
bool finish_navigated(ea_t function_address,
                      Snapshot& snapshot,
                      std::string& error,
                      FinishPolicy policy,
                      bool retry_identity) {
    TWidget* widget = resolve_snapshot_widget(snapshot);
    if (widget == nullptr) {
        record_generation_failure(snapshot, error,
            pseudocode_identity::kCodeIdentityMismatch, function_address,
            "the navigated pseudocode viewer was closed");
        finish_generation_request(snapshot);
        return false;
    }

    const bool can_wait = retry_identity && snapshot.generation.action_accepted;
    Snapshot listing;
    std::string read_error;
    if (!read_widget(widget, listing, read_error)) {
        if (can_wait) return false;
        record_generation_failure(snapshot, error,
            pseudocode_identity::kCodeIdentityMismatch, function_address, read_error);
        finish_generation_request(snapshot);
        return false;
    }

    const auto requested = requested_header(function_address);
    const auto classified = pseudocode_identity::classify_listing(
        listing.document, requested, function_callees(function_address));
    using pseudocode_identity::ListingKind;
    pseudocode_lifecycle::ListingMatch match = pseudocode_lifecycle::ListingMatch::other;
    if (classified.kind == ListingKind::requested) {
        match = pseudocode_lifecycle::ListingMatch::requested;
    } else if (classified.kind == ListingKind::wrapper
               || (classified.kind == ListingKind::callee
                   && policy == FinishPolicy::allow_callee)) {
        match = pseudocode_lifecycle::ListingMatch::substitute;
    }

    const auto& prior = snapshot.generation.prior_header;
    const bool has_prior = prior.start_ea != BADADDR || !prior.name.empty();
    const bool shows_prior = has_prior && pseudocode_identity::headers_match(
        pseudocode_identity::parse_first_header(listing.document), prior);
    const bool substitute_can_wait = can_wait
        && std::chrono::steady_clock::now() - snapshot.generation.submitted_at
            < kPriorSubstituteWait;
    const auto decision = pseudocode_lifecycle::judge_listing(
        match,
        shows_prior,
        match == pseudocode_lifecycle::ListingMatch::substitute
            ? substitute_can_wait
            : can_wait);

    if (decision == pseudocode_lifecycle::ListingDecision::wait) return false;

    if (decision == pseudocode_lifecycle::ListingDecision::fail) {
        std::string detail = mismatch_detail(classified);
        if (detail.empty() && shows_prior) {
            detail = "the viewer still shows the function it displayed before the jump";
        }
        const char* code = snapshot.generation.action_accepted
            ? pseudocode_identity::kCodeIdentityMismatch
            : pseudocode_identity::kCodeActionRejected;
        if (!snapshot.generation.action_accepted
            && snapshot.generation.kind == GenerationKind::navigate) {
            detail = "IDA rejected the jump inside the pseudocode viewer"
                + (detail.empty() ? std::string() : "; " + detail);
        }
        record_generation_failure(snapshot, error, code, function_address, detail);
        finish_generation_request(snapshot);
        return false;
    }

    record_displayed(snapshot, classified, function_address);
    replace_listing(snapshot, std::move(listing));
    finish_generation_request(snapshot);
    return true;
}

/// Re-activate whatever open() activated, for a second submit attempt.
bool reactivate_for_submit(Snapshot& snapshot, std::string& error) {
    if (snapshot.generation.kind == GenerationKind::create_from_disassembly) {
        return activate_stable_idaview(snapshot.function_address, error);
    }
    TWidget* widget = resolve_snapshot_widget(snapshot);
    if (widget == nullptr) {
        error = "The pseudocode viewer chosen for navigation was closed";
        return false;
    }
    activate_widget(widget, true);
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
      line_places(std::move(other.line_places)),
      lifecycle_started(other.lifecycle_started),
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

bool open(ea_t function_address,
          Snapshot& snapshot,
          std::string& error,
          OpenMode mode) {
    capture_previous_widget(snapshot);
    snapshot.generation = {};
    snapshot.function_address = function_address;

    // A viewer that already shows the function: the operation's own viewer
    // first, then any open one.
    TWidget* showing = nullptr;
    Snapshot listing;
    if (TWidget* own = resolve_snapshot_widget(snapshot)) {
        std::string read_error;
        if (read_widget(own, listing, read_error)
            && snapshot_matches_function(listing, function_address)) {
            showing = own;
        }
    }
    if (showing == nullptr) {
        for (TWidget* widget : pseudocode_widgets()) {
            Snapshot candidate;
            std::string read_error;
            if (read_widget(widget, candidate, read_error)
                && snapshot_matches_function(candidate, function_address)) {
                showing = widget;
                listing = std::move(candidate);
                break;
            }
        }
    }
    if (showing != nullptr) {
        replace_listing(snapshot, std::move(listing));
        if (mode == OpenMode::regenerate) {
            snapshot.generation.kind = GenerationKind::regenerate;
            snapshot.generation.prior_header = requested_header(function_address);
            snapshot.generation.needs_generation = true;
            activate_widget(showing, true);
        } else if (mode == OpenMode::interactive) {
            activate_widget(showing, true);
        }
        return true;
    }

    // Navigate an open viewer to the function.
    const std::vector<TWidget*> widgets = pseudocode_widgets();
    const ViewerToken target_token = pseudocode_lifecycle::choose_navigation_target(
        viewer_tokens(widgets),
        viewer_token(mcp_viewer()),
        viewer_token(exact_current_pseudocode_widget()));
    if (TWidget* target = widget_for_token(widgets, target_token)) {
        if (target == mcp_viewer()) ensure_synced_with_disassembly(target);
        Snapshot prior;
        std::string read_error;
        if (read_widget(target, prior, read_error)) {
            snapshot.generation.prior_header =
                pseudocode_identity::parse_first_header(prior.document);
        }
        drop_listing(snapshot);
        snapshot.widget = target;
        snapshot.widget_name = widget_title(target);
        snapshot.generation.kind = GenerationKind::navigate;
        snapshot.generation.needs_generation = true;
        activate_widget(target, true);
        return true;
    }

    // No pseudocode viewer is open: generate one from disassembly.
    drop_listing(snapshot);
    snapshot.widget = nullptr;
    snapshot.widget_name.clear();
    if (!activate_stable_idaview(function_address, error)) return false;
    snapshot.generation.kind = GenerationKind::create_from_disassembly;
    snapshot.generation.needs_generation = true;
    return true;
}

bool submit_generation(Snapshot& snapshot, std::string& error) {
    if (!snapshot.generation.needs_generation) return true;
    if (snapshot.generation.pending) return true;

    const ea_t function_address = snapshot.function_address;
    const GenerationKind kind = snapshot.generation.kind;
    if (kind == GenerationKind::create_from_disassembly) {
        if (!current_widget_is_disassembly()
            || !screen_is_requested_function(function_address)) {
            const std::string detail = current_widget_is_disassembly()
                ? "disassembly is not at the requested function"
                : "current widget is not disassembly";
            record_generation_failure(snapshot, error,
                pseudocode_identity::kCodeNotDisassembly, function_address, detail);
            return false;
        }
    } else {
        TWidget* target = resolve_snapshot_widget(snapshot);
        if (target == nullptr || get_current_widget() != target) {
            record_generation_failure(snapshot, error,
                pseudocode_identity::kCodeNotTargetPseudocode, function_address,
                target == nullptr
                    ? "the chosen pseudocode viewer was closed"
                    : "target viewer is " + snapshot.widget_name);
            return false;
        }
    }

    // Unsupported architectures and per-function decompilation failures can
    // raise a modal ui_mbox from the decompiler. A modal left behind blocks
    // the next MCP UI request indefinitely, so dismiss it semantically through
    // the installed UI notification hook while the action is active.
    idasync::SuppressDialogs suppress_dialogs;
    if (kind == GenerationKind::navigate) {
        // A jump while a pseudocode viewer is current is handled by that
        // viewer: it decompiles the target function in place.
        snapshot.generation.action_accepted =
            jumpto(function_address, -1, UIJMP_ACTIVATE);
    } else {
        // On a disassembly view hx:GenPseudo opens a viewer; inside a
        // pseudocode viewer it re-decompiles the displayed function.
        snapshot.generation.action_accepted = process_ui_action("hx:GenPseudo");
    }
    snapshot.generation.code.clear();
    snapshot.generation.submitted_at = std::chrono::steady_clock::now();
    snapshot.generation.pending = true;
    snapshot.generation.needs_generation = false;
    return schedule_generation_barrier(snapshot, error);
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
    if (snapshot.generation.kind == GenerationKind::create_from_disassembly) {
        return finish_created(function_address, snapshot, error, policy, retry_identity);
    }
    return finish_navigated(function_address, snapshot, error, policy, retry_identity);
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
            const std::string& code = snapshot.generation.code;
            if (code != pseudocode_identity::kCodeNotDisassembly
                && code != pseudocode_identity::kCodeNotTargetPseudocode) {
                return false;
            }
            // Activation can take one more UI turn to settle.
            std::string activate_error;
            run_on_main(
                [&](std::string& inner) {
                    return reactivate_for_submit(snapshot, inner);
                },
                activate_error);
            if (!run_on_main(submit, error)) return false;
        }
    }

    if (snapshot.generation.pending) {
        if (!wait_for_generation(snapshot, 15.0, error)) return false;
    }

    // The idle barrier only signals that IDA yielded after the action. The
    // cloud decompiler can still be working, so wait on the MCP worker
    // between reads.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(45);
    while (true) {
        const bool retry_identity = snapshot.generation.pending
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
    // Explicitly activate a concrete disassembly widget first; the next UI
    // turn verifies that this activation has settled before hx:GenPseudo.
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

void release(Snapshot& snapshot) {
    restore_previous_widget(snapshot);
    snapshot.clear();
}

} // namespace pseudocode_gui

#endif // !IDA_MCP_TESTING
