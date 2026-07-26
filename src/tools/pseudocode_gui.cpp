#ifndef IDA_MCP_TESTING
#include "../ida_pre.h"
#endif

#include "pseudocode_gui.h"

#ifndef IDA_MCP_TESTING

#include <funcs.hpp>
#include <lines.hpp>
#include <netnode.hpp>
#include <moves.hpp>

#include <algorithm>
#include <utility>

namespace pseudocode_gui {
namespace {

constexpr int kMaxPlaces = 50000;
constexpr int kMaxGeneratedLines = 5000;

std::timed_mutex g_operation_mutex;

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
    const ea_t screen_address = get_screen_ea();
    func_t* screen_function = get_func(screen_address);
    if (screen_function != nullptr && screen_function->start_ea == function_address) {
        return true;
    }

    qstring function_name;
    if (get_func_name(&function_name, function_address) <= 0) return false;
    return rename_tool::contains_identifier(
        snapshot.document, std::string(function_name.c_str()));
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

bool open(ea_t function_address, Snapshot& snapshot, std::string& error) {
    jumpto(function_address);
    bool generated = process_ui_action("hx:GenPseudo");
    if (!generated) {
        // Desktop restoration can leave a valid pseudocode widget visible
        // before hx:GenPseudo's action context is enabled. Semantically
        // reactivate that widget and retry once. If the action is still
        // unavailable, reuse the restored widget only after proving that it
        // displays the requested function.
        TWidget* restored = current_pseudocode_widget();
        if (restored != nullptr) {
            activate_widget(restored, true);
            jumpto(function_address);
            generated = process_ui_action("hx:GenPseudo");
            if (!generated) {
                Snapshot candidate;
                std::string read_error;
                if (read_widget(restored, candidate, read_error)
                    && snapshot_matches_function(candidate, function_address)) {
                    snapshot = std::move(candidate);
                    return true;
                }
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

void close_for_reopen(Snapshot& snapshot) {
    if (is_pseudocode_widget(snapshot.widget)) {
        close_widget(snapshot.widget, WCLS_SAVE);
    }
    snapshot.clear();
}

} // namespace pseudocode_gui

#endif // !IDA_MCP_TESTING
