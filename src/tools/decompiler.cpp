#ifndef IDA_MCP_TESTING
#include "../ida_pre.h"
#endif

#include "registry.h"
#include "pseudocode_area_common.h"
#include "pseudocode_gui.h"
#include "../utils.h"

#ifndef IDA_MCP_TESTING
#include <funcs.hpp>
#include <kernwin.hpp>
#endif

#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>

using namespace mcp;

#ifndef IDA_MCP_TESTING

static bool g_debug = false;

static json tool_debug_mode(const json& params) {
    g_debug = params.value("enable", !g_debug);
    msg("[MCP] Debug mode: %s\n", g_debug ? "ON" : "OFF");
    return {{"debug", g_debug}};
}

static json tool_decompile_on_main(const json& params) {
    const std::string address_text = params.value("addr", "");

    try {
        const ea_t address = utils::parse_address(address_text);
        func_t* function = get_func(address);
        if (function == nullptr) {
            return {
                {"addr", address_text},
                {"ok", false},
                {"error", "No function at " + utils::hex_str(address)},
            };
        }

        pseudocode_gui::Snapshot snapshot;
        std::string error;
        if (!pseudocode_gui::open(function->start_ea, snapshot, error)) {
            return {
                {"addr", utils::hex_str(function->start_ea)},
                {"ok", false},
                {"error", error},
            };
        }

        return {
            {"addr", utils::hex_str(function->start_ea)},
            {"pseudocode", snapshot.text()},
            {"lines", snapshot.document.lines.size()},
            {"ok", true},
        };
    } catch (const std::exception& error) {
        return {
            {"addr", address_text},
            {"ok", false},
            {"error", std::string("Exception: ") + error.what()},
        };
    }
}

static json tool_decompile(const json& params) {
    // Take the shared pseudocode gate on the MCP worker, never in an IDA UI
    // callback. Local renaming holds the same gate across several callbacks.
    std::unique_lock<std::timed_mutex> lock(
        pseudocode_gui::operation_mutex(), std::defer_lock);
    if (!lock.try_lock_for(std::chrono::seconds(60))) {
        throw idasync::IDASyncError(
            "Timed out waiting for exclusive access to IDA's pseudocode UI");
    }
    json params_copy = params;
    return idasync::execute_on_main_thread(
        [params = std::move(params_copy)]() {
            return tool_decompile_on_main(params);
        }, nullptr, 60.0);
}

class IdaFreePseudocodeAreaBackend final
        : public pseudocode_area::Backend,
          public std::enable_shared_from_this<IdaFreePseudocodeAreaBackend> {
public:
    ~IdaFreePseudocodeAreaBackend() override {
        if (!snapshot_.line_places.empty()) {
            if (is_main_thread()) {
                snapshot_.clear();
            } else {
                msg(
                    "[MCP][pseudocode_area] UI unavailable during backend "
                    "destruction; abandoning %llu retained cursor places\n",
                    static_cast<unsigned long long>(snapshot_.line_places.size()));
                snapshot_.abandon();
            }
        }
    }

    void begin_item(size_t index, const json& item) {
        item_index_ = index;
        input_addr_ = string_field(item, "addr", "");
        action_ = string_field(item, "action", "");
        scope_ = string_field(item, "scope", "item");
        function_address_ = BADADDR;
        before_.lines.clear();
        trace("item start");
    }

    void finish_item() {
        if (!usable_) return;
        dispatch([](const std::shared_ptr<IdaFreePseudocodeAreaBackend>& self) {
            self->snapshot_.clear();
            return json::object();
        });
        before_.lines.clear();
        trace("item cleanup complete");
    }

    bool find_function(ea_t address, ea_t& function_address,
                       std::string& error) override {
        if (!usable_) {
            error = "IDA GUI backend is unavailable after a previous "
                    "main-thread dispatch failure";
            return false;
        }
        trace("function lookup request");
        const json response = dispatch([address](
                const std::shared_ptr<IdaFreePseudocodeAreaBackend>& self) {
            func_t* function = get_func(address);
            if (function == nullptr) {
                return json{
                    {"ok", false},
                    {"error", "Function not found at " + utils::hex_str(address)},
                };
            }
            self->function_address_ = function->start_ea;
            return json{
                {"ok", true},
                {"addr", utils::hex_str(function->start_ea)},
            };
        });
        if (!response.value("ok", false)) {
            error = response.value("error", "Function not found");
            return false;
        }
        function_address = function_address_;
        trace("function lookup complete", utils::hex_str(function_address));
        return true;
    }

    bool open_pseudocode(
            ea_t function_address,
            rename_tool::PseudocodeDocument& document,
            std::string& error) override {
        trace("pseudocode open request");
        const json response = dispatch([function_address](
                const std::shared_ptr<IdaFreePseudocodeAreaBackend>& self) {
            std::string open_error;
            const bool opened = pseudocode_gui::open(
                function_address, self->snapshot_, open_error);
            return json{{"ok", opened}, {"error", open_error}};
        });
        if (!response.value("ok", false)) {
            error = response.value("error", "Pseudocode generation failed");
            return false;
        }
        function_address_ = function_address;
        document = snapshot_.document;
        before_ = document;
        trace("pseudocode open complete",
              std::to_string(document.lines.size()) + " visible lines");
        return true;
    }

    pseudocode_area::SubmitResult submit(
            pseudocode_area::Action action,
            pseudocode_area::Scope scope,
            size_t line,
            size_t column) override {
        // Cursor movement must finish and return to IDA's event loop before
        // querying/invoking a cursor-sensitive action. Item actions use the
        // requested visible location; declarations actions use the semantic
        // declaration-block anchor selected by the common layer.
        trace("cursor placement request");
        const json positioned = dispatch([line, column](
                const std::shared_ptr<IdaFreePseudocodeAreaBackend>& self) {
            std::string cursor_error;
            const bool moved = pseudocode_gui::move_cursor(
                self->snapshot_, line, column, cursor_error);
            return json{{"ok", moved}, {"error", cursor_error}};
        });
        if (!positioned.value("ok", false)) {
            const std::string error =
                positioned.value("error", "Could not move the pseudocode cursor");
            trace("cursor placement failed", error);
            return {false, error};
        }
        trace("cursor placement complete");

        trace("action submission request");
        const json response = dispatch([action, scope](
                const std::shared_ptr<IdaFreePseudocodeAreaBackend>& self) {
            if (self->snapshot_.widget == nullptr
                || get_widget_type(self->snapshot_.widget) != BWN_PSEUDOCODE) {
                return json{
                    {"ok", false},
                    {"error", "Pseudocode widget disappeared before the requested action"},
                };
            }
            activate_widget(self->snapshot_.widget, true);

            const char* action_id = nullptr;
            if (scope == pseudocode_area::Scope::item) {
                action_id = action == pseudocode_area::Action::expand
                    ? "hx:ExpandItem"
                    : "hx:CollapseItem";
            } else {
                action_id = action == pseudocode_area::Action::expand
                    ? "hx:ExpandDecls"
                    : "hx:CollapseDecls";
            }

            qstring label;
            if (!get_action_label(&label, action_id)) {
                return json{
                    {"ok", false},
                    {"error", std::string("Pseudocode action is not registered: ") +
                        action_id},
                };
            }
            if (!process_ui_action(action_id)) {
                return json{
                    {"ok", false},
                    {"error", std::string("Pseudocode action is unavailable or not "
                        "applicable at the requested location: ") + action_id},
                };
            }
            return json{{"ok", true}, {"action_id", action_id}};
        });
        const bool submitted = response.value("ok", false);
        trace(
            submitted ? "action submission complete" : "action submission failed",
            submitted
                ? response.value("action_id", std::string())
                : response.value("error", std::string()));
        return {
            submitted,
            response.value("error", std::string()),
        };
    }

    bool refresh_pseudocode(
            rename_tool::PseudocodeDocument& document,
            std::string& error) override {
        // Each refresh is a separate UI request. Besides respecting IDA's
        // action dispatch rules, this gives the pseudocode widget event-loop
        // turns in which to rebuild its visible-line map.
        for (int attempt = 0; attempt < 4; ++attempt) {
            trace("refresh request", "attempt=" + std::to_string(attempt + 1));
            const json response = dispatch([](
                    const std::shared_ptr<IdaFreePseudocodeAreaBackend>& self) {
                std::string refresh_error;
                const bool refreshed = pseudocode_gui::refresh(
                    self->snapshot_, refresh_error);
                return json{{"ok", refreshed}, {"error", refresh_error}};
            });
            if (!response.value("ok", false)) {
                error = response.value(
                    "error", std::string("Pseudocode refresh failed"));
                return false;
            }
            document = snapshot_.document;
            if (document.lines != before_.lines) {
                trace("refresh complete",
                      std::to_string(document.lines.size()) + " visible lines");
                return true;
            }
        }

        // Return the unchanged document so the common verifier can report a
        // precise "submitted but produced no visible change" result.
        document = snapshot_.document;
        trace("refresh complete", "no visible change after 4 attempts");
        return true;
    }

private:
    using MainOperation = std::function<json(
        const std::shared_ptr<IdaFreePseudocodeAreaBackend>&)>;

    json dispatch(MainOperation operation) {
        const std::shared_ptr<IdaFreePseudocodeAreaBackend> self =
            shared_from_this();
        try {
            return idasync::execute_on_main_thread(
                [self, operation = std::move(operation)]() {
                    return operation(self);
                },
                nullptr,
                60.0);
        } catch (const idasync::IDASyncError& exception) {
            usable_ = false;
            trace("UI dispatch failed", exception.what());
            throw;
        }
    }

    static std::string string_field(
            const json& item,
            const char* field,
            const char* fallback) {
        if (!item.is_object()) return fallback;
        const auto value = item.find(field);
        return value != item.end() && value->is_string()
            ? value->get<std::string>()
            : std::string(fallback);
    }

    void trace(const std::string& stage,
               const std::string& detail = {}) const {
        msg(
            "[MCP][pseudocode_area][item=%llu][addr=%s][%s %s] %s%s%s\n",
            static_cast<unsigned long long>(item_index_),
            input_addr_.empty() ? "<unset>" : input_addr_.c_str(),
            action_.empty() ? "<unset>" : action_.c_str(),
            scope_.empty() ? "<unset>" : scope_.c_str(),
            stage.c_str(),
            detail.empty() ? "" : ": ",
            detail.c_str());
    }

    bool usable_ = true;
    size_t item_index_ = 0;
    ea_t function_address_ = BADADDR;
    std::string input_addr_;
    std::string action_;
    std::string scope_;
    rename_tool::PseudocodeDocument before_;
    pseudocode_gui::Snapshot snapshot_;
};

static json tool_pseudocode_area(const json& params) {
    if (!params.is_object()) {
        throw std::invalid_argument(
            "Malformed pseudocode_area input: expected an object");
    }
    for (auto it = params.begin(); it != params.end(); ++it) {
        if (it.key() != "items") {
            throw std::invalid_argument(
                "Unsupported pseudocode_area field: '" + it.key() + "'");
        }
    }
    const auto items_it = params.find("items");
    if (items_it == params.end()) {
        throw std::invalid_argument(
            "Malformed pseudocode_area input: missing required 'items'");
    }

    json items;
    if (items_it->is_object()) {
        items = json::array({*items_it});
    } else if (items_it->is_array() && !items_it->empty()) {
        items = *items_it;
    } else {
        throw std::invalid_argument(
            "Malformed pseudocode_area input: 'items' must be a non-empty "
            "object or array");
    }

    std::unique_lock<std::timed_mutex> lock(
        pseudocode_gui::operation_mutex(), std::defer_lock);
    if (!lock.try_lock_for(std::chrono::seconds(60))) {
        throw idasync::IDASyncError(
            "Timed out waiting for exclusive access to IDA's pseudocode UI");
    }

    const auto backend = std::make_shared<IdaFreePseudocodeAreaBackend>();
    json results = json::array();
    for (size_t index = 0; index < items.size(); ++index) {
        const json& item = items[index];
        backend->begin_item(index, item);
        json result;
        try {
            result = pseudocode_area::apply(item, *backend);
        } catch (const std::exception& exception) {
            result = {
                {"ok", false},
                {"backend", "ida_free_gui"},
                {"submitted", false},
                {"changed", false},
                {"verified", false},
                {"error", exception.what()},
            };
        } catch (...) {
            result = {
                {"ok", false},
                {"backend", "ida_free_gui"},
                {"submitted", false},
                {"changed", false},
                {"verified", false},
                {"error", "Unknown pseudocode area exception"},
            };
        }

        try {
            backend->finish_item();
        } catch (const std::exception& exception) {
            result["ok"] = false;
            const std::string cleanup_error =
                "Pseudocode area cleanup failed: " + std::string(exception.what());
            if (result.contains("error") && result["error"].is_string()) {
                result["error"] =
                    result["error"].get<std::string>() + "; " + cleanup_error;
            } else {
                result["error"] = cleanup_error;
            }
        }
        results.push_back(std::move(result));
    }
    return results;
}

#endif // !IDA_MCP_TESTING

void register_decompiler_tools(McpProtocol& mcp) {
#ifndef IDA_MCP_TESTING
    mcp.register_tool(
        {"debug_mode",
         "Toggle debug/verbose logging to IDA's console",
         SchemaBuilder()
             .bool_prop("enable", "Enable (true) or disable (false) debug logging")
             .build()},
        ida_sync_tool(tool_debug_mode)
    );

    mcp.register_tool(
        {"decompile",
         "Generate and read function pseudocode in IDA Free through the hx:GenPseudo GUI action "
         "and ordinary custom-viewer APIs.",
         SchemaBuilder()
             .string_prop("addr", "Function address (hex or decimal)")
             .build()},
        tool_decompile
    );

    mcp.register_tool(
        {"pseudocode_area",
         "Expand or collapse visible IDA Free pseudocode ctree items or the declarations "
         "section through registered GUI actions. Item scope uses a one-based visible "
         "line and optional column. Each result includes the refreshed visible pseudocode.",
         pseudocode_area::input_schema()},
        // Orchestration stays on the MCP worker so opening, submitting one UI
        // action, and refreshing happen in separate main-thread requests.
        tool_pseudocode_area
    );
#endif
}
