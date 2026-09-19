#ifndef IDA_MCP_TESTING
#include "../ida_pre.h"
#endif

#include "registry.h"
#include "pseudocode_area_common.h"
#include "pseudocode_comment_common.h"
#include "pseudocode_gui.h"
#include "../dialog_suppress.h"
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

struct DecompileCallState {
    pseudocode_gui::Snapshot snapshot;
    pseudocode_gui::WidgetCloseHandle close_handle;
    ea_t function_address = BADADDR;
    std::string address_text;

    ~DecompileCallState() {
        if (snapshot.line_places.empty()) return;
        if (is_main_thread()) {
            snapshot.clear();
        } else {
            msg(
                "[MCP][decompile] UI unavailable during state destruction; "
                "abandoning %llu retained cursor places\n",
                static_cast<unsigned long long>(snapshot.line_places.size()));
            snapshot.abandon();
        }
    }
};

static json tool_debug_mode(const json& params) {
    g_debug = params.value("enable", !g_debug);
    msg("[MCP] Debug mode: %s\n", g_debug ? "ON" : "OFF");
    return {{"debug", g_debug}};
}

static json tool_decompile_resolve_on_main(
        const json& params,
        const std::shared_ptr<DecompileCallState>& state) {
    const std::string address_text = params.value("addr", "");
    state->address_text = address_text;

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

        state->function_address = function->start_ea;
        return {
            {"ok", true},
            {"addr", utils::hex_str(function->start_ea)},
        };
    } catch (const std::exception& error) {
        return {
            {"addr", address_text},
            {"ok", false},
            {"error", std::string("Exception: ") + error.what()},
        };
    }
}

static void add_generation_diagnostics(
        json& result,
        const pseudocode_gui::Snapshot& snapshot) {
    if (!snapshot.generation.code.empty()) {
        result["code"] = snapshot.generation.code;
    }
    if (!snapshot.generation.widget_titles.empty()) {
        result["widget_titles"] = snapshot.generation.widget_titles;
    }
    if (!snapshot.generation.listing_preview.empty()) {
        result["listing_preview"] = snapshot.generation.listing_preview;
    }
}

static json decompile_result_from_snapshot(
        const std::shared_ptr<DecompileCallState>& state,
        bool ok,
        const std::string& error) {
    json result = {
        {"addr", state->function_address == BADADDR
            ? state->address_text
            : utils::hex_str(state->function_address)},
        {"ok", ok},
    };
    if (ok) {
        result["pseudocode"] = state->snapshot.text();
        result["lines"] = state->snapshot.document.lines.size();
        if (state->snapshot.generation.displayed_callee) {
            result["displayed"] = "callee";
            result["displayed_name"] =
                state->snapshot.generation.displayed_function_name;
            result["displayed_addr"] = utils::hex_str(
                state->snapshot.generation.displayed_function_address);
        } else if (state->snapshot.generation.displayed_wrapper) {
            result["displayed"] = "wrapper";
            result["displayed_name"] =
                state->snapshot.generation.displayed_function_name;
            if (state->snapshot.generation.displayed_function_address
                    != BADADDR) {
                result["displayed_addr"] = utils::hex_str(
                    state->snapshot.generation.displayed_function_address);
            }
        } else {
            result["displayed"] = "requested";
        }
    } else {
        result["error"] = error;
        add_generation_diagnostics(result, state->snapshot);
    }
    return result;
}

static bool run_decompile_on_main(
        const pseudocode_gui::UiCallback& callback,
        std::string& error) {
    const json result = idasync::execute_on_main_thread(
        [callback]() {
            std::string inner_error;
            const bool ok = callback(inner_error);
            return json{{"ok", ok}, {"error", inner_error}};
        },
        nullptr,
        60.0);
    error = result.value("error", std::string());
    return result.value("ok", false);
}

static bool cleanup_decompile(
        const std::shared_ptr<DecompileCallState>& state,
        std::string& error) {
    std::string generation_error;
    const bool generation_settled = pseudocode_gui::wait_for_generation(
        state->snapshot, 15.0, generation_error);
    const json prepared = idasync::execute_on_main_thread(
        [state]() {
            bool needs_close = false;
            std::string cleanup_error;
            const bool ok = pseudocode_gui::prepare_cleanup(
                state->snapshot, needs_close, cleanup_error);
            return json{
                {"ok", ok},
                {"needs_close", needs_close},
                {"error", cleanup_error},
            };
        }, nullptr, 60.0);
    if (!prepared.value("ok", false)) {
        error = prepared.value(
            "error", std::string("Could not prepare pseudocode cleanup"));
        return false;
    }
    if (!prepared.value("needs_close", false)) {
        if (!generation_settled) error = generation_error;
        return generation_settled;
    }

    const json submitted = idasync::execute_on_main_thread(
        [state]() {
            std::string cleanup_error;
            const bool ok = pseudocode_gui::close_temporary(
                state->snapshot, state->close_handle, cleanup_error);
            return json{{"ok", ok}, {"error", cleanup_error}};
        }, nullptr, 60.0);
    if (!submitted.value("ok", false)) {
        error = submitted.value(
            "error", std::string("Could not close temporary pseudocode"));
        return false;
    }
    if (!pseudocode_gui::wait_for_close(state->close_handle, 15.0, error)) {
        return false;
    }
    const json restored = idasync::execute_on_main_thread(
        [state]() {
            std::string restore_error;
            const bool ok = pseudocode_gui::restore_after_close(
                state->close_handle, restore_error);
            return json{{"ok", ok}, {"error", restore_error}};
        }, nullptr, 60.0);
    if (!restored.value("ok", false)) {
        error = restored.value(
            "error", std::string("Could not restore the previous IDA widget"));
        return false;
    }
    state->close_handle.reset();
    if (!generation_settled) error = generation_error;
    return generation_settled;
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
    const auto state = std::make_shared<DecompileCallState>();
    json result;
    try {
        json params_copy = params;
        result = idasync::execute_on_main_thread(
            [params = std::move(params_copy), state]() {
                return tool_decompile_resolve_on_main(params, state);
            }, nullptr, 60.0);
        if (result.value("ok", false)) {
            std::string generation_error;
            const bool opened = pseudocode_gui::open_generated(
                state->function_address,
                state->snapshot,
                generation_error,
                pseudocode_gui::OpenMode::reuse_existing,
                pseudocode_gui::FinishPolicy::allow_callee,
                run_decompile_on_main);
            result = decompile_result_from_snapshot(
                state, opened, generation_error);
        }
    } catch (const std::exception& exception) {
        result = {
            {"addr", params.value("addr", std::string())},
            {"ok", false},
            {"error", std::string("Exception: ") + exception.what()},
        };
    }

    std::string cleanup_error;
    try {
        if (!cleanup_decompile(state, cleanup_error)) {
            const std::string prefix = result.value("ok", false)
                ? std::string()
                : result.value("error", std::string()) + "; ";
            result["ok"] = false;
            result["error"] = prefix +
                "Pseudocode viewer cleanup failed: " + cleanup_error;
        }
    } catch (const std::exception& exception) {
        const std::string prefix = result.value("ok", false)
            ? std::string()
            : result.value("error", std::string()) + "; ";
        result["ok"] = false;
        result["error"] = prefix +
            "Pseudocode viewer cleanup exception: " + exception.what();
    }
    return result;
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
        std::string generation_error;
        if (!pseudocode_gui::wait_for_generation(
                snapshot_, 15.0, generation_error)) {
            throw std::runtime_error(generation_error);
        }
        const json prepared = dispatch([](
                const std::shared_ptr<IdaFreePseudocodeAreaBackend>& self) {
            bool needs_close = false;
            std::string cleanup_error;
            const bool ok = pseudocode_gui::prepare_cleanup(
                self->snapshot_, needs_close, cleanup_error);
            return json{
                {"ok", ok},
                {"needs_close", needs_close},
                {"error", cleanup_error},
            };
        });
        if (!prepared.value("ok", false)) {
            throw std::runtime_error(prepared.value(
                "error", std::string("Could not prepare pseudocode cleanup")));
        }
        if (prepared.value("needs_close", false)) {
            const json submitted = dispatch([](
                    const std::shared_ptr<IdaFreePseudocodeAreaBackend>& self) {
                std::string cleanup_error;
                const bool ok = pseudocode_gui::close_temporary(
                    self->snapshot_, self->close_handle_, cleanup_error);
                return json{{"ok", ok}, {"error", cleanup_error}};
            });
            if (!submitted.value("ok", false)) {
                throw std::runtime_error(submitted.value(
                    "error", std::string("Could not close temporary pseudocode")));
            }
            std::string wait_error;
            if (!pseudocode_gui::wait_for_close(
                    close_handle_, 15.0, wait_error)) {
                throw std::runtime_error(wait_error);
            }
            const json restored = dispatch([](
                    const std::shared_ptr<IdaFreePseudocodeAreaBackend>& self) {
                std::string restore_error;
                const bool ok = pseudocode_gui::restore_after_close(
                    self->close_handle_, restore_error);
                return json{{"ok", ok}, {"error", restore_error}};
            });
            if (!restored.value("ok", false)) {
                throw std::runtime_error(restored.value(
                    "error", std::string("Could not restore the previous IDA widget")));
            }
            close_handle_.reset();
        }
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
        const auto run_on_main = [this](
                const pseudocode_gui::UiCallback& callback,
                std::string& inner_error) {
            const json response = dispatch([&callback](
                    const std::shared_ptr<IdaFreePseudocodeAreaBackend>&) {
                std::string callback_error;
                const bool ok = callback(callback_error);
                return json{{"ok", ok}, {"error", callback_error}};
            });
            inner_error = response.value("error", std::string());
            return response.value("ok", false);
        };
        if (!pseudocode_gui::open_generated(
                function_address,
                snapshot_,
                error,
                pseudocode_gui::OpenMode::temporary,
                pseudocode_gui::FinishPolicy::exact_function,
                run_on_main)) {
            if (error.empty()) error = "Pseudocode generation failed";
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
    pseudocode_gui::WidgetCloseHandle close_handle_;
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

class IdaFreePseudocodeCommentBackend final
        : public pseudocode_comment::Backend,
          public std::enable_shared_from_this<IdaFreePseudocodeCommentBackend> {
public:
    ~IdaFreePseudocodeCommentBackend() override {
        if (!snapshot_.line_places.empty()) {
            if (is_main_thread()) {
                snapshot_.clear();
            } else {
                msg(
                    "[MCP][pseudocode_comment] UI unavailable during backend "
                    "destruction; abandoning %llu retained cursor places\n",
                    static_cast<unsigned long long>(snapshot_.line_places.size()));
                snapshot_.abandon();
            }
        }
    }

    void begin_item(size_t index, const json& item) {
        item_index_ = index;
        input_addr_ = string_field(item, "addr", "");
        kind_ = string_field(item, "kind", "line");
        comment_ = string_field(item, "comment", "");
        function_address_ = BADADDR;
        trace("item start");
    }

    void finish_item() {
        if (!usable_) return;
        std::string generation_error;
        if (!pseudocode_gui::wait_for_generation(
                snapshot_, 15.0, generation_error)) {
            throw std::runtime_error(generation_error);
        }
        const json prepared = dispatch([](
                const std::shared_ptr<IdaFreePseudocodeCommentBackend>& self) {
            bool needs_close = false;
            std::string cleanup_error;
            const bool ok = pseudocode_gui::prepare_cleanup(
                self->snapshot_, needs_close, cleanup_error);
            return json{
                {"ok", ok},
                {"needs_close", needs_close},
                {"error", cleanup_error},
            };
        });
        if (!prepared.value("ok", false)) {
            throw std::runtime_error(prepared.value(
                "error", std::string("Could not prepare pseudocode cleanup")));
        }
        if (prepared.value("needs_close", false)) {
            const json submitted = dispatch([](
                    const std::shared_ptr<IdaFreePseudocodeCommentBackend>& self) {
                std::string cleanup_error;
                const bool ok = pseudocode_gui::close_temporary(
                    self->snapshot_, self->close_handle_, cleanup_error);
                return json{{"ok", ok}, {"error", cleanup_error}};
            });
            if (!submitted.value("ok", false)) {
                throw std::runtime_error(submitted.value(
                    "error", std::string("Could not close temporary pseudocode")));
            }
            std::string wait_error;
            if (!pseudocode_gui::wait_for_close(
                    close_handle_, 15.0, wait_error)) {
                throw std::runtime_error(wait_error);
            }
            const json restored = dispatch([](
                    const std::shared_ptr<IdaFreePseudocodeCommentBackend>& self) {
                std::string restore_error;
                const bool ok = pseudocode_gui::restore_after_close(
                    self->close_handle_, restore_error);
                return json{{"ok", ok}, {"error", restore_error}};
            });
            if (!restored.value("ok", false)) {
                throw std::runtime_error(restored.value(
                    "error", std::string("Could not restore the previous IDA widget")));
            }
            close_handle_.reset();
        }
        trace("item cleanup complete");
    }

    void report_stage(const std::string& stage,
                      const std::string& detail) override {
        trace(stage, detail);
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
                const std::shared_ptr<IdaFreePseudocodeCommentBackend>& self) {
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
        if (!open_generated_viewer(
                function_address,
                pseudocode_gui::OpenMode::temporary,
                error)) {
            if (error.empty()) error = "Pseudocode generation failed";
            return false;
        }
        function_address_ = function_address;
        document = snapshot_.document;
        trace("pseudocode open complete",
              std::to_string(document.lines.size()) + " visible lines");
        return true;
    }

    pseudocode_comment::SubmitResult submit(
            pseudocode_comment::Kind kind,
            size_t line,
            size_t column,
            const std::string& comment) override {
        trace("cursor placement request");
        const json positioned = dispatch([line, column](
                const std::shared_ptr<IdaFreePseudocodeCommentBackend>& self) {
            std::string cursor_error;
            const bool moved = pseudocode_gui::move_cursor(
                self->snapshot_, line, column, cursor_error);
            return json{{"ok", moved}, {"error", cursor_error}};
        });
        if (!positioned.value("ok", false)) {
            const std::string error =
                positioned.value("error", "Could not move the pseudocode cursor");
            trace("cursor placement failed", error);
            return {false, false, error};
        }
        trace("cursor placement complete");

        trace("action submission request");
        const json response = dispatch([kind, comment](
                const std::shared_ptr<IdaFreePseudocodeCommentBackend>& self) {
            if (self->snapshot_.widget == nullptr
                || get_widget_type(self->snapshot_.widget) != BWN_PSEUDOCODE) {
                return json{
                    {"ok", false},
                    {"prompt_seen", false},
                    {"error", "Pseudocode widget disappeared before the requested action"},
                };
            }
            activate_widget(self->snapshot_.widget, true);

            const char* action_id = kind == pseudocode_comment::Kind::block
                ? "hx:EditBlockCmt"
                : "hx:EditCmt";

            qstring label;
            if (!get_action_label(&label, action_id)) {
                return json{
                    {"ok", false},
                    {"prompt_seen", false},
                    {"error", std::string("Pseudocode comment action is not registered: ") +
                        action_id},
                };
            }

            idasync::CommentDialogInput dialog(comment);
            if (!process_ui_action(action_id)) {
                return json{
                    {"ok", false},
                    {"prompt_seen", dialog.prompt_seen()},
                    {"error", std::string("Pseudocode comment action is unavailable or not "
                        "applicable at the requested location: ") + action_id},
                };
            }
            if (!dialog.prompt_seen()) {
                return json{
                    {"ok", false},
                    {"prompt_seen", false},
                    {"error", std::string("Pseudocode comment dialog not found after invoking ") +
                        action_id},
                };
            }
            return json{
                {"ok", true},
                {"prompt_seen", true},
                {"action_id", action_id},
            };
        });
        const bool submitted = response.value("ok", false);
        const bool prompt_seen = response.value("prompt_seen", false);
        trace(
            submitted ? "action submission complete" : "action submission failed",
            submitted
                ? response.value("action_id", std::string())
                : response.value("error", std::string()));
        return {
            submitted,
            prompt_seen,
            response.value("error", std::string()),
        };
    }

    bool refresh_pseudocode(
            rename_tool::PseudocodeDocument& document,
            std::string& error) override {
        const json response = dispatch([](
                const std::shared_ptr<IdaFreePseudocodeCommentBackend>& self) {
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
        return true;
    }

    bool reopen_pseudocode(
            ea_t function_address,
            rename_tool::PseudocodeDocument& document,
            std::string& error) override {
        trace("batch verification pseudocode open request",
              utils::hex_str(function_address));
        std::string generation_error;
        if (!open_generated_viewer(
                function_address,
                pseudocode_gui::OpenMode::temporary,
                generation_error)) {
            error = "Could not prepare pseudocode for persistence verification: "
                + (generation_error.empty()
                    ? std::string("unknown error")
                    : generation_error);
            trace("batch verification preparation failed", error);
            return false;
        }
        function_address_ = function_address;

        trace("stable IDA view activation request");
        const json stabilized = dispatch([function_address](
                const std::shared_ptr<IdaFreePseudocodeCommentBackend>&) {
            std::string stable_error;
            const bool stable = pseudocode_gui::activate_stable_idaview(
                function_address, stable_error);
            return json{{"ok", stable}, {"error", stable_error}};
        });
        if (!stabilized.value("ok", false)) {
            error = stabilized.value(
                "error", std::string("Could not activate a stable IDA view"));
            trace("stable IDA view activation failed", error);
            return false;
        }
        trace("stable IDA view activation complete");

        trace("pseudocode close request");
        const json close_started = dispatch([](
                const std::shared_ptr<IdaFreePseudocodeCommentBackend>& self) {
            std::string close_error;
            const bool closing = pseudocode_gui::close_for_reopen(
                self->snapshot_, self->close_handle_, close_error);
            return json{{"ok", closing}, {"error", close_error}};
        });
        if (!close_started.value("ok", false)) {
            error = close_started.value(
                "error", std::string("Could not close pseudocode safely"));
            trace("pseudocode close failed", error);
            return false;
        }
        trace("pseudocode close submitted");

        trace("pseudocode teardown wait request");
        if (!pseudocode_gui::wait_for_close(close_handle_, 15.0, error)) {
            trace("pseudocode teardown wait failed", error);
            return false;
        }
        close_handle_.reset();
        trace("pseudocode teardown quiescent");

        trace("pseudocode reopen request");
        generation_error.clear();
        if (!open_generated_viewer(
                function_address,
                pseudocode_gui::OpenMode::force_generate,
                generation_error)) {
            error = "Could not reopen pseudocode: " +
                (generation_error.empty()
                    ? std::string("unknown error")
                    : generation_error);
            trace("pseudocode reopen failed", error);
            return false;
        }
        document = snapshot_.document;
        trace("pseudocode reopen complete",
              std::to_string(document.lines.size()) + " lines");
        return true;
    }

private:
    using MainOperation = std::function<json(
        const std::shared_ptr<IdaFreePseudocodeCommentBackend>&)>;

    json dispatch(MainOperation operation) {
        const std::shared_ptr<IdaFreePseudocodeCommentBackend> self =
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

    bool open_generated_viewer(
            ea_t function_address,
            pseudocode_gui::OpenMode mode,
            std::string& error) {
        const auto run_on_main = [this](
                const pseudocode_gui::UiCallback& callback,
                std::string& inner_error) {
            const json response = dispatch([&callback](
                    const std::shared_ptr<IdaFreePseudocodeCommentBackend>&) {
                std::string callback_error;
                const bool ok = callback(callback_error);
                return json{{"ok", ok}, {"error", callback_error}};
            });
            inner_error = response.value("error", std::string());
            return response.value("ok", false);
        };
        return pseudocode_gui::open_generated(
            function_address,
            snapshot_,
            error,
            mode,
            pseudocode_gui::FinishPolicy::exact_function,
            run_on_main);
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
            "[MCP][pseudocode_comment][item=%llu][addr=%s][%s] %s%s%s\n",
            static_cast<unsigned long long>(item_index_),
            input_addr_.empty() ? "<unset>" : input_addr_.c_str(),
            kind_.empty() ? "<unset>" : kind_.c_str(),
            stage.c_str(),
            detail.empty() ? "" : ": ",
            detail.c_str());
    }

    bool usable_ = true;
    size_t item_index_ = 0;
    ea_t function_address_ = BADADDR;
    std::string input_addr_;
    std::string kind_;
    std::string comment_;
    pseudocode_gui::WidgetCloseHandle close_handle_;
    pseudocode_gui::Snapshot snapshot_;
};

static json tool_pseudocode_comment(const json& params) {
    if (!params.is_object()) {
        throw std::invalid_argument(
            "Malformed pseudocode_comment input: expected an object");
    }
    for (auto it = params.begin(); it != params.end(); ++it) {
        if (it.key() != "items") {
            throw std::invalid_argument(
                "Unsupported pseudocode_comment field: '" + it.key() + "'");
        }
    }
    const auto items_it = params.find("items");
    if (items_it == params.end()) {
        throw std::invalid_argument(
            "Malformed pseudocode_comment input: missing required 'items'");
    }

    json items;
    if (items_it->is_object()) {
        items = json::array({*items_it});
    } else if (items_it->is_array() && !items_it->empty()) {
        items = *items_it;
    } else {
        throw std::invalid_argument(
            "Malformed pseudocode_comment input: 'items' must be a non-empty "
            "object or array");
    }

    std::unique_lock<std::timed_mutex> lock(
        pseudocode_gui::operation_mutex(), std::defer_lock);
    if (!lock.try_lock_for(std::chrono::seconds(60))) {
        throw idasync::IDASyncError(
            "Timed out waiting for exclusive access to IDA's pseudocode UI");
    }

    const auto backend = std::make_shared<IdaFreePseudocodeCommentBackend>();
    json results = json::array();
    for (size_t index = 0; index < items.size(); ++index) {
        const json& item = items[index];
        backend->begin_item(index, item);
        json result;
        try {
            result = pseudocode_comment::apply(item, *backend, true);
        } catch (const std::exception& exception) {
            result = {
                {"ok", false},
                {"backend", "ida_free_gui"},
                {"submitted", false},
                {"visible", false},
                {"changed", false},
                {"verified", false},
                {"persisted", false},
                {"error", exception.what()},
            };
        } catch (...) {
            result = {
                {"ok", false},
                {"backend", "ida_free_gui"},
                {"submitted", false},
                {"visible", false},
                {"changed", false},
                {"verified", false},
                {"persisted", false},
                {"error", "Unknown pseudocode comment exception"},
            };
        }

        try {
            backend->finish_item();
        } catch (const std::exception& exception) {
            result["ok"] = false;
            const std::string cleanup_error =
                "Pseudocode comment cleanup failed: " + std::string(exception.what());
            if (result.contains("error") && result["error"].is_string()) {
                result["error"] =
                    result["error"].get<std::string>() + "; " + cleanup_error;
            } else {
                result["error"] = cleanup_error;
            }
        }
        results.push_back(std::move(result));
    }

    pseudocode_comment::finalize_persistence(results, *backend);
    try {
        backend->finish_item();
    } catch (const std::exception& exception) {
        const std::string cleanup_error =
            "Post-verification pseudocode cleanup failed: "
            + std::string(exception.what());
        for (json& item_result : results) {
            if (item_result.value("ok", false)) {
                item_result["ok"] = false;
                item_result["error"] = cleanup_error;
            }
        }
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
         "and ordinary custom-viewer APIs. A tiny wrapper may return its callee listing "
         "(displayed=callee) or the wrapper under a Hex-Rays prototype alias "
         "(displayed=wrapper). Failures include a distinct code plus widget titles and listing lines.",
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

    mcp.register_tool(
        {"pseudocode_comment",
         "Write or clear comments in IDA Free pseudocode through hx:EditCmt (indented "
         "// comments) or hx:EditBlockCmt (block comments printed before a line). "
         "Uses one-based visible lines from decompile/pseudocode_area, answers the "
         "comment prompt through the UI notification hook, and verifies the text after "
         "one lifecycle-safe close/reopen per affected function. Distinct from "
         "set_comments, which only writes ordinary disassembly comments.",
         pseudocode_comment::input_schema()},
        tool_pseudocode_comment
    );
#endif
}
