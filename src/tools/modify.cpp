#ifndef IDA_MCP_TESTING
#include "../ida_pre.h"
#endif

#include "registry.h"
#include "pseudocode_gui.h"
#include "rename_common.h"
#include "../dialog_suppress.h"
#include "../utils.h"

#ifndef IDA_MCP_TESTING
#include <idp.hpp>
#include <funcs.hpp>
#include <frame.hpp>
#include <typeinf.hpp>
#include <name.hpp>
#include <bytes.hpp>
#include <ua.hpp>
#include <kernwin.hpp>
#endif

#include <chrono>
#include <cctype>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

using namespace mcp;

#ifndef IDA_MCP_TESTING

// ═══════════════════════════════════════════════════════════════════
// set_comments (disassembly comments only; use pseudocode_comment for decompiler)
// ═══════════════════════════════════════════════════════════════════

static json tool_set_comments(const json& params) {
    json items = params.value("items", json());
    if (items.is_object()) {
        items = json::array({items});
    }
    if (!items.is_array()) {
        items = json::array();
    }

    json results = json::array();
    for (const auto& item : items) {
        std::string addr_str = item.value("addr", "");
        std::string comment = item.value("comment", "");

        try {
            ea_t ea = utils::parse_address(addr_str);

            if (!set_cmt(ea, comment.c_str(), false)) {
                results.push_back({
                    {"addr", addr_str},
                    {"error", "Failed to set disassembly comment at " + utils::hex_str(ea)},
                });
                continue;
            }

            results.push_back({
                {"addr", addr_str},
                {"ok", true},
            });
        } catch (const std::exception& e) {
            results.push_back({
                {"addr", addr_str},
                {"error", e.what()},
            });
        }
    }
    return results;
}

// ═══════════════════════════════════════════════════════════════════
// rename (functions, globals, enums, UDT members, frame members, and pseudocode locals)
// ═══════════════════════════════════════════════════════════════════

static json rename_function_item(const json& item) {
    const std::string addr_str = item.value("addr", "");
    const std::string new_name = item.value("name", "");
    const ea_t ea = utils::parse_address(addr_str);

    // Pre-check for duplicate names to avoid an interactive IDA popup.
    const ea_t existing_ea = get_name_ea(BADADDR, new_name.c_str());
    if (existing_ea != BADADDR && existing_ea != ea) {
        return {
            {"addr", addr_str}, {"name", new_name}, {"ok", false},
            {"error", "Name '" + new_name + "' already exists at " +
                utils::hex_str(existing_ea)},
        };
    }

    const bool success = set_name(ea, new_name.c_str(), SN_CHECK | SN_NOWARN);
    return {
        {"addr", addr_str},
        {"name", new_name},
        {"ok", success},
        {"error", success ? json(nullptr) : json("Rename failed")},
        {"dir", nullptr},
        {"dir_error", nullptr},
    };
}

static json rename_data_item(const json& item) {
    const std::string old_name = item.value("old", "");
    const std::string new_name = item.value("new", "");

    const ea_t ea = get_name_ea(BADADDR, old_name.c_str());
    if (ea == BADADDR) {
        return {
            {"old", old_name}, {"new", new_name}, {"ok", false},
            {"error", "Global '" + old_name + "' not found"},
        };
    }

    // Pre-check for duplicate names to avoid an interactive IDA popup.
    const ea_t existing_ea = get_name_ea(BADADDR, new_name.c_str());
    if (existing_ea != BADADDR && existing_ea != ea) {
        return {
            {"old", old_name}, {"new", new_name}, {"ok", false},
            {"error", "Name '" + new_name + "' already exists at " +
                utils::hex_str(existing_ea)},
        };
    }

    const bool success = set_name(ea, new_name.c_str(), SN_CHECK | SN_NOWARN);
    return {
        {"old", old_name},
        {"new", new_name},
        {"ok", success},
        {"error", success ? json(nullptr) : json("Rename failed")},
    };
}

static std::string describe_tinfo_error(tinfo_code_t code) {
    switch (code) {
        case TERR_SAVE_ERROR: return "failed to save the named type";
        case TERR_BAD_NAME: return "IDA rejected the member name";
        case TERR_BAD_ARG: return "IDA rejected the rename arguments";
        case TERR_BAD_INDEX: return "the member index is no longer valid";
        case TERR_DUPNAME: return "another member already has that name";
        case TERR_STOCK: return "stock type information cannot be modified";
        case TERR_NOT_FOUND: return "the member is no longer present";
        default: {
            const char* detail = tinfo_errstr(code);
            return detail != nullptr && detail[0] != '\0'
                ? std::string(detail)
                : std::string("unknown type-system error");
        }
    }
}

static json rename_enum_item(const json& item) {
    const std::string old_name = item.value("old", "");
    const std::string new_name = item.value("name", "");
    json result = {
        {"old", old_name},
        {"name", new_name},
        {"ok", false},
        {"backend", "ida_type_system"},
        {"enum_changed", false},
        {"persisted", false},
        {"verified", false},
        {"error", nullptr},
    };

    if (!rename_tool::is_valid_identifier(new_name) || !is_ident(new_name.c_str())) {
        result["error"] = "Invalid enum type identifier: '" + new_name + "'";
        return result;
    }

    const tid_t old_tid = get_named_type_tid(old_name.c_str());
    if (old_tid == BADADDR) {
        result["error"] = "Named enum type not found: " + old_name;
        return result;
    }

    tinfo_t enum_tif;
    if (!enum_tif.get_type_by_tid(old_tid) || !enum_tif.is_enum()) {
        result["error"] = "Named type is not an enum: " + old_name;
        return result;
    }
    result["tid"] = utils::hex_str(old_tid);

    const tid_t collision_tid = get_named_type_tid(new_name.c_str());
    if (old_name != new_name && collision_tid != BADADDR) {
        result["error"] = "Enum type name collision: '" + new_name +
            "' is already used by a named type";
        return result;
    }

    if (old_name != new_name) {
        const tinfo_code_t code = enum_tif.rename_type(new_name.c_str());
        if (code != TERR_OK) {
            result["error"] = "Enum type rename failed: " +
                describe_tinfo_error(code) + " (code " + std::to_string(code) + ")";
            return result;
        }
        result["enum_changed"] = true;
    }

    // rename_type() saves attached local-type-library types immediately.
    // Reload by the requested name and compare the stable TID so success does
    // not depend on the mutated in-memory tinfo_t.
    const tid_t verified_tid = get_named_type_tid(new_name.c_str());
    tinfo_t verified_tif;
    if (verified_tid != old_tid
        || !verified_tif.get_type_by_tid(verified_tid)
        || !verified_tif.is_enum()
        || (old_name != new_name && get_named_type_tid(old_name.c_str()) != BADADDR)) {
        result["error"] = "Enum type persistence verification failed";
        return result;
    }

    result["persisted"] = true;
    result["verified"] = true;
    result["ok"] = true;
    return result;
}

static json rename_enum_member_item(const json& item) {
    const std::string enum_name = item.value("enum", "");
    const std::string old_name = item.value("old", "");
    const std::string new_name = item.value("name", "");
    json result = {
        {"enum", enum_name},
        {"old", old_name},
        {"name", new_name},
        {"ok", false},
        {"backend", "ida_type_system"},
        {"member_changed", false},
        {"persisted", false},
        {"verified", false},
        {"error", nullptr},
    };

    if (!rename_tool::is_valid_identifier(new_name) || !is_ident(new_name.c_str())) {
        result["error"] = "Invalid enum member identifier: '" + new_name + "'";
        return result;
    }

    const tid_t enum_tid = get_named_type_tid(enum_name.c_str());
    if (enum_tid == BADADDR) {
        result["error"] = "Named enum type not found: " + enum_name;
        return result;
    }

    tinfo_t enum_tif;
    if (!enum_tif.get_type_by_tid(enum_tid) || !enum_tif.is_enum()) {
        result["error"] = "Named type is not an enum: " + enum_name;
        return result;
    }
    result["tid"] = utils::hex_str(enum_tid);

    edm_t old_member;
    const ssize_t old_index = enum_tif.get_edm(&old_member, old_name.c_str());
    if (old_index < 0) {
        result["error"] = "Enum member not found: " + enum_name + "." + old_name;
        return result;
    }
    result["member_index"] = static_cast<int>(old_index);
    result["value"] = utils::hex_str(static_cast<ea_t>(old_member.value));

    edm_t collision_member;
    const ssize_t collision_index =
        enum_tif.get_edm(&collision_member, new_name.c_str());
    if (old_name != new_name && collision_index >= 0) {
        result["error"] = "Enum member name collision: '" + new_name +
            "' already exists in " + enum_name;
        return result;
    }

    const tid_t member_tid = enum_tif.get_edm_tid(static_cast<size_t>(old_index));
    const tid_t named_tid = get_named_type_tid(new_name.c_str());
    if (old_name != new_name && named_tid != BADADDR && named_tid != member_tid) {
        result["error"] = "Enum member name collision: '" + new_name +
            "' is already used by a named type or enumerator";
        return result;
    }

    if (old_name != new_name) {
        const tinfo_code_t code = enum_tif.rename_edm(
            static_cast<size_t>(old_index), new_name.c_str());
        if (code != TERR_OK) {
            result["error"] = "Enum member rename failed: " +
                describe_tinfo_error(code) + " (code " + std::to_string(code) + ")";
            return result;
        }
        result["member_changed"] = true;
    }

    // rename_edm() persists attached local-type-library types immediately.
    // Reload the named enum so success does not depend on the mutated object.
    tinfo_t verified_tif;
    edm_t verified_member;
    edm_t leftover;
    if (!verified_tif.get_type_by_tid(enum_tid)
        || !verified_tif.is_enum()
        || verified_tif.get_edm(&verified_member, new_name.c_str()) != old_index
        || verified_member.name != new_name.c_str()
        || verified_member.value != old_member.value
        || (old_name != new_name
            && verified_tif.get_edm(&leftover, old_name.c_str()) >= 0)) {
        result["error"] = "Enum member persistence verification failed";
        return result;
    }

    result["persisted"] = true;
    result["verified"] = true;
    result["ok"] = true;
    return result;
}

static json rename_struct_member_item(const json& item) {
    const std::string struct_name = item.value("struct", "");
    const std::string old_name = item.value("old", "");
    const std::string new_name = item.value("name", "");
    json result = {
        {"struct", struct_name},
        {"old", old_name},
        {"name", new_name},
        {"ok", false},
        {"backend", "ida_type_system"},
        {"field_changed", false},
        {"persisted", false},
        {"verified", false},
        {"error", nullptr},
    };

    if (!rename_tool::is_valid_identifier(new_name) || !is_ident(new_name.c_str())) {
        result["error"] = "Invalid structure member identifier: '" + new_name + "'";
        return result;
    }

    tinfo_t tif;
    if (!tif.get_named_type(nullptr, struct_name.c_str())) {
        result["error"] = "Named type not found: " + struct_name;
        return result;
    }
    if (!tif.is_udt()) {
        result["error"] = "Named type is not a structure or union: " + struct_name;
        return result;
    }
    if (tif.is_frame()) {
        result["error"] =
            "Named type is a function frame; use batch.stack for stack-frame members";
        return result;
    }
    result["kind"] = tif.is_union() ? "union" : "struct";

    udm_t old_member;
    const int old_index = tif.get_udm(&old_member, old_name.c_str());
    if (old_index < 0) {
        result["error"] = "Structure member not found: " + struct_name + "." + old_name;
        return result;
    }
    result["member_index"] = old_index;
    result["offset_bits"] = old_member.offset;

    const int collision_index = tif.find_udm(new_name.c_str());
    if (old_name != new_name && collision_index >= 0) {
        result["error"] = "Structure member name collision: '" + new_name +
            "' already exists in " + struct_name;
        return result;
    }

    if (old_name != new_name) {
        const tinfo_code_t code = tif.rename_udm(
            static_cast<size_t>(old_index), new_name.c_str());
        if (code != TERR_OK) {
            result["error"] = "Structure member rename failed: " +
                describe_tinfo_error(code) + " (code " + std::to_string(code) + ")";
            return result;
        }
        result["field_changed"] = true;
    }

    // get_named_type() returns an attached tinfo_t. rename_udm() persists its
    // change to the hosting local type library (ETF_NO_SAVE is ignored). Reload
    // that named type so success never relies on the mutated in-memory object.
    tinfo_t verified_tif;
    udm_t verified_member;
    if (!verified_tif.get_named_type(nullptr, struct_name.c_str())
        || !verified_tif.is_udt()
        || verified_tif.get_udm(&verified_member, static_cast<size_t>(old_index)) < 0
        || verified_member.name != new_name.c_str()
        || verified_tif.find_udm(new_name.c_str()) != old_index
        || (old_name != new_name && verified_tif.find_udm(old_name.c_str()) >= 0)) {
        result["error"] = "Structure member persistence verification failed";
        return result;
    }

    result["persisted"] = true;
    result["verified"] = true;
    result["ok"] = true;
    return result;
}

static json rename_stack_item(const json& item) {
    const std::string addr_str = item.value("addr", "");
    const std::string old_name = item.value("old", "");
    const std::string new_name = item.value("name", "");
    const ea_t ea = utils::parse_address(addr_str);
    func_t* fn = get_func(ea);
    if (!fn) {
        return {
            {"addr", addr_str}, {"old", old_name}, {"name", new_name},
            {"ok", false}, {"error", "Not a function"},
        };
    }

    tinfo_t frame_tif;
    if (!get_func_frame(&frame_tif, fn)) {
        return {
            {"addr", addr_str}, {"old", old_name}, {"name", new_name},
            {"ok", false}, {"error", "No stack frame found"},
        };
    }

    udm_t udm;
    udm.name = old_name.c_str();
    const int index = frame_tif.find_udm(&udm, STRMEM_NAME);
    if (index < 0) {
        return {
            {"addr", addr_str}, {"old", old_name}, {"name", new_name},
            {"ok", false},
            {"error", "Stack variable not found: " + old_name},
        };
    }

    const tinfo_code_t rc = frame_tif.rename_udm(
        static_cast<size_t>(index), new_name.c_str());
    const bool ok = rc == TERR_OK;
    return {
        {"addr", addr_str}, {"old", old_name}, {"name", new_name},
        {"ok", ok},
        {"error", ok ? json(nullptr) :
            json("rename_udm failed (code " + std::to_string(rc) + ")")},
    };
}

class IdaFreePseudocodeLocalBackend final
        : public rename_tool::PseudocodeLocalBackend,
          public std::enable_shared_from_this<IdaFreePseudocodeLocalBackend> {
public:
    IdaFreePseudocodeLocalBackend() {
        msg("[MCP][rename.local] batch backend constructed\n");
    }

    ~IdaFreePseudocodeLocalBackend() override {
        trace("backend destruction");
        if (!snapshot_.line_places.empty()) {
            if (is_main_thread()) {
                snapshot_.clear();
            } else {
                msg(
                    "[MCP][rename.local] UI unavailable during backend destruction; "
                    "abandoning %llu retained cursor places instead of freeing them "
                    "from the MCP worker\n",
                    static_cast<unsigned long long>(snapshot_.line_places.size()));
                snapshot_.abandon();
            }
        }
    }

    void begin_item(size_t item_index, const json& item) {
        item_index_ = item_index;
        input_addr_ = item.value("addr", "");
        old_name_ = item.value("old", "");
        new_name_ = item.value("name", "");
        function_address_ = BADADDR;
        expected_name_.clear();
        dialog_message_seen_ = false;
        trace("item session construction");
    }

    void finish_item() {
        if (!usable_) {
            trace("item cleanup skipped",
                  "UI dispatch previously timed out or was canceled");
            return;
        }
        trace("item session destruction request");
        std::string generation_error;
        if (!pseudocode_gui::wait_for_generation(
                snapshot_, 15.0, generation_error)) {
            throw std::runtime_error(generation_error);
        }
        const json prepared = dispatch([](
                const std::shared_ptr<IdaFreePseudocodeLocalBackend>& self) {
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
                    const std::shared_ptr<IdaFreePseudocodeLocalBackend>& self) {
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
                    const std::shared_ptr<IdaFreePseudocodeLocalBackend>& self) {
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
        trace("item session destruction complete");
    }

    void trace_result(const json& result) const {
        trace(
            "result construction",
            "ok=" + std::string(result.value("ok", false) ? "true" : "false") +
            " persisted=" +
            std::string(result.value("persisted", false) ? "true" : "false") +
            " error=" +
            (result.contains("error") && result["error"].is_string()
                 ? result["error"].get<std::string>()
                 : std::string("<none>")));
    }

    void trace_exception(const std::string& detail) const {
        trace("exception", detail);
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
                const std::shared_ptr<IdaFreePseudocodeLocalBackend>& self) {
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
            trace("function lookup failed", error);
            return false;
        }
        function_address = function_address_;
        trace("function lookup complete", utils::hex_str(function_address));
        return true;
    }

    bool is_valid_identifier(const std::string& name) override {
        trace("identifier validation request");
        const json response = dispatch([name](
                const std::shared_ptr<IdaFreePseudocodeLocalBackend>&) {
            return json{{"valid", is_ident(name.c_str())}};
        });
        const bool valid = response.value("valid", false);
        trace("identifier validation complete", valid ? "valid" : "invalid");
        return valid;
    }

    bool open_pseudocode(ea_t function_address,
                         rename_tool::PseudocodeDocument& document,
                         std::string& error) override {
        trace("pseudocode open request");
        if (!open_generated_viewer(
                function_address,
                pseudocode_gui::OpenMode::temporary,
                error)) {
            if (error.empty()) error = "Pseudocode generation failed";
            trace("pseudocode open failed", error);
            return false;
        }
        function_address_ = function_address;
        document = snapshot_.document;
        trace("pseudocode open complete",
              std::to_string(document.lines.size()) + " lines");
        return true;
    }

    rename_tool::RenameSubmitResult submit_rename(
            const rename_tool::IdentifierLocation& location,
            const std::string& name) override {
        const std::string old_name = identifier_at(snapshot_.document, location);
        trace("rename submission request",
              "line=" + std::to_string(location.line + 1) +
              " column=" + std::to_string(location.column + 1));
        rename_tool::RenameSubmitResult result = invoke_rename_on_main(location, name);
        if (result.status != rename_tool::RenameSubmitStatus::action_unavailable
            && result.status != rename_tool::RenameSubmitStatus::dialog_not_found) {
            trace("rename submission complete", result.error);
            return result;
        }

        // IDA processes at most one process_ui_action() per UI request. Keep
        // pseudocode reactivation and the retry in separate main-thread
        // requests so hx:GenPseudo can never consume hx:Rename's request.
        trace("rename action retry reactivation request", result.error);
        const ea_t function_address = function_address_;
        std::string reactivation_error;
        if (!open_generated_viewer(
                function_address,
                pseudocode_gui::OpenMode::temporary,
                reactivation_error)) {
            result.error += "; pseudocode reactivation failed: " +
                (reactivation_error.empty()
                    ? std::string("unknown error")
                    : reactivation_error);
            trace("rename action retry reactivation failed", result.error);
            return result;
        }
        const rename_tool::IdentifierLookup relocated =
            rename_tool::locate_identifier(snapshot_.document, old_name);
        if (relocated.status != rename_tool::IdentifierLookupStatus::found) {
            result.error += "; declaration could not be relocated after reactivation";
            trace("rename action retry relocation failed", result.error);
            return result;
        }
        result = invoke_rename_on_main(relocated.location, name);
        trace("rename submission retry complete", result.error);
        return result;
    }

    bool wait_for_refresh(rename_tool::PseudocodeDocument& document,
                          std::string& error) override {
        for (int attempt = 0; attempt < 4; ++attempt) {
            trace("refresh request", "attempt=" + std::to_string(attempt + 1));
            const json response = dispatch([](
                    const std::shared_ptr<IdaFreePseudocodeLocalBackend>& self) {
                std::string refresh_error;
                const bool refreshed = pseudocode_gui::refresh(
                    self->snapshot_, refresh_error);
                return json{{"ok", refreshed}, {"error", refresh_error}};
            });
            if (!response.value("ok", false)) {
                error = response.value(
                    "error", std::string("Pseudocode refresh timeout"));
                trace("refresh failed", error);
                return false;
            }
            if (rename_tool::contains_identifier(
                    snapshot_.document, expected_name_)) {
                document = snapshot_.document;
                trace("refresh complete",
                      "attempt=" + std::to_string(attempt + 1));
                return true;
            }
        }
        if (dialog_message_seen_) {
            error = "Pseudocode rename dialog rejected the name '" +
                expected_name_ + "'";
        } else {
            error = "Pseudocode refresh timeout: requested identifier '" +
                expected_name_ + "' did not appear";
        }
        trace("refresh failed", error);
        return false;
    }

    bool reopen_pseudocode(ea_t function_address,
                           rename_tool::PseudocodeDocument& document,
                           std::string& error) override {
        // Reacquire the requested function because per-item cleanup releases
        // retained cursor places, and one backend can serve several functions.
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

        // Make a stable IDA disassembly view current before close_widget().
        // The later global jump is also forced through UIJMP_IDAVIEW, so
        // Hex-Rays never receives navigation through a closing current view.
        trace("stable IDA view activation request");
        const json stabilized = dispatch([function_address](
                const std::shared_ptr<IdaFreePseudocodeLocalBackend>&) {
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

        // close_widget() performs deferred teardown. A second execute_sync()
        // callback is not a lifecycle barrier: wait for ui_widget_invisible
        // and for an idle-loop ui_request_t scheduled after that event.
        trace("pseudocode close request");
        const json close_started = dispatch([](
                const std::shared_ptr<IdaFreePseudocodeLocalBackend>& self) {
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
        const std::shared_ptr<IdaFreePseudocodeLocalBackend>&)>;

    json dispatch(MainOperation operation) {
        const std::shared_ptr<IdaFreePseudocodeLocalBackend> self =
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
                    const std::shared_ptr<IdaFreePseudocodeLocalBackend>&) {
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

    rename_tool::RenameSubmitResult invoke_rename_on_main(
            const rename_tool::IdentifierLocation& location,
            const std::string& name) {
        const json response = dispatch([location, name](
                const std::shared_ptr<IdaFreePseudocodeLocalBackend>& self) {
            const rename_tool::RenameSubmitResult result =
                self->invoke_rename_ui(location, name);
            return json{
                {"status", static_cast<int>(result.status)},
                {"error", result.error},
            };
        });
        return {
            static_cast<rename_tool::RenameSubmitStatus>(
                response.value(
                    "status",
                    static_cast<int>(
                        rename_tool::RenameSubmitStatus::action_unavailable))),
            response.value("error", std::string()),
        };
    }

    rename_tool::RenameSubmitResult invoke_rename_ui(
            const rename_tool::IdentifierLocation& location,
            const std::string& name) {
        std::string error;
        if (!pseudocode_gui::move_cursor(snapshot_, location, error)) {
            return {rename_tool::RenameSubmitStatus::dialog_not_found, error};
        }

        idasync::RenameDialogInput dialog(name);
        bool action_registered = false;
        bool action_invoked = false;

        qstring label;
        if (get_action_label(&label, "hx:Rename")) {
            action_registered = true;
            action_invoked = process_ui_action("hx:Rename");
        }

        // IDA's ordinary N shortcut is registered as the Rename action. Use
        // it only when the pseudocode-specific action is unavailable.
        if (!dialog.prompt_seen() && !action_invoked) {
            label.clear();
            if (get_action_label(&label, "Rename")) {
                action_registered = true;
                action_invoked = process_ui_action("Rename");
            }
        }

        if (!action_registered || !action_invoked) {
            return {
                rename_tool::RenameSubmitStatus::action_unavailable,
                "Pseudocode rename action unavailable (hx:Rename and Rename)",
            };
        }
        if (!dialog.prompt_seen()) {
            return {
                rename_tool::RenameSubmitStatus::dialog_not_found,
                "Pseudocode rename dialog not found after invoking the rename action",
            };
        }

        expected_name_ = name;
        dialog_message_seen_ = dialog.message_seen();
        return {rename_tool::RenameSubmitStatus::submitted, {}};
    }

    static std::string identifier_at(
            const rename_tool::PseudocodeDocument& document,
            const rename_tool::IdentifierLocation& location) {
        if (location.line >= document.lines.size()) return {};
        const std::string& line = document.lines[location.line];
        if (location.column >= line.size()) return {};
        size_t end = location.column;
        while (end < line.size()) {
            const unsigned char ch = static_cast<unsigned char>(line[end]);
            if (std::isalnum(ch) == 0 && line[end] != '_') break;
            ++end;
        }
        return line.substr(location.column, end - location.column);
    }

    void trace(const std::string& stage,
               const std::string& detail = {}) const {
        msg(
            "[MCP][rename.local][item=%llu][addr=%s][%s -> %s] %s%s%s\n",
            static_cast<unsigned long long>(item_index_),
            input_addr_.empty() ? "<unset>" : input_addr_.c_str(),
            old_name_.empty() ? "<unset>" : old_name_.c_str(),
            new_name_.empty() ? "<unset>" : new_name_.c_str(),
            stage.c_str(),
            detail.empty() ? "" : ": ",
            detail.c_str());
    }

    ea_t function_address_ = BADADDR;
    std::string expected_name_;
    bool dialog_message_seen_ = false;
    bool usable_ = true;
    size_t item_index_ = 0;
    std::string input_addr_;
    std::string old_name_;
    std::string new_name_;
    pseudocode_gui::WidgetCloseHandle close_handle_;
    pseudocode_gui::Snapshot snapshot_;
};

static json tool_rename(const json& params) {
    const auto batch = params.find("batch");
    const bool has_local =
        batch != params.end() && batch->is_object()
        && batch->contains("local") && !(*batch)["local"].is_null();
    std::unique_lock<std::timed_mutex> local_operation_lock(
        pseudocode_gui::operation_mutex(), std::defer_lock);
    std::shared_ptr<IdaFreePseudocodeLocalBackend> local_backend;
    if (has_local) {
        // Hold the GUI gate for the complete local category so a decompile
        // request cannot interleave with the multi-turn rename state machine.
        if (!local_operation_lock.try_lock_for(std::chrono::seconds(60))) {
            throw idasync::IDASyncError(
                "Timed out waiting for exclusive access to IDA's pseudocode UI");
        }
        local_backend = std::make_shared<IdaFreePseudocodeLocalBackend>();
    }

    rename_tool::RenameBatchHandlers handlers;
    handlers.func = [](const json& item, size_t) {
        json item_copy = item;
        return idasync::execute_on_main_thread(
            [item = std::move(item_copy)]() {
                return rename_function_item(item);
            }, nullptr, 30.0);
    };
    handlers.data = [](const json& item, size_t) {
        json item_copy = item;
        return idasync::execute_on_main_thread(
            [item = std::move(item_copy)]() {
                return rename_data_item(item);
            }, nullptr, 30.0);
    };
    handlers.enum_type = [](const json& item, size_t) {
        json item_copy = item;
        return idasync::execute_on_main_thread(
            [item = std::move(item_copy)]() {
                return rename_enum_item(item);
            }, nullptr, 30.0);
    };
    handlers.enum_member = [](const json& item, size_t) {
        json item_copy = item;
        return idasync::execute_on_main_thread(
            [item = std::move(item_copy)]() {
                return rename_enum_member_item(item);
            }, nullptr, 30.0);
    };
    handlers.struct_member = [](const json& item, size_t) {
        json item_copy = item;
        return idasync::execute_on_main_thread(
            [item = std::move(item_copy)]() {
                return rename_struct_member_item(item);
            }, nullptr, 30.0);
    };
    handlers.stack = [](const json& item, size_t) {
        json item_copy = item;
        return idasync::execute_on_main_thread(
            [item = std::move(item_copy)]() {
                return rename_stack_item(item);
            }, nullptr, 30.0);
    };
    handlers.local = [local_backend](const json& item, size_t index) {
        if (local_backend == nullptr) {
            throw std::runtime_error(
                "IDA Free pseudocode local backend was not initialized");
        }
        local_backend->begin_item(index, item);
        try {
            json result =
                rename_tool::rename_local_variable(
                    item, *local_backend, true);
            local_backend->trace_result(result);
            return result;
        } catch (const std::exception& exception) {
            local_backend->trace_exception(exception.what());
            throw;
        } catch (...) {
            local_backend->trace_exception("unknown exception");
            throw;
        }
    };
    handlers.after_item =
        [local_backend](const std::string& category, const json&, size_t) {
            if (category == "local" && local_backend != nullptr) {
                local_backend->finish_item();
            }
    };
    json result = rename_tool::execute_batch(params, handlers);
    if (local_backend != nullptr && result.contains("local")) {
        rename_tool::finalize_local_persistence(
            result["local"], *local_backend);
        for (const json& item_result : result["local"]) {
            local_backend->trace_result(item_result);
        }
        // Persistence verification leaves the reopened snapshot populated.
        // Release its place_t clones explicitly on IDA's UI thread.
        try {
            local_backend->finish_item();
        } catch (const std::exception& exception) {
            const std::string cleanup_error =
                "Post-verification pseudocode cleanup failed: "
                + std::string(exception.what());
            for (json& item_result : result["local"]) {
                if (item_result.value("ok", false)) {
                    item_result["ok"] = false;
                    item_result["error"] = cleanup_error;
                }
            }
        }
    }
    return result;
}

// ═══════════════════════════════════════════════════════════════════
// patch_asm
// ═══════════════════════════════════════════════════════════════════

static json tool_patch_asm(const json& params) {
    auto items = utils::normalize_dict_list(
        params.value("items", json()),
        nullptr);

    json results = json::array();
    for (const auto& item : items) {
        std::string addr_str = item.value("addr", "");
        std::string asm_text = item.value("asm", "");

        try {
            ea_t ea = utils::parse_address(addr_str);

            // Split by semicolons
            auto instructions = utils::split(asm_text, ';');
            ea_t cur_ea = ea;

            for (const auto& raw_insn : instructions) {
                std::string insn_text = utils::trim(raw_insn);
                if (insn_text.empty()) continue;

                // PH.assemble() returns the number of bytes assembled
                uchar buf[32];
                ssize_t size = PH.assemble(buf, cur_ea, 0, cur_ea, true, insn_text.c_str());
                if (size <= 0) {
                    throw std::runtime_error("Assembly failed for: " + insn_text);
                }

                patch_bytes(cur_ea, buf, static_cast<size_t>(size));
                cur_ea += static_cast<ea_t>(size);
            }

            results.push_back({
                {"addr", addr_str},
                {"ok", true},
            });
        } catch (const std::exception& e) {
            results.push_back({
                {"addr", addr_str},
                {"ok", false},
                {"error", e.what()},
            });
        }
    }
    return results;
}

// ═══════════════════════════════════════════════════════════════════
// define_func
// ═══════════════════════════════════════════════════════════════════

static json tool_define_func(const json& params) {
    auto items = utils::normalize_dict_list(
        params.value("items", json()),
        [](const std::string& s) -> json {
            return {{"addr", s}};
        });

    json results = json::array();
    for (const auto& item : items) {
        std::string addr_str = item.value("addr", "");
        std::string end_str = item.value("end", "");

        try {
            ea_t start_ea = utils::parse_address(addr_str);
            ea_t end_ea = BADADDR;
            if (!end_str.empty()) {
                end_ea = utils::parse_address(end_str);
            }

            // Check if function already exists
            func_t* existing = get_func(start_ea);
            if (existing && existing->start_ea == start_ea) {
                results.push_back({
                    {"addr", addr_str},
                    {"start", utils::hex_str(existing->start_ea)},
                    {"end", utils::hex_str(existing->end_ea)},
                    {"ok", true},
                    {"error", nullptr},
                });
                continue;
            }

            bool ok = add_func(start_ea, end_ea);
            if (!ok) {
                results.push_back({
                    {"addr", addr_str},
                    {"start", utils::hex_str(start_ea)},
                    {"end", nullptr},
                    {"ok", false},
                    {"error", "Failed to define function"},
                });
                continue;
            }

            func_t* fn = get_func(start_ea);
            results.push_back({
                {"addr", addr_str},
                {"start", utils::hex_str(fn ? fn->start_ea : start_ea)},
                {"end", fn ? json(utils::hex_str(fn->end_ea)) : json(nullptr)},
                {"ok", true},
                {"error", nullptr},
            });
        } catch (const std::exception& e) {
            results.push_back({
                {"addr", addr_str},
                {"ok", false},
                {"error", e.what()},
            });
        }
    }
    return results;
}

// ═══════════════════════════════════════════════════════════════════
// define_code
// ═══════════════════════════════════════════════════════════════════

static json tool_define_code(const json& params) {
    auto items = utils::normalize_dict_list(
        params.value("items", json()),
        [](const std::string& s) -> json {
            return {{"addr", s}};
        });

    json results = json::array();
    for (const auto& item : items) {
        std::string addr_str = item.value("addr", "");

        try {
            ea_t ea = utils::parse_address(addr_str);
            int length = create_insn(ea);

            if (length <= 0) {
                results.push_back({
                    {"addr", addr_str},
                    {"length", 0},
                    {"ok", false},
                    {"error", "Failed to create instruction at " + utils::hex_str(ea)},
                });
                continue;
            }

            results.push_back({
                {"addr", addr_str},
                {"length", length},
                {"ok", true},
            });
        } catch (const std::exception& e) {
            results.push_back({
                {"addr", addr_str},
                {"length", 0},
                {"ok", false},
                {"error", e.what()},
            });
        }
    }
    return results;
}

// ═══════════════════════════════════════════════════════════════════
// undefine
// ═══════════════════════════════════════════════════════════════════

static json tool_undefine(const json& params) {
    auto items = utils::normalize_dict_list(
        params.value("items", json()),
        [](const std::string& s) -> json {
            return {{"addr", s}};
        });

    json results = json::array();
    for (const auto& item : items) {
        std::string addr_str = item.value("addr", "");
        std::string end_str = item.value("end", "");
        int size = item.value("size", 0);

        try {
            ea_t start_ea = utils::parse_address(addr_str);
            asize_t nbytes = 1;

            if (!end_str.empty()) {
                ea_t end_ea = utils::parse_address(end_str);
                nbytes = static_cast<asize_t>(end_ea - start_ea);
            } else if (size > 0) {
                nbytes = static_cast<asize_t>(size);
            }

            del_items(start_ea, DELIT_EXPAND, nbytes);

            results.push_back({
                {"addr", addr_str},
                {"size", static_cast<int>(nbytes)},
                {"ok", true},
            });
        } catch (const std::exception& e) {
            results.push_back({
                {"addr", addr_str},
                {"size", 0},
                {"ok", false},
                {"error", e.what()},
            });
        }
    }
    return results;
}

#endif // !IDA_MCP_TESTING

void register_modify_tools(McpProtocol& mcp) {
#ifndef IDA_MCP_TESTING
    mcp.register_tool(
        {"set_comments",
         "Set ordinary IDA database/disassembly comments at addresses. "
         "For comments in decompiled pseudocode, use pseudocode_comment.",
         SchemaBuilder()
             .prop("items", {
                 {"anyOf", json::array({
                     {{"type", "array"}, {"items", {{"type", "object"}, {"properties", {
                         {"addr", {{"type", "string"}, {"description", "Address (hex or decimal)"}}},
                         {"comment", {{"type", "string"}, {"description", "Comment text"}}},
                     }}, {"required", json::array({"addr", "comment"})}}}},
                     {{"type", "object"}, {"properties", {
                         {"addr", {{"type", "string"}, {"description", "Address (hex or decimal)"}}},
                         {"comment", {{"type", "string"}, {"description", "Comment text"}}},
                     }}, {"required", json::array({"addr", "comment"})}},
                 })},
                 {"description", "Comment operation(s)"},
             })
             .build()},
        ida_sync_tool(tool_set_comments)
    );

    mcp.register_tool(
        {"rename",
         "Unified IDA Free rename operation for functions, globals/data, named enum types, "
         "enum members, structure or union members, stack-frame members, and persistent "
         "pseudocode local variables. batch.enum, batch.enum_member, and batch.struct use "
         "IDA's persistent type-system API. "
         "batch.local drives IDA Free's interactive "
         "pseudocode Rename action and verifies results after one lifecycle-safe close/reopen "
         "per affected function. "
         "batch.stack changes only the IDA stack-frame member; it never substitutes for a local rename.",
         rename_tool::input_schema()},
        // Local GUI renaming deliberately spans multiple main-thread UI
        // requests because IDA permits only one process_ui_action() per request.
        tool_rename
    );

    mcp.register_tool(
        {"patch_asm",
         "Assemble and patch instructions at addresses",
         SchemaBuilder()
             .prop("items", {
                 {"anyOf", json::array({
                     {{"type", "array"}, {"items", {{"type", "object"}, {"properties", {
                         {"addr", {{"type", "string"}, {"description", "Address to patch"}}},
                         {"asm", {{"type", "string"}, {"description", "Assembly instructions (semicolon-separated)"}}},
                     }}, {"required", json::array({"addr", "asm"})}}}},
                     {{"type", "object"}, {"properties", {
                         {"addr", {{"type", "string"}, {"description", "Address to patch"}}},
                         {"asm", {{"type", "string"}, {"description", "Assembly instructions (semicolon-separated)"}}},
                     }}, {"required", json::array({"addr", "asm"})}},
                 })},
                 {"description", "Assembly patch operation(s)"},
             })
             .build()},
        ida_sync_tool(tool_patch_asm)
    );

    mcp.register_tool(
        {"define_func",
         "Define a function at address",
         SchemaBuilder()
             .prop("items", {
                 {"anyOf", json::array({
                     {{"type", "array"}, {"items", {{"type", "object"}, {"properties", {
                         {"addr", {{"type", "string"}, {"description", "Start address"}}},
                         {"end", {{"type", "string"}, {"description", "End address (optional, IDA auto-detects)"}}},
                     }}, {"required", json::array({"addr"})}}}},
                     {{"type", "object"}, {"properties", {
                         {"addr", {{"type", "string"}, {"description", "Start address"}}},
                         {"end", {{"type", "string"}, {"description", "End address (optional, IDA auto-detects)"}}},
                     }}, {"required", json::array({"addr"})}},
                 })},
                 {"description", "Function definition operation(s)"},
             })
             .build()},
        ida_sync_tool(tool_define_func)
    );

    mcp.register_tool(
        {"define_code",
         "Convert bytes to code (create instruction)",
         SchemaBuilder()
             .prop("items", {
                 {"anyOf", json::array({
                     {{"type", "array"}, {"items", {{"type", "object"}, {"properties", {
                         {"addr", {{"type", "string"}, {"description", "Address to define as code"}}},
                     }}, {"required", json::array({"addr"})}}}},
                     {{"type", "object"}, {"properties", {
                         {"addr", {{"type", "string"}, {"description", "Address to define as code"}}},
                     }}, {"required", json::array({"addr"})}},
                 })},
                 {"description", "Code definition operation(s)"},
             })
             .build()},
        ida_sync_tool(tool_define_code)
    );

    mcp.register_tool(
        {"undefine",
         "Undefine items back to raw bytes",
         SchemaBuilder()
             .prop("items", {
                 {"anyOf", json::array({
                     {{"type", "array"}, {"items", {{"type", "object"}, {"properties", {
                         {"addr", {{"type", "string"}, {"description", "Start address"}}},
                         {"end", {{"type", "string"}, {"description", "End address (optional)"}}},
                         {"size", {{"type", "integer"}, {"description", "Size in bytes (optional, default 1)"}}},
                     }}, {"required", json::array({"addr"})}}}},
                     {{"type", "object"}, {"properties", {
                         {"addr", {{"type", "string"}, {"description", "Start address"}}},
                         {"end", {{"type", "string"}, {"description", "End address (optional)"}}},
                         {"size", {{"type", "integer"}, {"description", "Size in bytes (optional, default 1)"}}},
                     }}, {"required", json::array({"addr"})}},
                 })},
                 {"description", "Undefine operation(s)"},
             })
             .build()},
        ida_sync_tool(tool_undefine)
    );
#endif
}
