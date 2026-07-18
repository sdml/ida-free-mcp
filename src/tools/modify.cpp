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

#include <cctype>
#include <mutex>
#include <string>
#include <vector>

using namespace mcp;

#ifndef IDA_MCP_TESTING

// ═══════════════════════════════════════════════════════════════════
// set_comments (disassembly comments only; decompiler deferred)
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
// rename (functions, globals, UDT members, frame members, and pseudocode locals)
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
        : public rename_tool::PseudocodeLocalBackend {
public:
    bool find_function(ea_t address, ea_t& function_address,
                       std::string& error) override {
        bool found = false;
        run_on_main_thread([&]() {
            func_t* fn = get_func(address);
            if (fn == nullptr) {
                error = "Function not found at " + utils::hex_str(address);
                return;
            }
            function_address = fn->start_ea;
            found = true;
        });
        return found;
    }

    bool is_valid_identifier(const std::string& name) override {
        bool valid = false;
        run_on_main_thread([&]() { valid = is_ident(name.c_str()); });
        return valid;
    }

    bool open_pseudocode(ea_t function_address,
                         rename_tool::PseudocodeDocument& document,
                         std::string& error) override {
        bool opened = false;
        run_on_main_thread([&]() {
            opened = pseudocode_gui::open(function_address, snapshot_, error);
        });
        if (!opened) return false;
        function_address_ = function_address;
        document = snapshot_.document;
        return true;
    }

    rename_tool::RenameSubmitResult submit_rename(
            const rename_tool::IdentifierLocation& location,
            const std::string& name) override {
        const std::string old_name = identifier_at(snapshot_.document, location);
        rename_tool::RenameSubmitResult result = invoke_rename_on_main(location, name);
        if (result.status != rename_tool::RenameSubmitStatus::action_unavailable
            && result.status != rename_tool::RenameSubmitStatus::dialog_not_found) {
            return result;
        }

        // IDA processes at most one process_ui_action() per UI request. Keep
        // pseudocode reactivation and the retry in separate main-thread
        // requests so hx:GenPseudo can never consume hx:Rename's request.
        std::string error;
        bool reopened = false;
        run_on_main_thread([&]() {
            reopened = pseudocode_gui::open(function_address_, snapshot_, error);
        });
        if (!reopened) {
            result.error += "; pseudocode reactivation failed: " + error;
            return result;
        }
        const rename_tool::IdentifierLookup relocated =
            rename_tool::locate_identifier(snapshot_.document, old_name);
        if (relocated.status != rename_tool::IdentifierLookupStatus::found) {
            result.error += "; declaration could not be relocated after reactivation";
            return result;
        }
        return invoke_rename_on_main(relocated.location, name);
    }

    bool wait_for_refresh(rename_tool::PseudocodeDocument& document,
                          std::string& error) override {
        bool refreshed = false;
        run_on_main_thread([&]() {
            for (int attempt = 0; attempt < 4; ++attempt) {
                if (!pseudocode_gui::refresh(snapshot_, error)) return;
                if (rename_tool::contains_identifier(snapshot_.document, expected_name_)) {
                    refreshed = true;
                    return;
                }
            }
            if (dialog_message_seen_) {
                error = "Pseudocode rename dialog rejected the name '" +
                    expected_name_ + "'";
            } else {
                error = "Pseudocode refresh timeout: requested identifier '" +
                    expected_name_ + "' did not appear";
            }
        });
        if (refreshed) document = snapshot_.document;
        return refreshed;
    }

    bool reopen_pseudocode(ea_t function_address,
                           rename_tool::PseudocodeDocument& document,
                           std::string& error) override {
        if (function_address != function_address_) {
            error = "Function changed before pseudocode persistence verification";
            return false;
        }
        bool reopened = false;
        run_on_main_thread([&]() {
            reopened = pseudocode_gui::reopen(function_address, snapshot_, error);
        });
        if (!reopened) return false;
        document = snapshot_.document;
        return true;
    }

private:
    template <typename Function>
    static void run_on_main_thread(Function&& function) {
        idasync::execute_on_main_thread(
            [&]() -> json {
                function();
                return json::object();
            },
            nullptr,
            60.0);
    }

    rename_tool::RenameSubmitResult invoke_rename_on_main(
            const rename_tool::IdentifierLocation& location,
            const std::string& name) {
        rename_tool::RenameSubmitResult result;
        run_on_main_thread([&]() { result = invoke_rename_ui(location, name); });
        return result;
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

    ea_t function_address_ = BADADDR;
    std::string expected_name_;
    bool dialog_message_seen_ = false;
    pseudocode_gui::Snapshot snapshot_;
};

static json tool_rename(const json& params) {
    rename_tool::RenameBatchHandlers handlers;
    handlers.func = [](const json& item) {
        return idasync::execute_on_main_thread(
            [&]() { return rename_function_item(item); }, nullptr, 30.0);
    };
    handlers.data = [](const json& item) {
        return idasync::execute_on_main_thread(
            [&]() { return rename_data_item(item); }, nullptr, 30.0);
    };
    handlers.struct_member = [](const json& item) {
        return idasync::execute_on_main_thread(
            [&]() { return rename_struct_member_item(item); }, nullptr, 30.0);
    };
    handlers.stack = [](const json& item) {
        return idasync::execute_on_main_thread(
            [&]() { return rename_stack_item(item); }, nullptr, 30.0);
    };
    handlers.local = [&](const json& item) {
        // Acquire the UI-operation gate on the MCP worker. No callback on
        // IDA's main thread may block on this mutex, otherwise a concurrent
        // decompile request could deadlock the multi-request rename sequence.
        std::lock_guard<std::mutex> lock(pseudocode_gui::operation_mutex());
        IdaFreePseudocodeLocalBackend backend;
        return rename_tool::rename_local_variable(item, backend);
    };
    return rename_tool::execute_batch(params, handlers);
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
         "Set ordinary IDA database/disassembly comments at addresses",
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
         "Unified IDA Free rename operation for functions, globals/data, structure or union "
         "members, stack-frame members, and persistent pseudocode local variables. batch.struct "
         "uses IDA's persistent type-system API. batch.local drives IDA Free's interactive "
         "pseudocode Rename action and verifies the new name after closing and reopening the view. "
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
