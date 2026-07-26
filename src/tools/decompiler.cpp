#ifndef IDA_MCP_TESTING
#include "../ida_pre.h"
#endif

#include "registry.h"
#include "pseudocode_gui.h"
#include "../utils.h"

#ifndef IDA_MCP_TESTING
#include <funcs.hpp>
#include <kernwin.hpp>
#endif

#include <chrono>
#include <mutex>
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
#endif
}
