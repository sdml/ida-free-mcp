# IDA Free MCP

A native C++ plugin that brings AI into your IDA reverse engineering workflow.

It exposes IDA's analysis capabilities through the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) — a standard interface that lets LLMs talk to tools. The plugin runs an HTTP server inside IDA's process, so your AI assistant can read disassembly, decompile functions, follow cross-references, rename variables, patch bytes, and more.

## Usage

1. Open a binary in IDA
2. **Edit > Plugins > MCP** (or **Ctrl+Alt+M**) to start the server
3. Connect your MCP client to `http://0.0.0.0:13337/mcp`
4. Press **Ctrl+Alt+M** again to stop

### Connecting an MCP client

```bash
# Claude Code
claude mcp add --transport http ida-mcp http://127.0.0.1:13337/mcp
```

For other clients (Claude Desktop, Cursor, Windsurf, etc.), add to your MCP config:

```json
{
  "mcpServers": {
    "ida-mcp": {
      "url": "http://127.0.0.1:13337/mcp"
    }
  }
}
```

### Multiple IDA instances

Multiple IDA sessions can run MCP simultaneously — the port auto-increments if already in use (up to 10 attempts). Each instance writes its port, PID, and IDB path to `~/.ida-mcp/instances/<pid>.json`. Stale files from crashed sessions are cleaned up automatically.

### Environment variables

| Variable | Description | Default |
|---|---|---|
| `IDA_MCP_PORT` | Base port for the HTTP server | `13337` |
| `IDA_MCP_TOOL_TIMEOUT_SEC` | Tool execution timeout in seconds | — |
| `IDA_MCP_URL` | Download base URL for large outputs | `http://127.0.0.1:<port>` |

## Requirements

- **CMake** 3.16+ and a **C++17** compiler (GCC, Clang, or MSVC)
- **IDA SDK** (for building the plugin; not needed for tests)
- **IDA Free 9.3**. Windows x64 is live-validated; CI also build-checks Linux and macOS.
- **Ninja Multi-Config** for the `build.bat` quick start (CMake 3.17+ and `ninja` on `PATH`). Manual CMake builds may use another generator.

## Building

### Quick start

```bash
# Linux / macOS
./build.sh

# Windows (Developer Command Prompt)
build.bat
```

`build.sh` builds and runs the tests, builds the plugin, and installs it. Set `IDA_PLUGINS_DIR` to override the install directory (default: `~/ida-free-9.4/plugins`). On Windows, `build.bat` builds and runs the tests and builds the plugin. Use `build.bat --install` to install it, optionally passing a plugin directory after `--install`. Both scripts accept an `IDASDK` override (default: the `idasdk/src` submodule).

### Manual build

```bash
# Tests only (no IDA SDK required)
cmake -S . -B build/tests -DBUILD_PLUGIN=OFF -DBUILD_TESTS=ON
cmake --build build/tests --config Release

# Plugin
cmake -S . -B build/plugin -DBUILD_PLUGIN=ON -DBUILD_TESTS=OFF -DIDASDK=/path/to/idasdk
cmake --build build/plugin --config Release
```

The local Windows artifact is `build/windows-x64/plugin/Release/ida_mcp.dll`. Copy it to IDA Free's `plugins/` directory only while IDA is stopped. The release workflow publishes that binary as `ida_mcp-windows-x64.dll`.

Pre-built binaries are available on the [releases page](https://github.com/0xshlomil/ida-free-mcp/releases).

## Architecture

```
IDA Plugin (plugin.cpp)
  └─ McpPlugmod
       ├─ McpProtocol (mcp.h)        ← Tool/resource registry, MCP methods
       │    └─ JsonRpcRegistry        ← JSON-RPC 2.0 dispatch
       └─ McpHttpServer (server.h)    ← HTTP routes, CORS, SSE
```

All IDA SDK and widget operations are marshalled to IDA's main thread with heap-owned `execute_sync(MFF_WRITE | MFF_NOWAIT)` requests. The MCP worker can therefore enforce a timeout even when IDA's UI thread is unavailable; queued requests are canceled, while callbacks that already started retain their captured state until they finish. Most tools wrap the entire handler. `decompile`, `pseudocode_area`, and pseudocode-local `rename` keep orchestration on the MCP worker and schedule individual UI stages on the main thread so each `process_ui_action` runs in a separate UI request.

**Transports:** Streamable HTTP (`POST /mcp`) and SSE (`GET /sse`).

## Tools & Resources

**37 tools** organized into 7 groups. Pure validation and batch orchestration may run on an MCP worker; every operation that touches IDA state or widgets runs on IDA's main thread.

| Group | Tools |
|---|---|
| **Core** | `int_convert`, `lookup_funcs`, `list_funcs`, `list_globals`, `imports`, `find_regex` |
| **Analysis** | `disasm`, `xrefs_to`, `xrefs_to_field`, `callees`, `callgraph`, `basic_blocks`, `find`, `find_bytes`, `export_funcs` |
| **Memory** | `get_bytes`, `get_string`, `get_int`, `get_global_value`, `patch`, `put_int` |
| **Modify** | `set_comments`, `rename`, `patch_asm`, `define_func`, `define_code`, `undefine` |
| **Types** | `declare_type`, `read_struct`, `search_structs`, `set_type` |
| **Stack** | `stack_frame`, `declare_stack`, `delete_stack` |
| **Pseudocode GUI** | `decompile`, `pseudocode_area`, `debug_mode` |

`decompile` uses the IDA Free pseudocode GUI and reads its custom viewer. It navigates a healthy existing pseudocode tab in place when possible and invokes `hx:GenPseudo` only when a view must be generated. This prevents repeated analysis calls from accumulating one tab per function. Existing user-created pseudocode tabs are never closed automatically. The tool does not initialize or call the programmatic Hex-Rays SDK interface.

### Renaming enums, structure fields, and pseudocode locals in IDA Free

Named enum types can be renamed through IDA's ordinary persistent type system:

```json
{
  "batch": {
    "enum": [
      {
        "old": "OldDirection",
        "name": "Direction"
      }
    ]
  }
}
```

The operation accepts enum types only, rejects invalid identifiers and collisions with any
existing named type, and verifies the rename by reloading the enum under the new name and
checking its stable type ID.

The unified `rename` tool can persistently rename a direct member of a named structure or union
through IDA's ordinary type system. This operation does not require the Hex-Rays SDK:

```json
{
  "batch": {
    "struct": [
      {
        "struct": "WeaponInfo",
        "old": "field_4",
        "name": "damage"
      }
    ]
  }
}
```

Each result identifies the type and member, reports the UDT kind and member index, and sets
`persisted` and `verified` only after reloading the named type from IDA's local type library.
Invalid identifiers, missing types or members, collisions, frame types, read-only stock types,
and persistence failures are reported per item.

The unified `rename` tool distinguishes IDA stack-frame members from pseudocode locals. Use `batch.stack` only for a frame member. Use `batch.local` for register locals, ordinary stack locals, split/generated aliases, and already user-named pseudocode locals. The two operations never silently fall back to one another.

```json
{
  "batch": {
    "local": [
      {
        "addr": "0xA3A80",
        "old": "baseForwardSpeeda",
        "name": "vAdjustedForwardSpeed"
      }
    ]
  }
}
```

For each local item, the plugin serializes access to IDA's UI, opens the function with `hx:GenPseudo`, finds the exact whole-identifier declaration, moves the custom-viewer cursor there, invokes `hx:Rename` (or IDA's ordinary `Rename` action), and semantically answers IDA's identifier prompt. It immediately verifies the refreshed view, but defers destructive close/reopen persistence checks until the local category has finished. Results report `ok: true` only when the requested name remains present after that check and include `backend: "ida_free_gui"`, `lvar_changed`, `verified`, `persisted`, the normalized function address, and a detailed error on failure.

One batch uses a single GUI backend and processes local items sequentially. Every item gets independent open, resolution, submit, refresh, result, and cleanup stages. Successful items are then grouped by function and receive one shared persistence close/reopen, preserving mixed-result ordering while avoiding repeated teardown of the same Hex-Rays view. An ambiguous or missing name is a per-item error and does not prevent later items from running. A main-thread timeout marks the GUI session unusable, so later items fail without queuing more work behind a stalled UI. Diagnostic stage messages are written to IDA's output window with the batch item index, address, and requested rename.

Pseudocode widget closure is deferred inside IDA even after `close_widget()` returns. Before closing, the plugin explicitly activates an existing IDA disassembly widget, forces address navigation with `UIJMP_IDAVIEW`, and verifies in the following UI request that pseudocode is no longer current. It then waits for the matching `ui_widget_invisible` notification and for a queued idle-loop barrier before navigating or invoking `hx:GenPseudo` again. The shared pseudocode GUI gate remains held for this entire quiescence period. This prevents a global jump from being routed through Hex-Rays' stale current-view context while that context is being destroyed.

This backend depends on the interactive pseudocode and Rename actions bundled with IDA Free 9.3. It intentionally does not expose SDK-only decompiler comments, local-variable tables, locators, type editing, or other programmatic decompiler facilities. GUI operations are sequential and a local batch is not atomic. A timeout can bound the MCP response and safely cancel queued work, but it cannot interrupt an IDA callback that has already started; if IDA itself is stuck inside that callback, the application may still require manual recovery.

### Expanding and collapsing pseudocode

`pseudocode_area` controls IDA Free's registered pseudocode GUI actions without using the
Hex-Rays SDK. It can expand or collapse the ctree item at a visible one-based line and column,
or the function's declarations section:

```json
{
  "items": [
    {
      "addr": "0xA3A80",
      "action": "expand",
      "scope": "item",
      "line": 42,
      "column": 3
    },
    {
      "addr": "0xA3A80",
      "action": "expand",
      "scope": "declarations"
    }
  ]
}
```

Operations are serialized with decompilation and local renaming, processed sequentially, and
verified by rereading the visible pseudocode after the action. Successful results contain the
complete refreshed pseudocode plus before/after line counts. A line number always refers to the
currently visible pseudocode returned by the most recent `decompile` or `pseudocode_area` call;
folding an earlier item can therefore change line numbers for later requests.

**11 MCP resources** for read access to IDA state: `ida://idb/metadata`, `ida://idb/segments`, `ida://idb/entrypoints`, `ida://cursor`, `ida://selection`, `ida://types`, `ida://structs`, `ida://struct/{name}`, `ida://import/{name}`, `ida://export/{name}`, `ida://xrefs/from/{addr}`.

## Dependencies

All vendored in `deps/` (header-only): [nlohmann/json](https://github.com/nlohmann/json), [cpp-httplib](https://github.com/yhirose/cpp-httplib), [doctest](https://github.com/doctest/doctest).

## License

See [LICENSE](LICENSE) file.
