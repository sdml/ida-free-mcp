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

Multiple IDA sessions can run MCP simultaneously — the port auto-increments if already in use (up to 10 attempts). Each instance writes its port, PID, IDB path, and plugin version to `~/.ida-mcp/instances/<pid>.json`. Stale files from crashed sessions are cleaned up automatically.

### Environment variables

| Variable | Description | Default |
|---|---|---|
| `IDA_MCP_PORT` | Base port for the HTTP server | `13337` |
| `IDA_MCP_TOOL_TIMEOUT_SEC` | Tool execution timeout in seconds | — |
| `IDA_MCP_URL` | Download base URL for large outputs | `http://127.0.0.1:<port>` |

## Requirements

- **CMake** 3.16+ and a **C++17** compiler (GCC, Clang, or MSVC)
- **IDA SDK** (for building the plugin; not needed for tests)
- **IDA Free 9.4**. Windows x64 is live-validated; CI also build-checks Linux and macOS.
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

Windows installation defaults to `%APPDATA%\Hex-Rays\IDA Pro\plugins`. Pass a directory after `--install` to override it (quote paths containing spaces):

```bat
build.bat --install
build.bat --install "C:\path\to\IDA\plugins"
```

### Manual build

```bash
# Tests only (no IDA SDK required)
cmake -S . -B build/tests -DBUILD_PLUGIN=OFF -DBUILD_TESTS=ON
cmake --build build/tests --config Release

# Plugin
cmake -S . -B build/plugin -DBUILD_PLUGIN=ON -DBUILD_TESTS=OFF -DIDASDK=/path/to/idasdk
cmake --build build/plugin --config Release
```

The local Windows artifact is `build/windows-x64/plugin/Release/ida_mcp.dll`. Copy it to IDA Free's `plugins/` directory only while IDA is stopped. The release workflow publishes a versioned binary such as `ida_mcp-v<version>-windows-x64.dll`.

### Versioning

`VERSION` is the semantic `MAJOR.MINOR.PATCH` number. Bump it only immediately before push or release. While a feature or fix is in progress, put lowercase letters in `VERSION_SUFFIX` (`a`, `b`, `aa`, …) so IDA's load message, the Plugins menu, MCP `initialize` `serverInfo.version`, and `~/.ida-mcp/instances/<pid>.json` show `1.1.4a` without changing the real version. Increment the suffix on each local plugin rebuild you need to distinguish; clear `VERSION_SUFFIX` when you bump `VERSION` for push. The release workflow requires an empty suffix, matches the tag to `VERSION`, and publishes versioned artifact filenames.

Pre-built binaries are available on the [releases page](https://github.com/0xshlomil/ida-free-mcp/releases).

## Architecture

```
IDA Plugin (plugin.cpp)
  └─ McpPlugmod
       ├─ McpProtocol (mcp.h)        ← Tool/resource registry, MCP methods
       │    └─ JsonRpcRegistry        ← JSON-RPC 2.0 dispatch
       └─ McpHttpServer (server.h)    ← HTTP routes, CORS, SSE
```

All IDA SDK and widget operations are marshalled to IDA's main thread with heap-owned `execute_sync(MFF_WRITE | MFF_NOWAIT)` requests. The MCP worker can therefore enforce a timeout even when IDA's UI thread is unavailable; queued requests are canceled, while callbacks that already started retain their captured state until they finish. Most tools wrap the entire handler. `decompile`, `pseudocode_area`, `pseudocode_comment`, and pseudocode-local `rename` keep orchestration on the MCP worker and schedule individual UI stages on the main thread so each `process_ui_action` runs in a separate UI request.

**Transports:** Streamable HTTP (`POST /mcp`) and SSE (`GET /sse`).

## Tools & Resources

**41 tools** organized into 7 groups. Pure validation and batch orchestration may run on an MCP worker; every operation that touches IDA state or widgets runs on IDA's main thread.

| Group | Tools |
|---|---|
| **Core** | `int_convert`, `lookup_funcs`, `list_funcs`, `list_globals`, `imports`, `find_regex` |
| **Analysis** | `disasm`, `xrefs_to`, `xrefs_to_field`, `callees`, `callgraph`, `basic_blocks`, `find`, `find_bytes`, `export_funcs` |
| **Memory** | `get_bytes`, `get_string`, `get_int`, `get_global_value`, `patch`, `put_int` |
| **Modify** | `set_comments`, `rename`, `patch_asm`, `define_func`, `define_code`, `undefine` |
| **Types** | `declare_type`, `read_struct`, `search_structs`, `read_enum`, `search_enums`, `add_enum_member`, `set_type` |
| **Stack** | `stack_frame`, `declare_stack`, `delete_stack` |
| **Pseudocode GUI** | `decompile`, `pseudocode_area`, `pseudocode_comment`, `debug_mode` |

`decompile` uses the IDA Free pseudocode GUI and reads its custom viewer. It may read an exact matching user-opened pseudocode tab without activating or navigating it; otherwise it navigates to a stable disassembly view, then invokes `hx:GenPseudo` on a later UI turn (IDA accepts one `process_ui_action()` per request, and F5 is refused unless disassembly of the requested function is current and no MCP-owned teardown is pending). It keeps failure-dialog suppression active through a post-action idle barrier, reads the exact new MCP-owned viewer, and closes that temporary viewer after success or failure. If F5 on a tiny wrapper produces the callee listing, the result includes that listing and `displayed: "callee"`. If Hex-Rays shows the wrapper under a different prototype name and no banner, the result is `displayed: "wrapper"` with that prototype as `displayed_name` instead of an identity failure. Generation failures include a distinct `code` plus `widget_titles` and `listing_preview`. Cleanup waits for IDA's deferred widget teardown and restores the previously active widget in a later UI request when it still exists. Existing user-created pseudocode tabs are never repurposed or closed automatically. The tool does not initialize or call the programmatic Hex-Rays SDK interface. See [`docs/manual-pseudocode-viewer-regression.md`](docs/manual-pseudocode-viewer-regression.md) for the GUI tab-count regression procedure.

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

Named enum members can be listed with `read_enum` / `search_enums` and renamed in place with
`batch.enum_member`. This keeps the enum type and member values; it does not recreate the type:

```json
{
  "batch": {
    "enum_member": [
      {
        "enum": "PathFlags",
        "old": "SmNorthWall",
        "name": "PathNorthWall"
      }
    ]
  }
}
```

Each result identifies the enum and member, reports the member index and value, and sets
`persisted` and `verified` only after reloading the named enum and confirming the new member
name, the old name is gone, and the value is unchanged.

New members can be appended to an existing named enum with `add_enum_member`. This keeps the
enum type and existing members; it does not recreate the type with `declare_type`:

```json
{
  "items": [
    {
      "enum": "PathFlags",
      "name": "PathSecret",
      "value": "0x10",
      "comment": "hidden path"
    }
  ]
}
```

`value` accepts a decimal or `0x`-prefixed integer, or a JSON integer. `comment` is optional.
`bmask` is optional and only valid for bitmask enums. Each result reports `member_added`,
`member_index`, and `value`, and sets `persisted` and `verified` only after reloading the named
enum and confirming the new member name and value.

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

For each local item, the plugin serializes access to IDA's UI, opens the function in an MCP-owned temporary viewer with `hx:GenPseudo`, finds the exact whole-identifier declaration, moves the custom-viewer cursor there, invokes `hx:Rename` (or IDA's ordinary `Rename` action), and semantically answers IDA's identifier prompt. It immediately verifies the refreshed view, closes the per-item temporary, and defers the dedicated close/reopen persistence check until the local category has finished. Results report `ok: true` only when the requested name remains present after that check and include `backend: "ida_free_gui"`, `lvar_changed`, `verified`, `persisted`, the normalized function address, and a detailed error on failure.

One batch uses a single GUI backend and processes local items sequentially. Every item gets independent open, resolution, submit, refresh, result, temporary-viewer close, and active-widget restoration stages. Successful items are then grouped by function and receive one shared persistence close/reopen, preserving mixed-result ordering while avoiding repeated persistence verification for the same function. An ambiguous or missing name is a per-item error and does not prevent later items from running. A main-thread timeout marks the GUI session unusable, so later items fail without queuing more work behind a stalled UI. Diagnostic stage messages are written to IDA's output window with the batch item index, address, and requested rename.

Pseudocode widget closure is deferred inside IDA even after `close_widget()` returns. Before closing, the plugin explicitly activates an existing IDA disassembly widget, forces address navigation with `UIJMP_IDAVIEW`, and verifies in the following UI request that pseudocode is no longer current. It then waits for the matching `ui_widget_invisible` notification and for a queued idle-loop barrier before navigating or invoking `hx:GenPseudo` again. The shared pseudocode GUI gate remains held for this entire quiescence period. This prevents a global jump from being routed through Hex-Rays' stale current-view context while that context is being destroyed.

This backend depends on the interactive pseudocode, Rename, and comment actions bundled with IDA Free 9.4. It intentionally does not expose SDK-only decompiler user-comment tables, local-variable tables, locators, type editing, or other programmatic decompiler facilities. GUI operations are sequential and a local batch is not atomic. A timeout can bound the MCP response and safely cancel queued work, but it cannot interrupt an IDA callback that has already started; if IDA itself is stuck inside that callback, the application may still require manual recovery.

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

Operations are serialized with decompilation, local renaming, and pseudocode comments, processed sequentially, and
verified by rereading the visible pseudocode after the action. Successful results contain the
complete refreshed pseudocode plus before/after line counts. A line number always refers to the
currently visible pseudocode returned by the most recent `decompile`, `pseudocode_area`, or
`pseudocode_comment` call; folding an earlier item can therefore change line numbers for later requests.

### Writing comments in decompiled code

`pseudocode_comment` writes Hex-Rays comments through IDA Free's registered GUI actions. It does
not use the Hex-Rays SDK. `kind` defaults to `line` (`hx:EditCmt`, an indented `//` comment on the
current line or local variable). `kind: "block"` uses `hx:EditBlockCmt` and prints the comment
before the line. An empty `comment` string clears the comment at that location. This is distinct
from `set_comments`, which only writes ordinary disassembly/database comments.

```json
{
  "items": [
    {
      "addr": "0xA3A80",
      "line": 42,
      "comment": "decrypts the packet header",
      "kind": "line"
    }
  ]
}
```

For each item, the plugin serializes access to IDA's UI, opens the function in an MCP-owned
temporary viewer with `hx:GenPseudo`, moves the custom-viewer cursor to the requested one-based
visible line, invokes the comment action, and answers the comment prompt through the UI
notification hook. It immediately verifies the refreshed view, closes the per-item temporary, and
defers a dedicated close/reopen persistence check until every item has finished. Successful items
are then grouped by function and receive one shared persistence close/reopen. Results report
`ok: true` only when the requested comment remains visible after that check (or is gone, for a
clear) and include `backend: "ida_free_gui"`, `submitted`, `visible`, `verified`, `persisted`,
the normalized function address, and the refreshed pseudocode. Some pseudocode lines cannot host a
comment in Hex-Rays' coordinate system; those fail per item without aborting the rest of the batch.

**11 MCP resources** for read access to IDA state: `ida://idb/metadata`, `ida://idb/segments`, `ida://idb/entrypoints`, `ida://cursor`, `ida://selection`, `ida://types`, `ida://structs`, `ida://struct/{name}`, `ida://import/{name}`, `ida://export/{name}`, `ida://xrefs/from/{addr}`.

## Dependencies

All vendored in `deps/` (header-only): [nlohmann/json](https://github.com/nlohmann/json), [cpp-httplib](https://github.com/yhirose/cpp-httplib), [doctest](https://github.com/doctest/doctest).

## License

See [LICENSE](LICENSE) file.
