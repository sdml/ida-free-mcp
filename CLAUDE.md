# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

IDA Free MCP is a C++17 IDA Free 9.4 plugin that exposes IDA's analysis capabilities via an MCP (Model Context Protocol) server over HTTP, enabling LLMs to perform reverse engineering tasks. It runs an HTTP server on `0.0.0.0:13337` (default) inside IDA's process. Multiple IDA instances are supported — the server auto-increments the port if already in use and writes instance info to `~/.ida-mcp/instances/<pid>.json`.

## Build Commands

```bash
# Build tests only (no IDA SDK required)
cmake -S . -B build/tests -DBUILD_PLUGIN=OFF -DBUILD_TESTS=ON
cmake --build build/tests -j$(nproc)

# Run tests
./build/tests/ida_mcp_tests
# Or via ctest:
cd build/tests && ctest --output-on-failure

# Build plugin (requires IDA SDK path)
git submodule update --init idasdk
cmake -S . -B build/plugin -DBUILD_PLUGIN=ON -DBUILD_TESTS=OFF -DIDASDK=$PWD/idasdk/src   # absolute path: a relative one breaks CMake re-configure
cmake --build build/plugin -j$(nproc)

# Install plugin to IDA
cp build/plugin/ida_mcp.so ~/ida-free-9.4/plugins/
```

The convenience script `build.sh` wraps these steps (override with `IDASDK` and `IDA_PLUGINS_DIR`). On Windows, `build.bat` uses the `Ninja Multi-Config` generator, runs the same test/build sequence, and installs only when invoked with `--install`.

## Versioning

`VERSION` is semantic `MAJOR.MINOR.PATCH`. Do not bump it while implementing a feature or fix. For each local plugin build that must be distinguishable in IDA, increment `VERSION_SUFFIX` with lowercase letters (`a` → `b` → `z` → `aa`). CMake concatenates them into `IDA_MCP_VERSION_DISPLAY` (`1.1.4a`), which IDA prints on load, shows in the Plugins menu, reports as MCP `serverInfo.version`, and writes to `~/.ida-mcp/instances/<pid>.json`. Use that display string to confirm the rebuilt plugin is loaded.

**Pre-push bump is mandatory.** Immediately before push or release, in a dedicated commit that contains only the version files (no in-progress later work): increment the `PATCH` number in `VERSION` and clear `VERSION_SUFFIX` so the pushed identity is the new semantic version with no letters (for example `1.1.4i` → pushed `1.1.5`). Do not push a `VERSION_SUFFIX`. After that bump is on the remote, the next local feature or fix starts at the new `VERSION` plus suffix `a` (`1.1.5a`). Never keep incrementing the old suffix (`1.1.4j`) once the work being published should already be `1.1.5`. The release workflow requires an empty suffix, matches the tag to `VERSION`, and publishes versioned artifact filenames.

## Architecture

**Protocol stack** (bottom to top):
```
JSON-RPC 2.0 (jsonrpc.h)  →  MCP Protocol (mcp.h)  →  HTTP Server (server.h)
```

**Plugin lifecycle**: `plugin.cpp` defines `McpPlugmod` which creates `McpProtocol`, registers all tools and resources, then starts `McpHttpServer`. Toggled via Ctrl+Alt+M in IDA.

**Thread synchronization** (`sync.h`): All IDA SDK and widget operations must run on the main thread. `execute_on_main_thread()` queues a heap-owned `execute_sync(MFF_WRITE | MFF_NOWAIT)` request, then waits with bounded timeout and cancellation support; callbacks must own their captured inputs because a request that has already started may finish after the waiting MCP worker times out. Most handlers use `ida_sync_tool()` around the whole operation. `decompile`, `pseudocode_area`, pseudocode-local `rename`, and `pseudocode_comment` orchestrate on the MCP worker and schedule each UI stage separately because IDA processes at most one `process_ui_action()` in a UI request. Navigation to a stable disassembly view and `hx:GenPseudo` are separate UI turns; F5 is refused unless the current widget is disassembly of the requested function and no MCP-owned pseudocode teardown is pending. Every `hx:GenPseudo` submission keeps dialog suppression active through a subsequent idle-loop `ui_request_t` barrier, and the worker waits for that barrier before cleanup or another pseudocode action. `close_widget()` is deferred: before reopening pseudocode, explicitly activate a disassembly widget, force address navigation with `UIJMP_IDAVIEW`, verify in the next UI request that pseudocode is no longer current, wait for the matching `ui_widget_invisible` notification, then wait for a separate idle-loop barrier. Restore the pre-operation widget only in a later main-thread request after that close barrier returns. Separate `execute_sync()` callbacks alone are not teardown barriers.

**Tool groups** (each in `src/tools/`): core, analysis, memory, modify, types, stack, decompiler. Each file exports a `register_*_tools(McpProtocol&)` function called from `plugin.cpp`.

**Resources** (`src/resources/`): MCP resources like `ida://idb/metadata` and `ida://functions/{pattern}`.

**Output limiting**: Large outputs are cached in-memory and served via `/output/{id}.json` instead of inline. Configurable max chars (50K default).

## Key Design Constraints

- **`ida_pre.h` must be included before IDA headers**: It wraps `<ida.hpp>` and `#undef`s dangerous macros (`snprintf`, `getenv`, etc.) that IDA's `pro.h` redefines. This allows third-party headers (json, httplib) to compile. In plugin code, use IDA-prefixed functions (`qsnprintf`, `qgetenv`) instead.

- **`IDA_MCP_TESTING` define**: When set, IDA SDK includes are disabled so tests compile standalone. Tests cover JSON-RPC, MCP/server transport, utilities, rename input/declaration parsing, result reporting, enum-member add input parsing, pseudocode listing identity (including wrapper-callee classification and distinct generation-error codes), mocked GUI state transitions, and pseudocode comment visibility/persistence.

- **Pseudocode uses IDA Free GUI integration**: read-only `decompile` may borrow an exact matching user viewer without activating or navigating it. Otherwise `decompile`, local rename, `pseudocode_comment`, and pseudocode-area operations navigate to disassembly, then generate an MCP-owned temporary with `process_ui_action("hx:GenPseudo")` on a later UI turn, operate on that exact viewer, close it through the tracked deferred-teardown state machine in success/error cleanup, and restore the previously active widget. Never close or repurpose a user-owned pseudocode viewer. If F5 on a tiny wrapper produces the callee listing, `decompile` returns that listing with `displayed: "callee"`. If Hex-Rays shows the wrapper under a different prototype name and no banner, it returns `displayed: "wrapper"` instead of a generic identity failure. Interactive tools still require an MCP-owned viewer of the requested function, but they accept a unique-callee wrapper listing as that function. Generation failures report distinct codes (`hx_genpseudo_rejected`, `identity_mismatch`, `teardown_pending`, `current_widget_not_disassembly`) plus widget titles and the first listing lines. Post-close persistence verification uses `OpenMode::force_generate` so it cannot pass against a stale view. `rename.batch.local` moves the viewer cursor to a parsed declaration, invokes the interactive Rename action, answers the identifier prompt through the UI notification hook, and performs lifecycle-safe persistence close/reopen verification. `pseudocode_comment` moves the viewer cursor to a visible line, invokes `hx:EditCmt` or `hx:EditBlockCmt`, answers the comment prompt through the UI notification hook, and performs the same lifecycle-safe persistence close/reopen verification. Distinct from `set_comments`, which only writes ordinary disassembly comments. `pseudocode_area` uses the registered `hx:CollapseItem`, `hx:ExpandItem`, `hx:CollapseDecls`, and `hx:ExpandDecls` actions and verifies the refreshed visible text. Do not add programmatic decompiler SDK types or initialization paths.

- **Named structure fields use the ordinary type system**: `rename.batch.struct` loads an attached named `tinfo_t`, renames a direct structure or union member with `rename_udm()`, and reloads the named type to verify persistence. This is a core IDA Free SDK operation and must stay distinct from both function-frame members (`batch.stack`) and pseudocode locals (`batch.local`).
- **Named enums use the ordinary type system**: `rename.batch.enum` accepts enum types only, calls `tinfo_t::rename_type()`, and reloads the new name to verify the stable TID and persistence. It must reject collisions with any named type.
- **Named enum members use the ordinary type system**: `read_enum` / `search_enums` list members of an attached named enum. `rename.batch.enum_member` loads that enum, renames a member with `rename_edm()`, and reloads the named type to verify the member name and value persist. `add_enum_member` appends a member with `add_edm()` and reloads the named type to verify the new name and value persist. Distinct from enum type rename (`batch.enum`) and from recreating the type with `declare_type`.

- **All dependencies are vendored** in `deps/`: nlohmann/json (`json.hpp`), cpp-httplib (`httplib.h`), doctest (`doctest.h`). No package manager.

## Namespaces

`mcp` (protocol/tools), `server` (HTTP), `jsonrpc` (JSON-RPC), `idasync` (thread sync), `utils` (utilities)

## Environment Variables

- `IDA_MCP_PORT`: Base port for the HTTP server (default `13337`). If the port is in use, the server tries up to 10 successive ports.
- `IDA_MCP_TOOL_TIMEOUT_SEC`: Tool execution timeout (default varies)
- `IDA_MCP_URL`: Download base URL (default `http://127.0.0.1:<actual_port>`)

## HTTP Routes

- `POST /mcp` — Streamable HTTP JSON-RPC dispatch
- `GET /mcp`, `DELETE /mcp` — HTTP 405 because standalone server streaming and Streamable HTTP sessions are not implemented
- `GET /sse` — Legacy SSE stream and session allocation
- `POST /sse?session={id}` — Legacy SSE JSON-RPC dispatch
- `GET /output/{id}.json` — Cached large outputs
