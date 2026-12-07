# Manual IDA Free pseudocode-viewer regression

Run this check against a plugin built from the change under test. Confirm the
version printed in IDA's Output window matches the build before counting tabs.
Use a small database with at least 20 decompilable functions, one invalid
address, and (if available) one function for which the decompiler reports an
error.

The plugin never closes pseudocode tabs. Any open tab may be navigated to the
requested function; a new tab is created only when none is open, and that tab
is kept for later calls. The tab count therefore never grows by more than one.

## Baseline

1. Open the IDB in IDA Free and start the MCP server.
2. Close every pseudocode tab.
3. Activate an IDA View and record the title of the active widget.

## Checks

1. With no pseudocode tab open, call `decompile` once. Exactly one pseudocode
   tab must now exist and show the requested function.
2. Call `decompile` 20 times with the same valid function address. Every
   response must contain the same pseudocode, and the tab count must stay one.
3. Call `decompile` once for each of 20 different valid function addresses.
   Every response must show its requested function, and the tab count must
   stay one after every call.
4. Call `decompile` with an invalid address, then with the known decompilation
   failure address. Repeat each once. Neither call may create a tab.
5. Open a second pseudocode tab manually on some function. Call `decompile`
   for a different function: the MCP's own tab (from check 1) must be the one
   navigated, the manual tab keeps its function, and the count stays two.
   Close the MCP's tab manually and repeat: the manual tab is now navigated and
   no new tab appears.
6. Repeat one valid `decompile` call while each of these is active in turn: an
   IDA View, a pseudocode tab, and a non-listing widget such as Functions.
   After each call, confirm that the same widget is active again.
7. Run a `pseudocode_area` expand/collapse request, a `rename` request with
   at least one `batch.local` item, and a `pseudocode_comment` request that
   writes then clears a line comment. Confirm their returned
   pseudocode/result is correct, persistence verification succeeds for the
   rename and comment, and no tab was created or closed.
8. Issue four `decompile` calls in parallel (Stonekeep: `LoadLevel` `0x734b0`,
   `StartNewGame` `0x8b37a`, `SetupStartLevel` `0xd8f05`,
   `DoesAnyGameInfoFileExists` `0x43cfb`). Each call must succeed, or fail with
   a distinct `code` (`hx_genpseudo_rejected`, `identity_mismatch`,
   `current_widget_not_disassembly`, or `current_widget_not_target_pseudocode`)
   plus `widget_titles` and `listing_preview`. The tab count must not grow.
9. Retry those same four functions sequentially. All four must succeed.
10. Decompile a 6-instruction callee wrapper (Stonekeep: `FadeInScreen`
    `0x9b63e`, which is `FadePalette(0, 4)`), then decompile it again. Both
    calls must return a listing without a generic identity failure, and the
    second must not stall for long. Acceptable successes:
    - `displayed: "requested"` when the listing header is `FadeInScreen` (with
      or without a `//----- (addr) -----` banner).
    - `displayed: "callee"` when Hex-Rays shows `FadePalette`, with
      `displayed_name` / `displayed_addr`.
    - `displayed: "wrapper"` when Hex-Rays shows the same unique-callee thunk
      under a different prototype name and no banner (observed:
      `FadeOutScreenFrom0To4()` calling `FadePalette(0, 4)`), with
      `displayed_name` set to that prototype.

## Failure-path observation

Keep IDA's Output window visible during the checks. Every submitted jump or
`hx:GenPseudo` should log `generation idle barrier complete`. A generation
timeout, a `current_widget_not_target_pseudocode` failure, or any pseudocode tab
closing during a call is a test failure and should be recorded with the address
and active-widget state that produced it.
