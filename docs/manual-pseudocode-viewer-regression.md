# Manual IDA Free pseudocode-viewer regression

Run this check against a plugin built from the change under test. Confirm the
version printed in IDA's Output window matches the build before counting tabs.
Use a small database with at least 20 decompilable functions, one invalid
address, and (if available) one function for which the decompiler reports an
error.

## Baseline

1. Open the IDB in IDA Free and start the MCP server.
2. Close any pseudocode tabs left by earlier test runs.
3. Open one function in pseudocode manually. Leave that user-owned tab open,
   note the displayed function and cursor position, then activate a distinct
   IDA View or another non-pseudocode widget.
4. Record the pseudocode-tab count and the title of the active widget.

## Checks

1. Call `decompile` 20 times with the same valid function address. Verify every
   successful response contains the same pseudocode as one direct baseline
   call. After all calls, the pseudocode-tab count must equal the baseline.
2. Call `decompile` once for each of 20 different valid function addresses.
   The count must still equal the baseline after every call and at the end.
3. Call `decompile` with an invalid address, then with the known decompilation
   failure address. Repeat each once to cover retry/error cleanup. Neither call
   may leave a new pseudocode tab.
4. Activate the pre-existing user pseudocode tab. Confirm it is still open and
   still displays the function noted in the baseline; it must not have been
   navigated to any MCP-requested function.
5. Repeat one valid `decompile` call while each of these is active in turn: an
   IDA View, the user pseudocode tab, and a non-listing widget such as Functions.
   After each call, confirm that the same widget is active again. If the widget
   was closed manually during the call, restoration may be skipped.
6. Run a `pseudocode_area` expand/collapse request, a `rename` request with
   at least one `batch.local` item, and a `pseudocode_comment` request that
   writes then clears a line comment. Confirm their returned
   pseudocode/result is correct, persistence verification succeeds for the
   rename and comment, the user-owned tab is not closed or navigated, and the
   final tab count equals the baseline.
7. Issue four `decompile` calls in parallel (Stonekeep: `LoadLevel` `0x734b0`,
   `StartNewGame` `0x8b37a`, `SetupStartLevel` `0xd8f05`,
   `DoesAnyGameInfoFileExists` `0x43cfb`). Each call must succeed, or fail with
   a distinct `code` (`hx_genpseudo_rejected`, `identity_mismatch`, or
   `teardown_pending`) plus `widget_titles` and `listing_preview`. A generic
   identity failure without those fields is a test failure. After the four
   calls, the pseudocode-tab count must equal the baseline.
8. Retry those same four functions sequentially. All four must succeed, and
   the tab count must still equal the baseline.
9. Decompile a 6-instruction callee wrapper (Stonekeep: `FadeInScreen`
   `0x9b63e`, which is `FadePalette(0, 4)`). The call must return a listing and
   must not report a generic identity failure. Acceptable successes:
   - `displayed: "requested"` when the listing header is `FadeInScreen` (with
     or without a `//----- (addr) -----` banner).
   - `displayed: "callee"` when Hex-Rays shows `FadePalette`, with
     `displayed_name` / `displayed_addr`.
   - `displayed: "wrapper"` when Hex-Rays shows the same unique-callee thunk
     under a different prototype name and no banner (observed:
     `FadeOutScreenFrom0To4()` calling `FadePalette(0, 4)`), with
     `displayed_name` set to that prototype. The tab count must equal the
     baseline afterwards.

## Failure-path observation

Keep IDA's Output window visible during the checks. Every submitted generation
should log `generation idle barrier complete`. Every MCP-created viewer should
then log a `widget closing`, `widget invisible`, and close `idle barrier
complete` sequence. A generation/cleanup timeout or a message refusing to
close a user-owned viewer is a test failure and should be recorded with the
address and active-widget state that produced it.
