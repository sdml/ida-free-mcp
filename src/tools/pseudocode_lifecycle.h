#pragma once

#include <cstdint>
#include <vector>

/// Pure decisions behind the IDA Free pseudocode GUI integration. Pseudocode
/// viewers are never closed: an existing viewer (the user's or the single one
/// the MCP created) is navigated to the requested function, and a new viewer
/// is generated from disassembly only when no pseudocode viewer is open.
namespace pseudocode_lifecycle {

using ViewerToken = std::uintptr_t;

/// Choose which open pseudocode viewer to navigate to another function: the
/// viewer the MCP created earlier, then IDA's current pseudocode viewer, then
/// the first open one. Returns 0 when no pseudocode viewer is open.
ViewerToken choose_navigation_target(const std::vector<ViewerToken>& open,
                                     ViewerToken mcp_viewer,
                                     ViewerToken current);

/// How a navigated or regenerated viewer's listing relates to the request.
enum class ListingMatch {
    /// The listing header is the requested function.
    requested,
    /// An acceptable substitute: a unique-callee wrapper listing, or a callee
    /// listing when the caller allows one.
    substitute,
    /// Any other function.
    other,
};

enum class ListingDecision {
    accept,
    /// The decompiler may still be replacing the previous listing.
    wait,
    fail,
};

/// Decide whether a navigated viewer now shows the request. A substitute
/// listing that is still the function the viewer showed before navigation is
/// treated as not yet updated while `can_wait` holds, because a viewer that
/// previously showed a callee would otherwise be accepted before the jump
/// takes effect.
ListingDecision judge_listing(ListingMatch match,
                              bool shows_prior_function,
                              bool can_wait);

} // namespace pseudocode_lifecycle
