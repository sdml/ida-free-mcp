#pragma once

#include "../utils.h"

#include <vector>

namespace call_targets {

/// IDA ::cref_t values for call xrefs. Mirrored so tests compile without the SDK.
constexpr int kCallFar = 16;   // fl_CF
constexpr int kCallNear = 17;  // fl_CN
constexpr int kJumpFar = 18;   // fl_JF
constexpr int kJumpNear = 19;  // fl_JN
constexpr int kOrdinaryFlow = 21;  // fl_F
constexpr int kXrefTypeMask = 0x1F;  // XREF_MASK

inline bool is_call_xref(int type) {
    const int kind = type & kXrefTypeMask;
    return kind == kCallFar || kind == kCallNear;
}

struct OutgoingXref {
    ea_t from = BADADDR;
    ea_t to = BADADDR;
    int type = 0;
};

/// Unique call targets (linear EAs) whose source is in [func_start, func_end).
/// First-seen order. Jump, data, and ordinary-flow xrefs are ignored.
/// Call targets come from IDA's xref graph (`xb.to`), never from `op.addr`.
std::vector<ea_t> unique_call_targets(
    ea_t func_start,
    ea_t func_end,
    const std::vector<OutgoingXref>& xrefs);

/// Callgraph nodes use the function start when the linear target is inside a
/// function; otherwise the linear target itself (imports, thunks). Never pass
/// a CS:offset — `get_func(offset)` can snap to an unrelated overlapping range.
ea_t callgraph_node_ea(ea_t linear_target, ea_t containing_function_start);

}  // namespace call_targets
