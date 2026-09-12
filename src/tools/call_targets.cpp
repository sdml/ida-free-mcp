#ifndef IDA_MCP_TESTING
#include "../ida_pre.h"
#endif

#include "call_targets.h"

#include <unordered_set>

namespace call_targets {

std::vector<ea_t> unique_call_targets(
    ea_t func_start,
    ea_t func_end,
    const std::vector<OutgoingXref>& xrefs) {
    std::vector<ea_t> targets;
    std::unordered_set<ea_t> seen;

    for (const auto& xref : xrefs) {
        if (xref.from < func_start || xref.from >= func_end) continue;
        if (!is_call_xref(xref.type)) continue;
        if (xref.to == BADADDR) continue;
        if (!seen.insert(xref.to).second) continue;
        targets.push_back(xref.to);
    }

    return targets;
}

ea_t callgraph_node_ea(ea_t linear_target, ea_t containing_function_start) {
    if (containing_function_start == BADADDR) return linear_target;
    return containing_function_start;
}

}  // namespace call_targets
