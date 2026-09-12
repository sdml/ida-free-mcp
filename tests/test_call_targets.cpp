#include <doctest.h>

#include "tools/call_targets.h"

#include <vector>

using call_targets::OutgoingXref;
using call_targets::callgraph_node_ea;
using call_targets::is_call_xref;
using call_targets::unique_call_targets;

TEST_SUITE("call target resolution") {

TEST_CASE("only near and far call xrefs are call targets") {
    CHECK(is_call_xref(call_targets::kCallNear));
    CHECK(is_call_xref(call_targets::kCallFar));
    CHECK(is_call_xref(call_targets::kCallNear | 0x20));  // XREF_USER
    CHECK_FALSE(is_call_xref(call_targets::kJumpNear));
    CHECK_FALSE(is_call_xref(call_targets::kJumpFar));
    CHECK_FALSE(is_call_xref(call_targets::kOrdinaryFlow));
    CHECK_FALSE(is_call_xref(1));  // data-style xref
}

TEST_CASE("callees use linear xref destinations, not CS:offset") {
    // DecreaseTimersAndWaitTillNextFrame @ 0xd0f85 on a 32-bit segmented IDB.
    // CALL rel32 at 0xd0ffa stores CS:offset 0x16310 in op.addr; the listing
    // and IDA's xref graph convert that to linear 0x54910 (SetTimersElem).
    constexpr ea_t kFunc = 0xd0f85;
    constexpr ea_t kFuncEnd = 0xd0f85 + 0x7e;
    constexpr ea_t kCsOffset = 0x16310;

    const std::vector<OutgoingXref> xrefs = {
        {0xd0ffa, 0x54910, call_targets::kCallNear},  // SetTimersElem
        {0xd0f90, 0x54970, call_targets::kCallNear},  // CheckTrigger
        {0xd0f98, 0x67d71, call_targets::kCallFar},   // DecTimeCountersAndCallItsFuncIf0
        {0xd0fa0, 0x6c524, call_targets::kCallNear},
        {0xd0fa8, 0xcb811, call_targets::kCallNear},
        {0xd0fb0, 0xba8b5, call_targets::kCallNear},
        {0xd0fb8, 0xd0f90, call_targets::kJumpNear},  // internal jump, not a callee
        {0xd0fc0, 0x1000, 1},                        // data xref
        {0xd0fc8, 0xd0fd0, call_targets::kOrdinaryFlow},
        // CS:offset is not in the xref graph. If it were treated as an EA,
        // lookup_funcs("0x16310") is "Not a function" and callgraph can snap
        // get_func(offset) onto an unrelated overlapping range.
        {0x1000, kCsOffset, call_targets::kCallNear},  // outside this function
    };

    const auto targets = unique_call_targets(kFunc, kFuncEnd, xrefs);
    REQUIRE(targets.size() == 6);
    CHECK(targets[0] == 0x54910);
    CHECK(targets[1] == 0x54970);
    CHECK(targets[2] == 0x67d71);
    CHECK(targets[3] == 0x6c524);
    CHECK(targets[4] == 0xcb811);
    CHECK(targets[5] == 0xba8b5);

    for (ea_t target : targets) {
        CHECK(target != kCsOffset);
        CHECK(target != 0x16370);
        CHECK(target != 0x29771);
    }
}

TEST_CASE("duplicate call xrefs keep first-seen linear EA") {
    constexpr ea_t kFunc = 0x1000;
    constexpr ea_t kFuncEnd = 0x1100;
    const std::vector<OutgoingXref> xrefs = {
        {0x1010, 0x54910, call_targets::kCallNear},
        {0x1020, 0x54970, call_targets::kCallNear},
        {0x1030, 0x54910, call_targets::kCallNear},
        {0x1040, 0x54910, call_targets::kCallFar},
    };

    const auto targets = unique_call_targets(kFunc, kFuncEnd, xrefs);
    REQUIRE(targets.size() == 2);
    CHECK(targets[0] == 0x54910);
    CHECK(targets[1] == 0x54970);
}

TEST_CASE("targets without a function are still the linear EA") {
    constexpr ea_t kFunc = 0x2000;
    constexpr ea_t kFuncEnd = 0x2100;
    constexpr ea_t kImport = 0x401000;
    const std::vector<OutgoingXref> xrefs = {
        {0x2010, kImport, call_targets::kCallNear},
    };

    const auto targets = unique_call_targets(kFunc, kFuncEnd, xrefs);
    REQUIRE(targets.size() == 1);
    CHECK(targets[0] == kImport);
    CHECK(callgraph_node_ea(kImport, BADADDR) == kImport);
}

TEST_CASE("callgraph snaps linear targets to the containing function") {
    CHECK(callgraph_node_ea(0x54910, 0x54910) == 0x54910);
    CHECK(callgraph_node_ea(0x54920, 0x54910) == 0x54910);
    CHECK(callgraph_node_ea(0xcb811, 0xcb811) == 0xcb811);

    // A CS:offset such as 0x8d211 can fall inside TileFunc_92_L1 @ 0x8d18b.
    // That snap is only valid if 0x8d211 was a linear EA, which it is not
    // for the 0xd0f85 call to DecreaseAfflictionTimers... @ 0xcb811.
    CHECK(callgraph_node_ea(0xcb811, 0xcb811) != 0x8d18b);
    CHECK(callgraph_node_ea(0xba8b5, 0xba8b5) != 0x7bfdf);
}

TEST_CASE("empty function has no callees") {
    const auto targets = unique_call_targets(0xd0f85, 0xd1003, {});
    CHECK(targets.empty());
}

}  // TEST_SUITE
