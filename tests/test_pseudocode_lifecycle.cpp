#include "doctest.h"
#include "tools/pseudocode_lifecycle.h"

using namespace pseudocode_lifecycle;

TEST_SUITE("pseudocode viewer ownership") {
TEST_CASE("new exact current viewer is MCP-owned and closed by default") {
    const Selection selected = select_generated(
        {0x10},
        {{0x10, false}, {0x20, true}},
        0x20);

    REQUIRE(selected);
    CHECK(selected.token == 0x20);
    CHECK(selected.ownership == Ownership::mcp_temporary);
    CHECK(should_close(selected.ownership));
    CHECK_FALSE(should_close(selected.ownership, true));
}

TEST_CASE("pre-existing exact viewer stays user-owned") {
    const Selection selected = select_generated(
        {0x10, 0x20},
        {{0x10, false}, {0x20, true}},
        0x20);

    REQUIRE(selected);
    CHECK(selected.token == 0x20);
    CHECK(selected.ownership == Ownership::user_owned);
    CHECK_FALSE(should_close(selected.ownership));
}

TEST_CASE("new exact viewer wins over a matching user viewer") {
    const Selection selected = select_generated(
        {0x10},
        {{0x10, true}, {0x20, true}},
        0x10);

    REQUIRE(selected);
    CHECK(selected.token == 0x20);
    CHECK(selected.ownership == Ownership::mcp_temporary);
}

TEST_CASE("polling waits for a classified new viewer even when a user tab matches") {
    const std::vector<ViewerToken> before{0x10};
    CHECK_FALSE(select_generated(before, {{0x10, true}}, 0x10, false));
    CHECK_FALSE(select_generated(before, {{0x10, true}, {0x20, false}}, 0x20, false));

    const auto selected = select_generated(
        before, {{0x10, true}, {0x20, true}}, 0x10, false);
    REQUIRE(selected);
    CHECK(selected.token == 0x20);
    CHECK(selected.ownership == Ownership::mcp_temporary);
}

TEST_CASE("failed generation still identifies its new current viewer") {
    CHECK(select_created_for_cleanup(
        {0x10}, {0x10, 0x20}, 0x20) == 0x20);
}

TEST_CASE("failed generation never guesses among multiple new viewers") {
    CHECK(select_created_for_cleanup(
        {0x10}, {0x10, 0x20, 0x30}, 0) == 0);
}

TEST_CASE("a pre-existing current viewer is never classified for cleanup") {
    CHECK(select_created_for_cleanup(
        {0x10}, {0x10}, 0x10) == 0);
}

TEST_CASE("twenty temporary calls model a stable tab set") {
    const std::vector<ViewerToken> user_tabs = {0x10, 0x11};
    std::vector<ViewerToken> open_tabs = user_tabs;

    for (ViewerToken index = 0; index < 20; ++index) {
        const ViewerToken temporary = 0x100 + index;
        const Selection selected = select_generated(
            open_tabs,
            {{0x10, false}, {0x11, false}, {temporary, true}},
            temporary);
        REQUIRE(selected);
        REQUIRE(should_close(selected.ownership));
        // The cleanup state machine removes only the selected MCP temporary.
        CHECK(selected.token == temporary);
    }

    CHECK(open_tabs == user_tabs);
}
}
