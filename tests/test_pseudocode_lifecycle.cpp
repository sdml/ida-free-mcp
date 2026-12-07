#include "doctest.h"
#include "tools/pseudocode_lifecycle.h"

using namespace pseudocode_lifecycle;

TEST_SUITE("pseudocode viewer selection") {
TEST_CASE("navigation reuses the MCP viewer first") {
    CHECK(choose_navigation_target({0x10, 0x20, 0x30}, 0x20, 0x30) == 0x20);
}

TEST_CASE("navigation uses the current viewer when the MCP viewer is gone") {
    CHECK(choose_navigation_target({0x10, 0x30}, 0x20, 0x30) == 0x30);
}

TEST_CASE("navigation uses the first open viewer otherwise") {
    CHECK(choose_navigation_target({0x10, 0x30}, 0, 0) == 0x10);
}

TEST_CASE("navigation has no target when no viewer is open") {
    CHECK(choose_navigation_target({}, 0x20, 0x30) == 0);
}

TEST_CASE("requested listing is accepted immediately") {
    CHECK(judge_listing(ListingMatch::requested, true, true) == ListingDecision::accept);
    CHECK(judge_listing(ListingMatch::requested, false, false) == ListingDecision::accept);
}

TEST_CASE("a substitute that is still the prior listing waits for the jump") {
    CHECK(judge_listing(ListingMatch::substitute, true, true) == ListingDecision::wait);
    CHECK(judge_listing(ListingMatch::substitute, true, false) == ListingDecision::accept);
    CHECK(judge_listing(ListingMatch::substitute, false, true) == ListingDecision::accept);
}

TEST_CASE("another function waits, then fails") {
    CHECK(judge_listing(ListingMatch::other, false, true) == ListingDecision::wait);
    CHECK(judge_listing(ListingMatch::other, true, false) == ListingDecision::fail);
}
}
