#include <doctest.h>

#include "ida_mcp_version.h"
#include "version_stamp.h"

#include <string>

TEST_SUITE("version stamp") {

TEST_CASE("semantic versions are X.Y.Z with no letters") {
    CHECK(version_stamp::is_semantic_version("1.0.4"));
    CHECK(version_stamp::is_semantic_version("0.0.0"));
    CHECK(version_stamp::is_semantic_version("10.20.30"));
    CHECK_FALSE(version_stamp::is_semantic_version("1.0.4a"));
    CHECK_FALSE(version_stamp::is_semantic_version("1.0"));
    CHECK_FALSE(version_stamp::is_semantic_version("v1.0.4"));
    CHECK_FALSE(version_stamp::is_semantic_version(""));
}

TEST_CASE("build letters are empty or lowercase alphabetic") {
    CHECK(version_stamp::is_build_letter(""));
    CHECK(version_stamp::is_build_letter("a"));
    CHECK(version_stamp::is_build_letter("b"));
    CHECK(version_stamp::is_build_letter("aa"));
    CHECK_FALSE(version_stamp::is_build_letter("A"));
    CHECK_FALSE(version_stamp::is_build_letter("1"));
    CHECK_FALSE(version_stamp::is_build_letter("a1"));
    CHECK_FALSE(version_stamp::is_build_letter("-dev"));
}

TEST_CASE("display version appends letters without changing VERSION") {
    CHECK(version_stamp::display_version("1.0.4", "") == "1.0.4");
    CHECK(version_stamp::display_version("1.0.4", "a") == "1.0.4a");
    CHECK(version_stamp::display_version("1.0.4", "b") == "1.0.4b");
    CHECK(version_stamp::display_version("1.0.4", "aa") == "1.0.4aa");
}

TEST_CASE("in-progress builds increment letters, not the semantic version") {
    CHECK(version_stamp::next_build_letter("") == "a");
    CHECK(version_stamp::next_build_letter("a") == "b");
    CHECK(version_stamp::next_build_letter("b") == "c");
    CHECK(version_stamp::next_build_letter("y") == "z");
    CHECK(version_stamp::next_build_letter("z") == "aa");
    CHECK(version_stamp::next_build_letter("aa") == "ab");
    CHECK(version_stamp::next_build_letter("az") == "ba");
}

TEST_CASE("generated header display is VERSION plus VERSION_SUFFIX") {
    const std::string version = IDA_MCP_VERSION;
    const std::string suffix = IDA_MCP_VERSION_SUFFIX;
    const std::string display = IDA_MCP_VERSION_DISPLAY;

    CHECK(version_stamp::is_semantic_version(version));
    CHECK(version_stamp::is_build_letter(suffix));
    CHECK(display == version_stamp::display_version(version, suffix));
}

}  // TEST_SUITE
