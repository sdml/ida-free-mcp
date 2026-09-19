#include <doctest.h>

#include "tools/enum_member_common.h"

#include <cstdint>
#include <string>
#include <vector>

using enum_member_tool::ParsedItem;

namespace {

json add_item(const std::string& enum_name,
              const std::string& name,
              const json& value) {
    return {
        {"enum", enum_name},
        {"name", name},
        {"value", value},
    };
}

} // namespace

TEST_SUITE("add_enum_member schema") {

TEST_CASE("schema requires items and rejects unknown properties") {
    const json schema = enum_member_tool::input_schema();
    CHECK(schema["type"] == "object");
    CHECK(schema["required"] == json::array({"items"}));
    CHECK(schema["additionalProperties"] == false);

    const json& items = schema["properties"]["items"];
    CHECK(items.contains("anyOf"));
    const json& item_object = items["anyOf"][1];
    CHECK(item_object["required"] == json::array({"enum", "name", "value"}));
    CHECK(item_object["additionalProperties"] == false);
    CHECK(item_object["properties"].contains("enum"));
    CHECK(item_object["properties"].contains("name"));
    CHECK(item_object["properties"].contains("value"));
    CHECK(item_object["properties"].contains("comment"));
    CHECK(item_object["properties"].contains("bmask"));
    CHECK_FALSE(item_object["properties"]["comment"].contains("minLength"));
}

} // TEST_SUITE

TEST_SUITE("add_enum_member integer parsing") {

TEST_CASE("accepts hex strings decimal strings and integers") {
    CHECK(enum_member_tool::parse_integer("0x10", "value") == 0x10);
    CHECK(enum_member_tool::parse_integer("0X20", "value") == 0x20);
    CHECK(enum_member_tool::parse_integer("16", "value") == 16);
    CHECK(enum_member_tool::parse_integer(json(8), "value") == 8);
    CHECK(enum_member_tool::parse_integer(json(0), "value") == 0);
    CHECK(enum_member_tool::parse_integer("  0x8  ", "value") == 0x8);
}

TEST_CASE("accepts signed integers as two's complement values") {
    CHECK(enum_member_tool::parse_integer(json(-1), "value") ==
          static_cast<uint64_t>(-1));
    CHECK(enum_member_tool::parse_integer("-1", "value") ==
          static_cast<uint64_t>(-1));
}

TEST_CASE("rejects floats non-integers and hex without 0x") {
    CHECK_THROWS_WITH_AS(
        enum_member_tool::parse_integer(json(1.5), "value"),
        "field 'value' must be an integer",
        std::runtime_error);
    CHECK_THROWS_WITH_AS(
        enum_member_tool::parse_integer(json(true), "bmask"),
        "field 'bmask' must be a string or integer",
        std::runtime_error);
    CHECK_THROWS_WITH_AS(
        enum_member_tool::parse_integer("abcdef", "value"),
        "Failed to parse value (missing 0x prefix): abcdef",
        std::runtime_error);
    CHECK_THROWS_WITH_AS(
        enum_member_tool::parse_integer("", "value"),
        "field 'value' must be a non-empty string",
        std::runtime_error);
}

} // TEST_SUITE

TEST_SUITE("add_enum_member dispatch") {

TEST_CASE("object and array forms dispatch parsed members") {
    std::vector<ParsedItem> seen;
    auto handler = [&](const ParsedItem& item, size_t index) {
        seen.push_back(item);
        return json{
            {"ok", true},
            {"enum", item.enum_name},
            {"name", item.name},
            {"value", utils::hex_str(static_cast<ea_t>(item.value))},
            {"index", index},
        };
    };

    const json single = enum_member_tool::execute(
        {{"items", add_item("PathFlags", "PathNewFlag", "0x8")}},
        handler);
    CHECK(single.size() == 1);
    CHECK(single[0]["ok"] == true);
    CHECK(single[0]["enum"] == "PathFlags");
    CHECK(single[0]["name"] == "PathNewFlag");
    CHECK(single[0]["value"] == "0x8");
    CHECK(seen.size() == 1);
    CHECK(seen[0].value == 0x8);

    seen.clear();
    const json batch = enum_member_tool::execute(
        {{"items", json::array({
            add_item("PathFlags", "PathEastWall", 2),
            add_item("PathFlags", "PathWestWall", "4"),
        })}},
        handler);
    CHECK(batch.size() == 2);
    CHECK(batch[0]["name"] == "PathEastWall");
    CHECK(batch[1]["name"] == "PathWestWall");
    CHECK(seen.size() == 2);
    CHECK(seen[0].value == 2);
    CHECK(seen[1].value == 4);
}

TEST_CASE("comment and bmask are optional and parsed when present") {
    ParsedItem seen;
    auto handler = [&](const ParsedItem& item, size_t) {
        seen = item;
        return json{{"ok", true}};
    };

    enum_member_tool::execute(
        {{"items", {
            {"enum", "PathFlags"},
            {"name", "PathSecret"},
            {"value", "0x10"},
            {"comment", "hidden path"},
            {"bmask", "0x10"},
        }}},
        handler);

    CHECK(seen.has_comment);
    CHECK(seen.comment == "hidden path");
    CHECK(seen.has_bmask);
    CHECK(seen.bmask == 0x10);
}

TEST_CASE("malformed items fail in place and do not stop later valid items") {
    std::vector<std::string> handled;
    auto handler = [&](const ParsedItem& item, size_t) {
        handled.push_back(item.name);
        return json{{"ok", true}, {"name", item.name}};
    };

    const json result = enum_member_tool::execute(
        {{"items", json::array({
            add_item("PathFlags", "PathValid", "0x1"),
            {{"enum", "PathFlags"}, {"name", "PathMissingValue"}},
            add_item("PathFlags", "int", "0x2"),
            add_item("PathFlags", "PathAlsoValid", 4),
            add_item("PathFlags", "PathBadValue", "not-a-number"),
        })}},
        handler);

    CHECK(result.size() == 5);
    CHECK(result[0]["ok"] == true);
    CHECK(result[1]["ok"] == false);
    CHECK(result[1]["error"].get<std::string>().find("missing required field 'value'")
          != std::string::npos);
    CHECK(result[2]["ok"] == false);
    CHECK(result[2]["error"] == "Invalid enum member identifier: 'int'");
    CHECK(result[3]["ok"] == true);
    CHECK(result[4]["ok"] == false);
    CHECK(result[4]["error"].get<std::string>().find("Failed to parse value")
          != std::string::npos);
    CHECK(handled == std::vector<std::string>({"PathValid", "PathAlsoValid"}));
}

TEST_CASE("empty array returns no results and missing items is rejected") {
    int calls = 0;
    auto handler = [&](const ParsedItem&, size_t) {
        ++calls;
        return json{{"ok", true}};
    };

    const json empty = enum_member_tool::execute({{"items", json::array()}}, handler);
    CHECK(empty.is_array());
    CHECK(empty.empty());
    CHECK(calls == 0);

    CHECK_THROWS_WITH_AS(
        enum_member_tool::execute(json::object(), handler),
        "Malformed add_enum_member input: missing required 'items'",
        std::invalid_argument);
}

} // TEST_SUITE
