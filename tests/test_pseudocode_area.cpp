#include <doctest.h>

#include "tools/pseudocode_area_common.h"

#include <string>
#include <utility>
#include <vector>

namespace {

using rename_tool::PseudocodeDocument;

PseudocodeDocument document(std::initializer_list<const char*> lines) {
    PseudocodeDocument result;
    for (const char* line : lines) result.lines.emplace_back(line);
    return result;
}

class FakeBackend final : public pseudocode_area::Backend {
public:
    PseudocodeDocument before;
    PseudocodeDocument after;
    bool function_found = true;
    bool open_ok = true;
    bool submit_ok = true;
    bool refresh_ok = true;
    pseudocode_area::Action submitted_action =
        pseudocode_area::Action::expand;
    pseudocode_area::Scope submitted_scope =
        pseudocode_area::Scope::item;
    size_t submitted_line = 0;
    size_t submitted_column = 0;
    std::vector<std::string> transitions;

    bool find_function(ea_t, ea_t& function_address,
                       std::string& error) override {
        transitions.push_back("find");
        if (!function_found) {
            error = "Function not found";
            return false;
        }
        function_address = 0x401000;
        return true;
    }

    bool open_pseudocode(ea_t, PseudocodeDocument& output,
                         std::string& error) override {
        transitions.push_back("open");
        if (!open_ok) {
            error = "Pseudocode generation failed";
            return false;
        }
        output = before;
        return true;
    }

    pseudocode_area::SubmitResult submit(
            pseudocode_area::Action action,
            pseudocode_area::Scope scope,
            size_t line,
            size_t column) override {
        transitions.push_back("submit");
        submitted_action = action;
        submitted_scope = scope;
        submitted_line = line;
        submitted_column = column;
        return submit_ok
            ? pseudocode_area::SubmitResult{true, {}}
            : pseudocode_area::SubmitResult{
                false, "Pseudocode action unavailable"};
    }

    bool refresh_pseudocode(PseudocodeDocument& output,
                            std::string& error) override {
        transitions.push_back("refresh");
        if (!refresh_ok) {
            error = "Pseudocode refresh failed";
            return false;
        }
        output = after;
        return true;
    }
};

} // namespace

TEST_SUITE("IDA Free pseudocode areas") {

TEST_CASE("schema exposes item and declarations scopes") {
    const json schema = pseudocode_area::input_schema();
    const json& item =
        schema["properties"]["items"]["anyOf"][1];
    CHECK(item["required"] == json::array({"addr", "action"}));
    CHECK(item["additionalProperties"] == false);
    CHECK(item["properties"]["action"]["enum"]
          == json::array({"expand", "collapse"}));
    CHECK(item["properties"]["scope"]["enum"]
          == json::array({"item", "declarations"}));
    CHECK(item["properties"]["line"]["minimum"] == 1);
}

TEST_CASE("expand item uses one-based line and column and returns refreshed text") {
    FakeBackend backend;
    backend.before = document({
        "int function()",
        "{...",
        "}",
    });
    backend.after = document({
        "int function()",
        "{",
        "  return 1;",
        "}",
    });

    const json result = pseudocode_area::apply({
        {"addr", "0x401234"},
        {"action", "expand"},
        {"scope", "item"},
        {"line", 2},
        {"column", 2},
    }, backend);

    CHECK(result["ok"] == true);
    CHECK(result["submitted"] == true);
    CHECK(result["changed"] == true);
    CHECK(result["verified"] == true);
    CHECK(result["addr"] == "0x401000");
    CHECK(result["before_lines"] == 3);
    CHECK(result["after_lines"] == 4);
    CHECK(result["pseudocode"] == "int function()\n{\n  return 1;\n}");
    CHECK(backend.submitted_action == pseudocode_area::Action::expand);
    CHECK(backend.submitted_scope == pseudocode_area::Scope::item);
    CHECK(backend.submitted_line == 1);
    CHECK(backend.submitted_column == 1);
    CHECK(backend.transitions
          == std::vector<std::string>({"find", "open", "submit", "refresh"}));
}

TEST_CASE("collapse declarations does not require a cursor location") {
    FakeBackend backend;
    backend.before = document({
        "int function()",
        "{",
        "  int first;",
        "  int second;",
        "  return first + second;",
        "}",
    });
    backend.after = document({
        "int function()",
        "{",
        "  // local variable declarations collapsed",
        "  return first + second;",
        "}",
    });

    const json result = pseudocode_area::apply({
        {"addr", "0x401000"},
        {"action", "collapse"},
        {"scope", "declarations"},
    }, backend);

    CHECK(result["ok"] == true);
    CHECK(backend.submitted_action == pseudocode_area::Action::collapse);
    CHECK(backend.submitted_scope == pseudocode_area::Scope::declarations);
    CHECK(backend.submitted_line == 2);
    CHECK(backend.submitted_column == 2);
    CHECK(result["declaration_line"] == 3);
    CHECK(result["declaration_column"] == 3);
}

TEST_CASE("invalid locations and unsupported fields fail before GUI submission") {
    SUBCASE("missing item line") {
        FakeBackend backend;
        const json result = pseudocode_area::apply({
            {"addr", "0x401000"},
            {"action", "expand"},
        }, backend);
        CHECK(result["ok"] == false);
        CHECK(std::string(result["error"]).find("requires") != std::string::npos);
        CHECK(backend.transitions.empty());
    }

    SUBCASE("declarations rejects a cursor location") {
        FakeBackend backend;
        const json result = pseudocode_area::apply({
            {"addr", "0x401000"},
            {"action", "collapse"},
            {"scope", "declarations"},
            {"line", 2},
        }, backend);
        CHECK(result["ok"] == false);
        CHECK(std::string(result["error"]).find("does not accept")
              != std::string::npos);
        CHECK(backend.transitions.empty());
    }

    SUBCASE("unknown field") {
        FakeBackend backend;
        const json result = pseudocode_area::apply({
            {"addr", "0x401000"},
            {"action", "collapse"},
            {"line", 1},
            {"unexpected", true},
        }, backend);
        CHECK(result["ok"] == false);
        CHECK(std::string(result["error"]).find("Unsupported")
              != std::string::npos);
    }

    SUBCASE("visible line out of range") {
        FakeBackend backend;
        backend.before = document({"int function();"});
        const json result = pseudocode_area::apply({
            {"addr", "0x401000"},
            {"action", "collapse"},
            {"line", 2},
        }, backend);
        CHECK(result["ok"] == false);
        CHECK(std::string(result["error"]).find("out of range")
              != std::string::npos);
        CHECK(backend.transitions
              == std::vector<std::string>({"find", "open"}));
    }
}

TEST_CASE("action and refresh failures are explicit") {
    SUBCASE("action unavailable") {
        FakeBackend backend;
        backend.before = document({"{...}"});
        backend.submit_ok = false;
        const json result = pseudocode_area::apply({
            {"addr", "0x401000"},
            {"action", "expand"},
            {"line", 1},
        }, backend);
        CHECK(result["ok"] == false);
        CHECK(result["submitted"] == false);
        CHECK(result["error"] == "Pseudocode action unavailable");
    }

    SUBCASE("refresh failed") {
        FakeBackend backend;
        backend.before = document({"{...}"});
        backend.refresh_ok = false;
        const json result = pseudocode_area::apply({
            {"addr", "0x401000"},
            {"action", "expand"},
            {"line", 1},
        }, backend);
        CHECK(result["ok"] == false);
        CHECK(result["submitted"] == true);
        CHECK(result["verified"] == false);
        CHECK(result["error"] == "Pseudocode refresh failed");
    }

    SUBCASE("submitted action did not change visible pseudocode") {
        FakeBackend backend;
        backend.before = document({"return 1;"});
        backend.after = backend.before;
        const json result = pseudocode_area::apply({
            {"addr", "0x401000"},
            {"action", "collapse"},
            {"line", 1},
        }, backend);
        CHECK(result["ok"] == false);
        CHECK(result["submitted"] == true);
        CHECK(result["changed"] == false);
        CHECK(std::string(result["error"]).find("no visible change")
              != std::string::npos);
    }
}

} // TEST_SUITE
