#include <doctest.h>

#include "tools/pseudocode_comment_common.h"

#include <algorithm>
#include <string>
#include <vector>

namespace {

using rename_tool::PseudocodeDocument;

PseudocodeDocument document(std::initializer_list<const char*> lines) {
    PseudocodeDocument result;
    for (const char* line : lines) result.lines.emplace_back(line);
    return result;
}

class FakeBackend final : public pseudocode_comment::Backend {
public:
    PseudocodeDocument before;
    PseudocodeDocument after;
    PseudocodeDocument regenerated;
    bool function_found = true;
    bool open_ok = true;
    bool submit_ok = true;
    bool prompt_seen = true;
    bool refresh_ok = true;
    bool regenerate_ok = true;
    bool regenerate_uses_after = true;
    pseudocode_comment::Kind submitted_kind =
        pseudocode_comment::Kind::line;
    size_t submitted_line = 0;
    size_t submitted_column = 0;
    std::string submitted_comment;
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

    pseudocode_comment::SubmitResult submit(
            pseudocode_comment::Kind kind,
            size_t line,
            size_t column,
            const std::string& comment) override {
        transitions.push_back("submit");
        submitted_kind = kind;
        submitted_line = line;
        submitted_column = column;
        submitted_comment = comment;
        if (!submit_ok) {
            return {false, false, "Pseudocode comment action unavailable"};
        }
        if (!prompt_seen) {
            return {false, false, "Pseudocode comment dialog not found after invoking hx:EditCmt"};
        }
        return {true, true, {}};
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

    bool regenerate_pseudocode(ea_t, PseudocodeDocument& output,
                           std::string& error) override {
        transitions.push_back("regenerate");
        if (!regenerate_ok) {
            error = "Could not regenerate pseudocode";
            return false;
        }
        output = regenerate_uses_after ? after : regenerated;
        return true;
    }
};

json comment_item(
        const char* comment,
        int line = 3,
        const char* kind = nullptr) {
    json item = {
        {"addr", "0x401234"},
        {"line", line},
        {"comment", comment},
    };
    if (kind != nullptr) item["kind"] = kind;
    return item;
}

} // namespace

TEST_SUITE("IDA Free pseudocode comments") {

TEST_CASE("schema exposes line and block kinds") {
    const json schema = pseudocode_comment::input_schema();
    const json& item =
        schema["properties"]["items"]["anyOf"][1];
    CHECK(item["required"] == json::array({"addr", "line", "comment"}));
    CHECK(item["additionalProperties"] == false);
    CHECK(item["properties"]["kind"]["enum"]
          == json::array({"line", "block"}));
    CHECK(item["properties"]["line"]["minimum"] == 1);
}

TEST_CASE("normalize_comment_body strips listing markup") {
    CHECK(pseudocode_comment::normalize_comment_body("  decrypts the key  ")
          == "decrypts the key");
    CHECK(pseudocode_comment::normalize_comment_body("// decrypts the key")
          == "decrypts the key");
    CHECK(pseudocode_comment::normalize_comment_body("/* decrypts the key */")
          == "decrypts the key");
    CHECK(pseudocode_comment::normalize_comment_body("   ") == "");
}

TEST_CASE("comment_visible finds indented and block comments") {
    const auto listing = document({
        "int function()",
        "{",
        "  /* packet length from header */",
        "  v1 = *(_DWORD *)a1; // decrypts the key",
        "  return v1;",
        "}",
    });
    CHECK(pseudocode_comment::comment_visible(listing, "decrypts the key"));
    CHECK(pseudocode_comment::comment_visible(listing, "packet length from header"));
    CHECK_FALSE(pseudocode_comment::comment_visible(listing, "not present"));
    CHECK_FALSE(pseudocode_comment::comment_visible(listing, "function"));

    const auto wrapped = document({
        "  /* first line of the note",
        "     second line of the note */",
        "  return 1;",
    });
    CHECK(pseudocode_comment::comment_visible(
        wrapped, "first line of the note second line of the note"));
}

TEST_CASE("line comment uses one-based line and returns refreshed text") {
    FakeBackend backend;
    backend.before = document({
        "int function()",
        "{",
        "  v1 = *(_DWORD *)a1;",
        "  return v1;",
        "}",
    });
    backend.after = document({
        "int function()",
        "{",
        "  v1 = *(_DWORD *)a1; // decrypts the key",
        "  return v1;",
        "}",
    });

    const json result = pseudocode_comment::apply(
        comment_item("decrypts the key"), backend);

    CHECK(result["ok"] == true);
    CHECK(result["submitted"] == true);
    CHECK(result["visible"] == true);
    CHECK(result["changed"] == true);
    CHECK(result["verified"] == true);
    CHECK(result["persisted"] == true);
    CHECK(result["backend"] == "ida_free_gui");
    CHECK(result["addr"] == "0x401000");
    CHECK(result["line"] == 3);
    CHECK(result["column"] == 1);
    CHECK(result["kind"] == "line");
    CHECK(result["comment"] == "decrypts the key");
    CHECK(result["pseudocode"]
          == "int function()\n{\n  v1 = *(_DWORD *)a1; // decrypts the key\n  return v1;\n}");
    CHECK(backend.submitted_kind == pseudocode_comment::Kind::line);
    CHECK(backend.submitted_line == 2);
    CHECK(backend.submitted_column == 0);
    CHECK(backend.submitted_comment == "decrypts the key");
    CHECK(backend.transitions
          == std::vector<std::string>({"find", "open", "submit", "refresh", "regenerate"}));
}

TEST_CASE("block comments invoke hx:EditBlockCmt semantics through the backend") {
    FakeBackend backend;
    backend.before = document({
        "int function()",
        "{",
        "  v1 = 1;",
        "}",
    });
    backend.after = document({
        "int function()",
        "{",
        "  /* validates the packet */",
        "  v1 = 1;",
        "}",
    });

    const json result = pseudocode_comment::apply(
        comment_item("validates the packet", 3, "block"), backend);

    CHECK(result["ok"] == true);
    CHECK(result["kind"] == "block");
    CHECK(backend.submitted_kind == pseudocode_comment::Kind::block);
    CHECK(backend.submitted_line == 2);
}

TEST_CASE("already present comments skip the GUI action") {
    FakeBackend backend;
    backend.before = document({
        "  v1 = 1; // decrypts the key",
    });
    backend.after = backend.before;

    const json result = pseudocode_comment::apply(
        comment_item("decrypts the key", 1), backend);

    CHECK(result["ok"] == true);
    CHECK(result["submitted"] == false);
    CHECK(result["changed"] == false);
    CHECK(result["visible"] == true);
    CHECK(result["verified"] == true);
    CHECK(result["persisted"] == true);
    CHECK(backend.transitions
          == std::vector<std::string>({"find", "open", "regenerate"}));
}

TEST_CASE("empty comment clears a visible line comment") {
    FakeBackend backend;
    backend.before = document({
        "  v1 = 1; // decrypts the key",
    });
    backend.after = document({
        "  v1 = 1;",
    });

    const json result = pseudocode_comment::apply(
        comment_item("", 1), backend);

    CHECK(result["ok"] == true);
    CHECK(result["submitted"] == true);
    CHECK(result["visible"] == false);
    CHECK(result["changed"] == true);
    CHECK(result["verified"] == true);
    CHECK(result["comment"] == "");
    CHECK(backend.submitted_comment == "");
}

TEST_CASE("deferred persistence regenerates once after item verification") {
    FakeBackend backend;
    backend.before = document({
        "  int first;",
        "  int second;",
    });
    backend.after = document({
        "  int first; // alpha",
        "  int second;",
    });

    json results = json::array();
    results.push_back(pseudocode_comment::apply(
        comment_item("alpha", 1), backend, true));
    backend.before = backend.after;
    backend.after = document({
        "  int first; // alpha",
        "  int second; // beta",
    });
    results.push_back(pseudocode_comment::apply(
        comment_item("beta", 2), backend, true));

    CHECK(results[0]["persisted"] == false);
    CHECK(results[1]["persisted"] == false);
    CHECK(results[0].value("_persistence_pending", false) == true);

    pseudocode_comment::finalize_persistence(results, backend);
    CHECK(results[0]["ok"] == true);
    CHECK(results[1]["ok"] == true);
    CHECK(results[0]["persisted"] == true);
    CHECK(results[1]["persisted"] == true);
    CHECK_FALSE(results[0].contains("_persistence_pending"));
    const int regenerate_count = static_cast<int>(
        std::count(backend.transitions.begin(), backend.transitions.end(), "regenerate"));
    CHECK(regenerate_count == 1);
}

TEST_CASE("invalid locations and unsupported fields fail before GUI submission") {
    SUBCASE("missing line") {
        FakeBackend backend;
        const json result = pseudocode_comment::apply({
            {"addr", "0x401000"},
            {"comment", "hello"},
        }, backend);
        CHECK(result["ok"] == false);
        CHECK(std::string(result["error"]).find("line") != std::string::npos);
        CHECK(backend.transitions.empty());
    }

    SUBCASE("unknown field") {
        FakeBackend backend;
        const json result = pseudocode_comment::apply({
            {"addr", "0x401000"},
            {"line", 1},
            {"comment", "hello"},
            {"unexpected", true},
        }, backend);
        CHECK(result["ok"] == false);
        CHECK(std::string(result["error"]).find("Unsupported")
              != std::string::npos);
    }

    SUBCASE("visible line out of range") {
        FakeBackend backend;
        backend.before = document({"int function();"});
        const json result = pseudocode_comment::apply(
            comment_item("hello", 2), backend);
        CHECK(result["ok"] == false);
        CHECK(std::string(result["error"]).find("out of range")
              != std::string::npos);
        CHECK(backend.transitions
              == std::vector<std::string>({"find", "open"}));
    }

    SUBCASE("unsupported kind") {
        FakeBackend backend;
        const json result = pseudocode_comment::apply(
            comment_item("hello", 1, "repeatable"), backend);
        CHECK(result["ok"] == false);
        CHECK(std::string(result["error"]).find("kind") != std::string::npos);
        CHECK(backend.transitions.empty());
    }
}

TEST_CASE("action and refresh failures are explicit") {
    SUBCASE("action unavailable") {
        FakeBackend backend;
        backend.before = document({"  return 1;"});
        backend.submit_ok = false;
        const json result = pseudocode_comment::apply(
            comment_item("hello", 1), backend);
        CHECK(result["ok"] == false);
        CHECK(result["submitted"] == false);
        CHECK(result["error"] == "Pseudocode comment action unavailable");
    }

    SUBCASE("dialog not found") {
        FakeBackend backend;
        backend.before = document({"  return 1;"});
        backend.prompt_seen = false;
        const json result = pseudocode_comment::apply(
            comment_item("hello", 1), backend);
        CHECK(result["ok"] == false);
        CHECK(result["submitted"] == false);
        CHECK(std::string(result["error"]).find("dialog") != std::string::npos);
    }

    SUBCASE("refresh failed") {
        FakeBackend backend;
        backend.before = document({"  return 1;"});
        backend.after = document({"  return 1; // hello"});
        backend.refresh_ok = false;
        const json result = pseudocode_comment::apply(
            comment_item("hello", 1), backend);
        CHECK(result["ok"] == false);
        CHECK(result["submitted"] == true);
        CHECK(result["verified"] == false);
        CHECK(result["error"] == "Pseudocode refresh failed");
    }

    SUBCASE("submitted comment did not appear") {
        FakeBackend backend;
        backend.before = document({"  return 1;"});
        backend.after = backend.before;
        const json result = pseudocode_comment::apply(
            comment_item("hello", 1), backend);
        CHECK(result["ok"] == false);
        CHECK(result["submitted"] == true);
        CHECK(result["visible"] == false);
        CHECK(std::string(result["error"]).find("did not appear")
              != std::string::npos);
    }

    SUBCASE("persistence regeneration failed") {
        FakeBackend backend;
        backend.before = document({"  return 1;"});
        backend.after = document({"  return 1; // hello"});
        backend.regenerate_ok = false;
        const json result = pseudocode_comment::apply(
            comment_item("hello", 1), backend);
        CHECK(result["ok"] == false);
        CHECK(result["verified"] == true);
        CHECK(result["persisted"] == false);
        CHECK(std::string(result["error"]).find("Persistence")
              != std::string::npos);
    }
}

} // TEST_SUITE
