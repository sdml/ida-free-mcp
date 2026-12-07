#include <doctest.h>

#include "tools/rename_common.h"

#include <algorithm>
#include <cctype>
#include <map>
#include <string>
#include <utility>
#include <vector>

using rename_tool::IdentifierLocation;
using rename_tool::IdentifierLookupStatus;
using rename_tool::PseudocodeDocument;
using rename_tool::PseudocodeLocalBackend;
using rename_tool::RenameSubmitResult;
using rename_tool::RenameSubmitStatus;

namespace {

PseudocodeDocument pseudocode(std::initializer_list<const char*> lines) {
    PseudocodeDocument result;
    for (const char* line : lines) result.lines.emplace_back(line);
    return result;
}

bool identifier_char(char ch) {
    const unsigned char value = static_cast<unsigned char>(ch);
    return std::isalnum(value) != 0 || ch == '_';
}

void replace_identifier(PseudocodeDocument& document,
                        const std::string& old_name,
                        const std::string& new_name) {
    for (std::string& line : document.lines) {
        size_t column = 0;
        while ((column = line.find(old_name, column)) != std::string::npos) {
            const size_t end = column + old_name.size();
            const bool left_ok = column == 0 || !identifier_char(line[column - 1]);
            const bool right_ok = end == line.size() || !identifier_char(line[end]);
            if (left_ok && right_ok) {
                line.replace(column, old_name.size(), new_name);
                column += new_name.size();
            } else {
                column = end;
            }
        }
    }
}

class FakeGuiBackend final : public PseudocodeLocalBackend {
public:
    std::map<ea_t, PseudocodeDocument> functions;
    std::vector<std::string> transitions;
    bool backend_identifier_valid = true;
    bool open_fails = false;
    bool refresh_fails = false;
    bool regenerate_fails = false;
    bool apply_visible_change = true;
    bool persist_change = true;
    RenameSubmitStatus submit_status = RenameSubmitStatus::submitted;

    bool find_function(ea_t address, ea_t& function_address,
                       std::string& error) override {
        transitions.push_back("find_function");
        const auto found = functions.find(address);
        if (found == functions.end()) {
            error = "Function not found at " + utils::hex_str(address);
            return false;
        }
        function_address = address;
        active_address_ = address;
        return true;
    }

    bool is_valid_identifier(const std::string&) override {
        transitions.push_back("validate_identifier");
        return backend_identifier_valid;
    }

    bool open_pseudocode(ea_t function_address, PseudocodeDocument& document,
                         std::string& error) override {
        transitions.push_back("open_pseudocode");
        if (open_fails) {
            error = "Pseudocode generation failed: test failure";
            return false;
        }
        active_address_ = function_address;
        visible_ = functions.at(function_address);
        document = visible_;
        return true;
    }

    RenameSubmitResult submit_rename(const IdentifierLocation& location,
                                     const std::string& name) override {
        transitions.push_back("submit_rename");
        submitted_location = location;
        if (submit_status != RenameSubmitStatus::submitted) {
            if (submit_status == RenameSubmitStatus::action_unavailable) {
                return {submit_status, "Pseudocode rename action unavailable"};
            }
            if (submit_status == RenameSubmitStatus::dialog_not_found) {
                return {submit_status, "Pseudocode rename dialog not found"};
            }
            return {submit_status, "Pseudocode rename dialog rejected the name"};
        }

        const std::string old_name = token_at(visible_, location);
        if (apply_visible_change) replace_identifier(visible_, old_name, name);
        if (persist_change) replace_identifier(functions.at(active_address_), old_name, name);
        return {RenameSubmitStatus::submitted, {}};
    }

    bool wait_for_refresh(PseudocodeDocument& document,
                          std::string& error) override {
        transitions.push_back("wait_for_refresh");
        if (refresh_fails) {
            error = "Pseudocode refresh timeout: test failure";
            return false;
        }
        document = visible_;
        return true;
    }

    bool regenerate_pseudocode(ea_t function_address, PseudocodeDocument& document,
                           std::string& error) override {
        transitions.push_back("regenerate_pseudocode");
        if (regenerate_fails) {
            error = "Could not regenerate pseudocode: test failure";
            return false;
        }
        document = functions.at(function_address);
        visible_ = document;
        return true;
    }

    IdentifierLocation submitted_location;

private:
    static std::string token_at(const PseudocodeDocument& document,
                                const IdentifierLocation& location) {
        const std::string& line = document.lines.at(location.line);
        size_t end = location.column;
        while (end < line.size() && identifier_char(line[end])) ++end;
        return line.substr(location.column, end - location.column);
    }

    ea_t active_address_ = BADADDR;
    PseudocodeDocument visible_;
};

json local_item(const std::string& old_name, const std::string& new_name) {
    return {
        {"addr", "0xA3A80"},
        {"old", old_name},
        {"name", new_name},
    };
}

FakeGuiBackend backend_with(PseudocodeDocument document) {
    FakeGuiBackend backend;
    backend.functions[0xA3A80] = std::move(document);
    return backend;
}

} // namespace

TEST_SUITE("pseudocode declaration parsing") {

TEST_CASE("whole identifiers ignore substrings comments and string literals") {
    const PseudocodeDocument document = pseudocode({
        "  int v17; // v17 is also mentioned in this comment",
        "  int v170;",
        "  log(\"v17\");",
        "  v17 = v170;",
    });

    const auto found = rename_tool::locate_identifier(document, "v17");
    CHECK(found.status == IdentifierLookupStatus::found);
    CHECK(found.declaration_count == 1);
    CHECK(found.occurrence_count == 2);
    CHECK(found.location.line == 0);
    CHECK(found.location.column == 6);
    CHECK(found.location.declaration);
}

TEST_CASE("a declaration is preferred over arbitrary uses") {
    const PseudocodeDocument document = pseudocode({
        "  int baseForwardSpeeda; // [esp+30h] [ebp+10h]",
        "  baseForwardSpeeda = baseForwardSpeed + 1;",
        "  consume(baseForwardSpeeda);",
    });
    const auto found = rename_tool::locate_identifier(document, "baseForwardSpeeda");
    CHECK(found.status == IdentifierLookupStatus::found);
    CHECK(found.location.line == 0);
    CHECK(found.location.declaration);
}

TEST_CASE("multiple declarations and use-only duplicates are ambiguous") {
    SUBCASE("duplicate declarations") {
        const auto found = rename_tool::locate_identifier(
            pseudocode({"int duplicate;", "float duplicate;"}), "duplicate");
        CHECK(found.status == IdentifierLookupStatus::ambiguous);
        CHECK(found.declaration_count == 2);
    }
    SUBCASE("no declaration and multiple uses") {
        const auto found = rename_tool::locate_identifier(
            pseudocode({"consume(alias);", "return alias;"}), "alias");
        CHECK(found.status == IdentifierLookupStatus::ambiguous);
        CHECK(found.declaration_count == 0);
    }
}

TEST_CASE("identifier validation rejects malformed names and language keywords") {
    CHECK(rename_tool::is_valid_identifier("vAdjustedForwardSpeed"));
    CHECK(rename_tool::is_valid_identifier("_saved_17"));
    CHECK_FALSE(rename_tool::is_valid_identifier("17value"));
    CHECK_FALSE(rename_tool::is_valid_identifier("value-with-dash"));
    CHECK_FALSE(rename_tool::is_valid_identifier("int"));
    CHECK_FALSE(rename_tool::is_valid_identifier(""));
}

} // TEST_SUITE

TEST_SUITE("IDA Free pseudocode local renames") {

TEST_CASE("schema exposes all seven operations and describes their backends") {
    const json schema = rename_tool::input_schema();
    const json& properties = schema["properties"]["batch"]["properties"];
    CHECK(properties.contains("func"));
    CHECK(properties.contains("data"));
    CHECK(properties.contains("enum"));
    CHECK(properties.contains("enum_member"));
    CHECK(properties.contains("struct"));
    CHECK(properties.contains("stack"));
    CHECK(properties.contains("local"));
    CHECK(properties.size() == 7);
    CHECK(schema["properties"]["batch"]["additionalProperties"] == false);

    const json& local_object = properties["local"]["anyOf"][1];
    CHECK(local_object["required"] == json::array({"addr", "old", "name"}));
    CHECK(local_object["additionalProperties"] == false);
    CHECK(std::string(properties["local"]["description"]).find("IDA Free")
          != std::string::npos);

    const json& struct_object = properties["struct"]["anyOf"][1];
    CHECK(struct_object["required"] == json::array({"struct", "old", "name"}));
    CHECK(struct_object["additionalProperties"] == false);
    CHECK(std::string(properties["struct"]["description"]).find("structure/union")
          != std::string::npos);

    const json& enum_object = properties["enum"]["anyOf"][1];
    CHECK(enum_object["required"] == json::array({"old", "name"}));
    CHECK(enum_object["additionalProperties"] == false);
    CHECK(std::string(properties["enum"]["description"]).find("enum-type")
          != std::string::npos);

    const json& enum_member_object = properties["enum_member"]["anyOf"][1];
    CHECK(enum_member_object["required"] == json::array({"enum", "old", "name"}));
    CHECK(enum_member_object["additionalProperties"] == false);
    CHECK(std::string(properties["enum_member"]["description"]).find("enum-member")
          != std::string::npos);
}

TEST_CASE("register local follows submit refresh regenerate verification states") {
    auto backend = backend_with(pseudocode({
        "int function()",
        "{",
        "  __int16 v17; // ax",
        "  v17 = 2;",
        "  return v17;",
        "}",
    }));
    const json result = rename_tool::rename_local_variable(
        local_item("v17", "vClampedSpreadRange16"), backend);

    CHECK(result["ok"] == true);
    CHECK(result["backend"] == "ida_free_gui");
    CHECK(result["lvar_changed"] == true);
    CHECK(result["verified"] == true);
    CHECK(result["persisted"] == true);
    CHECK(result["addr"] == "0xa3a80");
    CHECK(result["declaration_line"] == 3);
    CHECK(backend.transitions == std::vector<std::string>({
        "find_function", "validate_identifier", "open_pseudocode",
        "submit_rename", "wait_for_refresh", "regenerate_pseudocode",
    }));
}

TEST_CASE("deferred persistence regenerates once after item verification") {
    auto backend = backend_with(pseudocode({
        "int first;",
        "int second;",
        "return first + second;",
    }));

    json results = json::array();
    results.push_back(rename_tool::rename_local_variable(
        local_item("first", "renamedFirst"), backend, true));
    results.push_back(rename_tool::rename_local_variable(
        local_item("second", "renamedSecond"), backend, true));

    CHECK(results[0]["ok"] == true);
    CHECK(results[0]["verified"] == true);
    CHECK(results[0]["persisted"] == false);
    CHECK(results[0]["_persistence_pending"] == true);
    CHECK(std::count(
        backend.transitions.begin(), backend.transitions.end(),
        "regenerate_pseudocode") == 0);

    rename_tool::finalize_local_persistence(results, backend);

    CHECK(results[0]["persisted"] == true);
    CHECK(results[1]["persisted"] == true);
    CHECK_FALSE(results[0].contains("_persistence_pending"));
    CHECK_FALSE(results[1].contains("_persistence_pending"));
    CHECK(std::count(
        backend.transitions.begin(), backend.transitions.end(),
        "regenerate_pseudocode") == 1);
}

TEST_CASE("deferred persistence failure is reported for every function item") {
    auto backend = backend_with(pseudocode({"int first;", "int second;"}));
    backend.persist_change = false;
    json results = json::array({
        rename_tool::rename_local_variable(
            local_item("first", "renamedFirst"), backend, true),
        rename_tool::rename_local_variable(
            local_item("second", "renamedSecond"), backend, true),
    });

    rename_tool::finalize_local_persistence(results, backend);

    CHECK(results[0]["ok"] == false);
    CHECK(results[1]["ok"] == false);
    CHECK(results[0]["persisted"] == false);
    CHECK(results[1]["persisted"] == false);
    CHECK(std::string(results[0]["error"]).find(
              "Persistence verification failed") != std::string::npos);
    CHECK(std::count(
        backend.transitions.begin(), backend.transitions.end(),
        "regenerate_pseudocode") == 1);
}

TEST_CASE("deferred persistence regenerates each affected function exactly once") {
    FakeGuiBackend backend;
    backend.functions[0xA3A80] = pseudocode({"int first;", "int second;"});
    backend.functions[0x401000] = pseudocode({"int third;"});

    json second_function = local_item("third", "renamedThird");
    second_function["addr"] = "0x401000";
    json results = json::array({
        rename_tool::rename_local_variable(
            local_item("first", "renamedFirst"), backend, true),
        rename_tool::rename_local_variable(
            second_function, backend, true),
        rename_tool::rename_local_variable(
            local_item("second", "renamedSecond"), backend, true),
    });

    rename_tool::finalize_local_persistence(results, backend);

    CHECK(results[0]["persisted"] == true);
    CHECK(results[1]["persisted"] == true);
    CHECK(results[2]["persisted"] == true);
    CHECK(std::count(
        backend.transitions.begin(), backend.transitions.end(),
        "regenerate_pseudocode") == 2);
}

TEST_CASE("ordinary stack local and generated split alias use pseudocode not frame state") {
    SUBCASE("ordinary stack local") {
        auto backend = backend_with(pseudocode({
            "  int vCoordX; // [esp+4h] [ebp-1Ch]",
            "  vCoordX = coordX;",
        }));
        const json result = rename_tool::rename_local_variable(
            local_item("vCoordX", "vSavedCoordinateX"), backend);
        CHECK(result["ok"] == true);
        CHECK(rename_tool::contains_identifier(
            backend.functions.at(0xA3A80), "vSavedCoordinateX"));
    }
    SUBCASE("split alias") {
        auto backend = backend_with(pseudocode({
            "  __int16 baseForwardSpeed,",
            "  int baseForwardSpeeda; // [esp+30h] [ebp+10h]",
            "  baseForwardSpeeda = baseForwardSpeed + 1;",
        }));
        const json result = rename_tool::rename_local_variable(
            local_item("baseForwardSpeeda", "vAdjustedForwardSpeed"), backend);
        CHECK(result["ok"] == true);
        CHECK(rename_tool::contains_identifier(
            backend.functions.at(0xA3A80), "baseForwardSpeed"));
        CHECK(rename_tool::contains_identifier(
            backend.functions.at(0xA3A80), "vAdjustedForwardSpeed"));
        CHECK_FALSE(rename_tool::contains_identifier(
            backend.functions.at(0xA3A80), "baseForwardSpeeda"));
    }
}

TEST_CASE("a user-named local can be renamed again") {
    auto backend = backend_with(pseudocode({"  int vHeightSpreadOffset;", "  return vHeightSpreadOffset;"}));
    const json result = rename_tool::rename_local_variable(
        local_item("vHeightSpreadOffset", "vFinalHeightSpreadOffset"), backend);
    CHECK(result["ok"] == true);
    CHECK(rename_tool::contains_identifier(
        backend.functions.at(0xA3A80), "vFinalHeightSpreadOffset"));
}

TEST_CASE("missing ambiguous collision and invalid names fail before opening a dialog") {
    SUBCASE("missing") {
        auto backend = backend_with(pseudocode({"  int v17;"}));
        const json result = rename_tool::rename_local_variable(
            local_item("doesNotExist", "renamed"), backend);
        CHECK(result["ok"] == false);
        CHECK(std::string(result["error"]).find("not found") != std::string::npos);
        CHECK(std::find(backend.transitions.begin(), backend.transitions.end(), "submit_rename")
              == backend.transitions.end());
    }
    SUBCASE("ambiguous") {
        auto backend = backend_with(pseudocode({"int duplicate;", "float duplicate;"}));
        const json result = rename_tool::rename_local_variable(
            local_item("duplicate", "renamed"), backend);
        CHECK(result["ok"] == false);
        CHECK(std::string(result["error"]).find("Ambiguous") != std::string::npos);
    }
    SUBCASE("collision") {
        auto backend = backend_with(pseudocode({"int v17;", "int alreadyUsed;"}));
        const json result = rename_tool::rename_local_variable(
            local_item("v17", "alreadyUsed"), backend);
        CHECK(result["ok"] == false);
        CHECK(std::string(result["error"]).find("collision") != std::string::npos);
    }
    SUBCASE("invalid") {
        auto backend = backend_with(pseudocode({"int v17;"}));
        const json result = rename_tool::rename_local_variable(
            local_item("v17", "17-not-valid"), backend);
        CHECK(result["ok"] == false);
        CHECK(std::string(result["error"]).find("Invalid") != std::string::npos);
        CHECK(backend.transitions == std::vector<std::string>({"find_function"}));
    }
}

TEST_CASE("GUI failure modes have explicit results") {
    SUBCASE("function missing") {
        auto backend = backend_with(pseudocode({"int v17;"}));
        json item = local_item("v17", "renamed");
        item["addr"] = "0x401000";
        const json result = rename_tool::rename_local_variable(item, backend);
        CHECK(std::string(result["error"]).find("Function not found") != std::string::npos);
    }
    SUBCASE("pseudocode generation") {
        auto backend = backend_with(pseudocode({"int v17;"}));
        backend.open_fails = true;
        const json result = rename_tool::rename_local_variable(local_item("v17", "renamed"), backend);
        CHECK(std::string(result["error"]).find("generation failed") != std::string::npos);
    }
    SUBCASE("action unavailable") {
        auto backend = backend_with(pseudocode({"int v17;"}));
        backend.submit_status = RenameSubmitStatus::action_unavailable;
        const json result = rename_tool::rename_local_variable(local_item("v17", "renamed"), backend);
        CHECK(std::string(result["error"]).find("action unavailable") != std::string::npos);
    }
    SUBCASE("dialog not found") {
        auto backend = backend_with(pseudocode({"int v17;"}));
        backend.submit_status = RenameSubmitStatus::dialog_not_found;
        const json result = rename_tool::rename_local_variable(local_item("v17", "renamed"), backend);
        CHECK(std::string(result["error"]).find("dialog not found") != std::string::npos);
    }
    SUBCASE("dialog rejected") {
        auto backend = backend_with(pseudocode({"int v17;"}));
        backend.submit_status = RenameSubmitStatus::dialog_rejected;
        const json result = rename_tool::rename_local_variable(local_item("v17", "renamed"), backend);
        CHECK(std::string(result["error"]).find("rejected") != std::string::npos);
    }
    SUBCASE("refresh timeout") {
        auto backend = backend_with(pseudocode({"int v17;"}));
        backend.refresh_fails = true;
        const json result = rename_tool::rename_local_variable(local_item("v17", "renamed"), backend);
        CHECK(result["verified"] == false);
        CHECK(std::string(result["error"]).find("refresh timeout") != std::string::npos);
    }
    SUBCASE("post rename verification") {
        auto backend = backend_with(pseudocode({"int v17;"}));
        backend.apply_visible_change = false;
        backend.persist_change = false;
        const json result = rename_tool::rename_local_variable(local_item("v17", "renamed"), backend);
        CHECK(result["verified"] == false);
        CHECK(std::string(result["error"]).find("Post-rename verification failed")
              != std::string::npos);
    }
    SUBCASE("persistence verification") {
        auto backend = backend_with(pseudocode({"int v17;"}));
        backend.persist_change = false;
        const json result = rename_tool::rename_local_variable(local_item("v17", "renamed"), backend);
        CHECK(result["lvar_changed"] == true);
        CHECK(result["verified"] == true);
        CHECK(result["persisted"] == false);
        CHECK(std::string(result["error"]).find("Persistence verification failed")
              != std::string::npos);
    }
}

} // TEST_SUITE

TEST_SUITE("unified rename batches") {

TEST_CASE("mixed function data enum enum_member struct stack and local batch dispatches every operation") {
    auto backend = backend_with(pseudocode({
        "int baseSideSpeeda;",
        "baseSideSpeeda = baseSideSpeed;",
    }));
    int function_calls = 0;
    int data_calls = 0;
    int enum_calls = 0;
    int enum_member_calls = 0;
    int struct_calls = 0;
    int stack_calls = 0;
    rename_tool::RenameBatchHandlers handlers;
    handlers.func = [&](const json& item, size_t) {
        ++function_calls;
        return json{{"addr", item["addr"]}, {"name", item["name"]}, {"ok", true}};
    };
    handlers.data = [&](const json& item, size_t) {
        ++data_calls;
        return json{{"old", item["old"]}, {"new", item["new"]}, {"ok", true}};
    };
    handlers.enum_type = [&](const json& item, size_t) {
        ++enum_calls;
        return json{{"old", item["old"]}, {"name", item["name"]},
                    {"ok", true}, {"persisted", true}};
    };
    handlers.enum_member = [&](const json& item, size_t) {
        ++enum_member_calls;
        return json{{"enum", item["enum"]}, {"old", item["old"]},
                    {"name", item["name"]}, {"ok", true}, {"persisted", true}};
    };
    handlers.struct_member = [&](const json& item, size_t) {
        ++struct_calls;
        return json{{"struct", item["struct"]}, {"old", item["old"]},
                    {"name", item["name"]}, {"ok", true}};
    };
    handlers.stack = [&](const json& item, size_t) {
        ++stack_calls;
        return json{{"addr", item["addr"]}, {"old", item["old"]},
                    {"name", item["name"]}, {"ok", true}};
    };
    handlers.local = [&](const json& item, size_t) {
        return rename_tool::rename_local_variable(item, backend);
    };

    const json params = {{"batch", {
        {"func", {{"addr", "0x401000"}, {"name", "renamed_func"}}},
        {"data", json::array({{{"old", "global_1"}, {"new", "renamed_global"}}})},
        {"enum", {{"old", "WeaponMode"}, {"name", "ProjectileMode"}}},
        {"enum_member", {{"enum", "PathFlags"}, {"old", "SmNorthWall"},
                         {"name", "PathNorthWall"}}},
        {"struct", {{"struct", "WeaponInfo"}, {"old", "field_4"},
                    {"name", "damage"}}},
        {"stack", {{"addr", "0xA3A80"}, {"old", "var_8"}, {"name", "saved_value"}}},
        {"local", {{"addr", "0xA3A80"}, {"old", "baseSideSpeeda"},
                    {"name", "vAdjustedSideSpeed"}}},
    }}};
    const json result = rename_tool::execute_batch(params, handlers);

    CHECK(function_calls == 1);
    CHECK(data_calls == 1);
    CHECK(enum_calls == 1);
    CHECK(enum_member_calls == 1);
    CHECK(struct_calls == 1);
    CHECK(stack_calls == 1);
    CHECK(result["func"][0]["ok"] == true);
    CHECK(result["data"][0]["ok"] == true);
    CHECK(result["enum"][0]["ok"] == true);
    CHECK(result["enum_member"][0]["ok"] == true);
    CHECK(result["enum_member"][0]["old"] == "SmNorthWall");
    CHECK(result["enum_member"][0]["name"] == "PathNorthWall");
    CHECK(result["struct"][0]["ok"] == true);
    CHECK(result["stack"][0]["ok"] == true);
    CHECK_FALSE(result["stack"][0].contains("decompiler"));
    CHECK(result["local"][0]["ok"] == true);
}

TEST_CASE("local items stay sequential and preserve their input order") {
    auto backend = backend_with(pseudocode({
        "int first;",
        "int second;",
        "return first + second;",
    }));
    rename_tool::RenameBatchHandlers handlers;
    handlers.local = [&](const json& item, size_t) {
        return rename_tool::rename_local_variable(item, backend);
    };
    const json result = rename_tool::execute_batch({{"batch", {{"local", json::array({
        local_item("first", "renamedFirst"),
        local_item("second", "renamedSecond"),
    })}}}}, handlers);

    CHECK(result["local"].size() == 2);
    CHECK(result["local"][0]["old"] == "first");
    CHECK(result["local"][1]["old"] == "second");
    CHECK(result["local"][0]["ok"] == true);
    CHECK(result["local"][1]["ok"] == true);
}

TEST_CASE("valid ambiguous and valid local items produce mixed ordered results") {
    auto backend = backend_with(pseudocode({
        "int effect;",
        "int flyingSpriteInd;",
        "int animationCase;",
        "use(vObjTypeFPtr);",
        "assign(vObjTypeFPtr);",
        "return vObjTypeFPtr;",
        "return effect + flyingSpriteInd + animationCase;",
    }));
    rename_tool::RenameBatchHandlers handlers;
    handlers.local = [&](const json& item, size_t) {
        return rename_tool::rename_local_variable(item, backend, true);
    };

    json result = rename_tool::execute_batch(
        {{"batch", {{"local", json::array({
            local_item("effect", "effectRecord"),
            local_item("flyingSpriteInd", "spawnedFlyingSpriteInd"),
            local_item("vObjTypeFPtr", "objectFunction"),
            local_item("animationCase", "selectedAnimationCase"),
        })}}}},
        handlers);
    rename_tool::finalize_local_persistence(result["local"], backend);

    REQUIRE(result["local"].size() == 4);
    CHECK(result["local"][0]["ok"] == true);
    CHECK(result["local"][0]["persisted"] == true);
    CHECK(result["local"][1]["ok"] == true);
    CHECK(result["local"][1]["persisted"] == true);
    CHECK(result["local"][2]["ok"] == false);
    CHECK(std::string(result["local"][2]["error"]).find(
              "Ambiguous pseudocode local variable name 'vObjTypeFPtr'")
          != std::string::npos);
    CHECK(result["local"][3]["ok"] == true);
    CHECK(result["local"][3]["persisted"] == true);
    CHECK(rename_tool::contains_identifier(
        backend.functions.at(0xA3A80), "selectedAnimationCase"));
    CHECK(std::count(
        backend.transitions.begin(), backend.transitions.end(),
        "regenerate_pseudocode") == 1);
}

TEST_CASE("per-item cleanup runs after exceptions and later items continue") {
    rename_tool::RenameBatchHandlers handlers;
    std::vector<size_t> handled;
    std::vector<size_t> cleaned;
    handlers.local = [&](const json&, size_t index) -> json {
        handled.push_back(index);
        if (index == 1) throw std::runtime_error("simulated item failure");
        return {{"ok", true}, {"persisted", true}};
    };
    handlers.after_item = [&](
            const std::string& category, const json&, size_t index) {
        if (category == "local") cleaned.push_back(index);
    };

    const json result = rename_tool::execute_batch(
        {{"batch", {{"local", json::array({
            local_item("first", "renamedFirst"),
            local_item("second", "renamedSecond"),
            local_item("third", "renamedThird"),
        })}}}},
        handlers);

    CHECK(handled == std::vector<size_t>({0, 1, 2}));
    CHECK(cleaned == std::vector<size_t>({0, 1, 2}));
    CHECK(result["local"][0]["ok"] == true);
    CHECK(result["local"][1]["ok"] == false);
    CHECK(result["local"][1]["error"] == "simulated item failure");
    CHECK(result["local"][2]["ok"] == true);
}

TEST_CASE("malformed items and unsupported categories are never ignored") {
    rename_tool::RenameBatchHandlers handlers;
    handlers.local = [](const json&, size_t) { return json{{"ok", true}}; };

    const json malformed = rename_tool::execute_batch(
        {{"batch", {{"local", json::array({{{"addr", "0xA3A80"}, {"old", "v17"}}})}}}},
        handlers);
    CHECK(malformed["local"][0]["ok"] == false);
    CHECK(malformed["local"][0]["backend"] == "ida_free_gui");
    CHECK(std::string(malformed["local"][0]["error"]).find("missing required field 'name'")
          != std::string::npos);

    const json malformed_enum_member = rename_tool::execute_batch(
        {{"batch", {{"enum_member", {{{"enum", "PathFlags"}, {"name", "PathNorthWall"}}}}}}},
        handlers);
    CHECK(malformed_enum_member["enum_member"][0]["ok"] == false);
    CHECK(malformed_enum_member["enum_member"][0]["error"].get<std::string>().find(
              "missing required field 'old'") != std::string::npos);

    const json malformed_struct = rename_tool::execute_batch(
        {{"batch", {{"struct", {{{"struct", "WeaponInfo"}, {"name", "damage"}}}}}}},
        handlers);
    CHECK(malformed_struct["struct"][0]["ok"] == false);
    CHECK(malformed_struct["struct"][0]["struct"] == "WeaponInfo");
    CHECK(std::string(malformed_struct["struct"][0]["error"])
              .find("missing required field 'old'") != std::string::npos);

    CHECK_THROWS_WITH_AS(
        rename_tool::execute_batch({{"batch", {{"unknown", json::array()}}}}, handlers),
        "Unsupported rename batch category: 'unknown'",
        std::invalid_argument);
    CHECK_THROWS_WITH_AS(
        rename_tool::execute_batch({{"batch", "not-an-object"}}, handlers),
        "Malformed rename input: 'batch' must be an object",
        std::invalid_argument);
}

} // TEST_SUITE
