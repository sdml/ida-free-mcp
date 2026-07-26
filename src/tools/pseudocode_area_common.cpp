#include "pseudocode_area_common.h"

#include "../utils.h"

#include <cctype>
#include <optional>
#include <stdexcept>
#include <utility>

namespace pseudocode_area {
namespace {

std::string document_text(const rename_tool::PseudocodeDocument& document) {
    std::string text;
    for (size_t index = 0; index < document.lines.size(); ++index) {
        if (index != 0) text.push_back('\n');
        text += document.lines[index];
    }
    return text;
}

json base_result(const json& item) {
    json result = {
        {"ok", false},
        {"backend", "ida_free_gui"},
        {"submitted", false},
        {"changed", false},
        {"verified", false},
        {"error", nullptr},
    };
    if (!item.is_object()) return result;
    for (const char* field : {"addr", "action", "scope", "line", "column"}) {
        const auto value = item.find(field);
        if (value != item.end()) result[field] = *value;
    }
    return result;
}

bool same_document(const rename_tool::PseudocodeDocument& left,
                   const rename_tool::PseudocodeDocument& right) {
    return left.lines == right.lines;
}

std::optional<std::pair<size_t, size_t>> declarations_anchor(
        const rename_tool::PseudocodeDocument& document) {
    bool opening_brace_seen = false;
    for (size_t line_index = 0; line_index < document.lines.size(); ++line_index) {
        const std::string& line = document.lines[line_index];
        if (!opening_brace_seen) {
            if (line.find('{') != std::string::npos) opening_brace_seen = true;
            continue;
        }

        size_t column = 0;
        while (column < line.size()
               && std::isspace(static_cast<unsigned char>(line[column])) != 0) {
            ++column;
        }
        if (column < line.size()) return std::make_pair(line_index, column);
    }
    return std::nullopt;
}

} // namespace

json apply(const json& item, Backend& backend) {
    json result = base_result(item);
    if (!item.is_object()) {
        result["error"] = "Malformed pseudocode area item: expected an object";
        return result;
    }

    const auto addr_it = item.find("addr");
    const auto action_it = item.find("action");
    if (addr_it == item.end() || !addr_it->is_string()
        || addr_it->get_ref<const std::string&>().empty()) {
        result["error"] =
            "Malformed pseudocode area item: 'addr' must be a non-empty string";
        return result;
    }
    if (action_it == item.end() || !action_it->is_string()) {
        result["error"] =
            "Malformed pseudocode area item: 'action' must be 'expand' or 'collapse'";
        return result;
    }

    const std::string address_text = addr_it->get<std::string>();
    const std::string action_text = action_it->get<std::string>();
    Action action;
    if (action_text == "expand") {
        action = Action::expand;
    } else if (action_text == "collapse") {
        action = Action::collapse;
    } else {
        result["error"] =
            "Unsupported pseudocode area action: '" + action_text + "'";
        return result;
    }

    std::string scope_text = "item";
    const auto scope_it = item.find("scope");
    if (scope_it != item.end()) {
        if (!scope_it->is_string()) {
            result["error"] =
                "Malformed pseudocode area item: 'scope' must be 'item' or 'declarations'";
            return result;
        }
        scope_text = scope_it->get<std::string>();
    }
    Scope scope;
    if (scope_text == "item") {
        scope = Scope::item;
    } else if (scope_text == "declarations") {
        scope = Scope::declarations;
    } else {
        result["error"] =
            "Unsupported pseudocode area scope: '" + scope_text + "'";
        return result;
    }
    result["scope"] = scope_text;

    size_t line = 0;
    size_t column = 0;
    if (scope == Scope::item) {
        const auto line_it = item.find("line");
        if (line_it == item.end() || !line_it->is_number_integer()
            || line_it->get<long long>() < 1) {
            result["error"] =
                "Pseudocode item scope requires a one-based positive integer 'line'";
            return result;
        }
        line = static_cast<size_t>(line_it->get<long long>() - 1);

        const auto column_it = item.find("column");
        if (column_it != item.end()) {
            if (!column_it->is_number_integer()
                || column_it->get<long long>() < 1) {
                result["error"] =
                    "Pseudocode item 'column' must be a one-based positive integer";
                return result;
            }
            column = static_cast<size_t>(column_it->get<long long>() - 1);
        }
        result["line"] = line + 1;
        result["column"] = column + 1;
    } else if (item.contains("line") || item.contains("column")) {
        result["error"] =
            "Pseudocode declarations scope does not accept 'line' or 'column'";
        return result;
    }

    for (auto it = item.begin(); it != item.end(); ++it) {
        if (it.key() != "addr" && it.key() != "action"
            && it.key() != "scope" && it.key() != "line"
            && it.key() != "column") {
            result["error"] =
                "Unsupported pseudocode area field: '" + it.key() + "'";
            return result;
        }
    }

    ea_t address;
    try {
        address = utils::parse_address(address_text);
    } catch (const std::exception& exception) {
        result["error"] = exception.what();
        return result;
    }

    ea_t function_address = BADADDR;
    std::string error;
    if (!backend.find_function(address, function_address, error)) {
        result["error"] = error.empty()
            ? "Function not found at " + utils::hex_str(address)
            : error;
        return result;
    }
    result["addr"] = utils::hex_str(function_address);

    rename_tool::PseudocodeDocument before;
    if (!backend.open_pseudocode(function_address, before, error)) {
        result["error"] = error.empty()
            ? "Pseudocode generation failed"
            : error;
        return result;
    }
    result["before_lines"] = before.lines.size();

    if (scope == Scope::item) {
        if (line >= before.lines.size()) {
            result["error"] =
                "Pseudocode line " + std::to_string(line + 1) +
                " is out of range (visible lines: " +
                std::to_string(before.lines.size()) + ")";
            return result;
        }
        if (column > before.lines[line].size()) {
            result["error"] =
                "Pseudocode column " + std::to_string(column + 1) +
                " is out of range for line " + std::to_string(line + 1);
            return result;
        }
        result["target_text"] = before.lines[line];
    } else {
        const auto anchor = declarations_anchor(before);
        if (!anchor.has_value()) {
            result["error"] =
                "Could not locate the pseudocode declarations area";
            return result;
        }
        line = anchor->first;
        column = anchor->second;
        result["declaration_line"] = line + 1;
        result["declaration_column"] = column + 1;
    }

    const SubmitResult submitted = backend.submit(action, scope, line, column);
    if (!submitted.submitted) {
        result["error"] = submitted.error.empty()
            ? "Pseudocode " + action_text +
                " action is unavailable or not applicable"
            : submitted.error;
        return result;
    }
    result["submitted"] = true;

    rename_tool::PseudocodeDocument after;
    if (!backend.refresh_pseudocode(after, error)) {
        result["error"] = error.empty()
            ? "Pseudocode refresh failed after " + action_text
            : error;
        return result;
    }
    result["after_lines"] = after.lines.size();
    result["pseudocode"] = document_text(after);

    if (same_document(before, after)) {
        result["error"] =
            "Pseudocode " + action_text +
            " action was submitted but produced no visible change";
        return result;
    }

    result["changed"] = true;
    result["verified"] = true;
    result["ok"] = true;
    return result;
}

json input_schema() {
    const json item = {
        {"type", "object"},
        {"properties", {
            {"addr", {
                {"type", "string"},
                {"minLength", 1},
                {"description", "Function address (hex or decimal)"},
            }},
            {"action", {
                {"type", "string"},
                {"enum", json::array({"expand", "collapse"})},
                {"description", "Visibility action to apply"},
            }},
            {"scope", {
                {"type", "string"},
                {"enum", json::array({"item", "declarations"})},
                {"default", "item"},
                {"description", "Act on the ctree item at line/column or on the declarations area"},
            }},
            {"line", {
                {"type", "integer"},
                {"minimum", 1},
                {"description", "One-based visible pseudocode line; required for item scope"},
            }},
            {"column", {
                {"type", "integer"},
                {"minimum", 1},
                {"default", 1},
                {"description", "One-based column for item scope"},
            }},
        }},
        {"required", json::array({"addr", "action"})},
        {"additionalProperties", false},
    };

    return {
        {"type", "object"},
        {"properties", {
            {"items", {
                {"description", "Pseudocode collapse/expand operation(s), processed sequentially"},
                {"anyOf", json::array({
                    {{"type", "array"}, {"items", item}, {"minItems", 1}},
                    item,
                })},
            }},
        }},
        {"required", json::array({"items"})},
        {"additionalProperties", false},
    };
}

} // namespace pseudocode_area
