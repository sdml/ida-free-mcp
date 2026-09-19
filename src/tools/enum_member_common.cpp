#include "enum_member_common.h"
#include "rename_common.h"

#include <cctype>
#include <stdexcept>
#include <string>

namespace enum_member_tool {
namespace {

json base_result(const json& item) {
    json result = {
        {"ok", false},
        {"backend", "ida_type_system"},
        {"member_added", false},
        {"persisted", false},
        {"verified", false},
        {"error", nullptr},
    };
    if (!item.is_object()) return result;

    auto copy_string = [&](const char* field) {
        auto it = item.find(field);
        if (it != item.end() && it->is_string()) result[field] = *it;
    };
    copy_string("enum");
    copy_string("name");
    copy_string("comment");

    auto value_it = item.find("value");
    if (value_it != item.end()) {
        if (value_it->is_string()) {
            result["value"] = *value_it;
        } else if (value_it->is_number_unsigned() || value_it->is_number_integer()) {
            try {
                result["value"] = utils::hex_str(static_cast<ea_t>(parse_integer(*value_it, "value")));
            } catch (...) {
                result["value"] = value_it->dump();
            }
        }
    }
    return result;
}

json failed_result(const json& item, const std::string& error) {
    json result = base_result(item);
    result["error"] = error;
    return result;
}

json item_schema() {
    return {
        {"type", "object"},
        {"additionalProperties", false},
        {"required", json::array({"enum", "name", "value"})},
        {"properties", {
            {"enum", {
                {"type", "string"},
                {"minLength", 1},
                {"description", "Named enum type that will own the new member"},
            }},
            {"name", {
                {"type", "string"},
                {"minLength", 1},
                {"description", "New enum member name"},
            }},
            {"value", {
                {"description", "Enum member value (hex 0x... or decimal integer)"},
                {"anyOf", json::array({
                    {{"type", "string"}, {"minLength", 1}},
                    {{"type", "integer"}},
                })},
            }},
            {"comment", {
                {"type", "string"},
                {"description", "Optional repeatable comment for the new member"},
            }},
            {"bmask", {
                {"description", "Optional bitmask group for a bitmask enum (hex 0x... or decimal)"},
                {"anyOf", json::array({
                    {{"type", "string"}, {"minLength", 1}},
                    {{"type", "integer"}},
                })},
            }},
        }},
    };
}

bool require_nonempty_string(const json& item, const char* field, std::string& error) {
    auto it = item.find(field);
    if (it == item.end()) {
        error = std::string("missing required field '") + field + "'";
        return false;
    }
    if (!it->is_string() || it->get_ref<const std::string&>().empty()) {
        error = std::string("field '") + field + "' must be a non-empty string";
        return false;
    }
    return true;
}

} // namespace

uint64_t parse_integer(const json& value, const char* field) {
    const std::string field_name = field != nullptr ? field : "value";
    if (value.is_number_unsigned()) {
        return value.get<uint64_t>();
    }
    if (value.is_number_integer()) {
        return static_cast<uint64_t>(value.get<int64_t>());
    }
    if (value.is_number_float()) {
        throw std::runtime_error("field '" + field_name + "' must be an integer");
    }
    if (!value.is_string()) {
        throw std::runtime_error("field '" + field_name + "' must be a string or integer");
    }

    const std::string text = utils::trim(value.get<std::string>());
    if (text.empty()) {
        throw std::runtime_error("field '" + field_name + "' must be a non-empty string");
    }

    try {
        size_t pos = 0;
        if (text.front() == '-') {
            const long long parsed = std::stoll(text, &pos, 0);
            if (pos == text.size()) {
                return static_cast<uint64_t>(parsed);
            }
        } else {
            const unsigned long long parsed = std::stoull(text, &pos, 0);
            if (pos == text.size()) {
                return static_cast<uint64_t>(parsed);
            }
        }
    } catch (const std::exception&) {
        // Fall through to the hex-without-0x diagnostic, matching parse_address.
    }

    bool all_hex = true;
    for (char ch : text) {
        if (std::isxdigit(static_cast<unsigned char>(ch)) == 0) {
            all_hex = false;
            break;
        }
    }
    if (all_hex) {
        throw std::runtime_error(
            "Failed to parse " + field_name + " (missing 0x prefix): " + text);
    }
    throw std::runtime_error("Failed to parse " + field_name + ": " + text);
}

json input_schema() {
    const json item = item_schema();
    return {
        {"type", "object"},
        {"additionalProperties", false},
        {"required", json::array({"items"})},
        {"properties", {
            {"items", {
                {"description", "Enum member add operation(s)"},
                {"anyOf", json::array({
                    {
                        {"type", "array"},
                        {"minItems", 1},
                        {"items", item},
                    },
                    item,
                })},
            }},
        }},
    };
}

json execute(const json& params, const ItemHandler& handler) {
    if (!params.is_object()) {
        throw std::invalid_argument("Malformed add_enum_member input: expected an object");
    }
    auto items_it = params.find("items");
    if (items_it == params.end()) {
        throw std::invalid_argument("Malformed add_enum_member input: missing required 'items'");
    }

    json items;
    if (items_it->is_object()) {
        items = json::array({*items_it});
    } else if (items_it->is_array()) {
        items = *items_it;
    } else {
        throw std::invalid_argument(
            "Malformed add_enum_member input: 'items' must be an object or array");
    }

    json results = json::array();
    for (size_t index = 0; index < items.size(); ++index) {
        const json& item = items[index];
        if (!item.is_object()) {
            results.push_back(failed_result(
                item,
                "Malformed add_enum_member item at index " + std::to_string(index) +
                    ": expected an object"));
            continue;
        }

        std::string error;
        if (!require_nonempty_string(item, "enum", error)
            || !require_nonempty_string(item, "name", error)) {
            results.push_back(failed_result(
                item,
                "Malformed add_enum_member item at index " + std::to_string(index) +
                    ": " + error));
            continue;
        }

        auto value_it = item.find("value");
        if (value_it == item.end()) {
            results.push_back(failed_result(
                item,
                "Malformed add_enum_member item at index " + std::to_string(index) +
                    ": missing required field 'value'"));
            continue;
        }

        ParsedItem parsed;
        parsed.enum_name = item["enum"].get<std::string>();
        parsed.name = item["name"].get<std::string>();

        if (!rename_tool::is_valid_identifier(parsed.name)) {
            json result = failed_result(item, "Invalid enum member identifier: '" + parsed.name + "'");
            results.push_back(std::move(result));
            continue;
        }

        try {
            parsed.value = parse_integer(*value_it, "value");
        } catch (const std::exception& e) {
            json result = failed_result(item, e.what());
            results.push_back(std::move(result));
            continue;
        }

        auto comment_it = item.find("comment");
        if (comment_it != item.end()) {
            if (!comment_it->is_string()) {
                results.push_back(failed_result(
                    item,
                    "Malformed add_enum_member item at index " + std::to_string(index) +
                        ": field 'comment' must be a string"));
                continue;
            }
            parsed.has_comment = true;
            parsed.comment = comment_it->get<std::string>();
        }

        auto bmask_it = item.find("bmask");
        if (bmask_it != item.end()) {
            try {
                parsed.bmask = parse_integer(*bmask_it, "bmask");
                parsed.has_bmask = true;
            } catch (const std::exception& e) {
                json result = failed_result(item, e.what());
                results.push_back(std::move(result));
                continue;
            }
        }

        if (!handler) {
            results.push_back(failed_result(item, "Enum member add handler is unavailable"));
            continue;
        }

        json item_result;
        try {
            item_result = handler(parsed, index);
            if (!item_result.is_object()) {
                item_result = failed_result(item, "Enum member add handler returned a malformed result");
            }
        } catch (const std::exception& e) {
            item_result = failed_result(item, e.what());
        } catch (...) {
            item_result = failed_result(item, "Enum member add handler threw an unknown exception");
        }
        results.push_back(std::move(item_result));
    }
    return results;
}

} // namespace enum_member_tool
