#pragma once

#include "../utils.h"

#include <cstdint>
#include <functional>
#include <string>

namespace enum_member_tool {

struct ParsedItem {
    std::string enum_name;
    std::string name;
    uint64_t value = 0;
    bool has_comment = false;
    std::string comment;
    bool has_bmask = false;
    uint64_t bmask = 0;
};

using ItemHandler = std::function<json(const ParsedItem& item, size_t index)>;

/// MCP schema for add_enum_member. Accepts a single object or a non-empty
/// array of objects under "items".
json input_schema();

/// Validate and dispatch add_enum_member items. Malformed items fail in place
/// and do not prevent later valid items from running.
json execute(const json& params, const ItemHandler& handler);

/// Parse a decimal or 0x-prefixed integer from a JSON string or integer.
/// Throws std::runtime_error on failure.
uint64_t parse_integer(const json& value, const char* field);

} // namespace enum_member_tool
