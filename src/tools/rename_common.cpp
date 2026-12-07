#include "rename_common.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

namespace rename_tool {
namespace {

const std::array<const char*, 7> category_order = {
    "func", "data", "enum", "enum_member", "struct", "stack", "local",
};

const std::unordered_map<std::string, std::vector<std::string>> required_fields = {
    {"func", {"addr", "name"}},
    {"data", {"old", "new"}},
    {"enum", {"old", "name"}},
    {"enum_member", {"enum", "old", "name"}},
    {"struct", {"struct", "old", "name"}},
    {"stack", {"addr", "old", "name"}},
    {"local", {"addr", "old", "name"}},
};

bool is_identifier_char(char ch) {
    const unsigned char value = static_cast<unsigned char>(ch);
    return std::isalnum(value) != 0 || ch == '_';
}

bool is_identifier_start(char ch) {
    const unsigned char value = static_cast<unsigned char>(ch);
    return std::isalpha(value) != 0 || ch == '_';
}

std::vector<std::string> sanitize(const std::vector<std::string>& input) {
    std::vector<std::string> output = input;
    bool block_comment = false;

    for (std::string& line : output) {
        char quote = '\0';
        bool escaped = false;
        for (size_t index = 0; index < line.size(); ++index) {
            if (block_comment) {
                if (index + 1 < line.size() && line[index] == '*' && line[index + 1] == '/') {
                    line[index] = ' ';
                    line[index + 1] = ' ';
                    ++index;
                    block_comment = false;
                } else {
                    line[index] = ' ';
                }
                continue;
            }

            if (quote != '\0') {
                const char current = line[index];
                line[index] = ' ';
                if (escaped) {
                    escaped = false;
                } else if (current == '\\') {
                    escaped = true;
                } else if (current == quote) {
                    quote = '\0';
                }
                continue;
            }

            if (index + 1 < line.size() && line[index] == '/' && line[index + 1] == '/') {
                std::fill(line.begin() + static_cast<std::ptrdiff_t>(index), line.end(), ' ');
                break;
            }
            if (index + 1 < line.size() && line[index] == '/' && line[index + 1] == '*') {
                line[index] = ' ';
                line[index + 1] = ' ';
                ++index;
                block_comment = true;
                continue;
            }
            if (line[index] == '\'' || line[index] == '"') {
                quote = line[index];
                line[index] = ' ';
            }
        }
    }
    return output;
}

std::string trim_copy(std::string value) {
    auto first = std::find_if_not(value.begin(), value.end(), [](unsigned char ch) {
        return std::isspace(ch) != 0;
    });
    auto last = std::find_if_not(value.rbegin(), value.rend(), [](unsigned char ch) {
        return std::isspace(ch) != 0;
    }).base();
    if (first >= last) return {};
    return std::string(first, last);
}

bool contains_control_word(const std::string& prefix) {
    static const std::unordered_set<std::string> words = {
        "if", "for", "while", "switch", "return", "goto", "case", "throw",
        "sizeof", "alignof", "new", "delete",
    };
    std::string token;
    for (size_t index = 0; index <= prefix.size(); ++index) {
        if (index < prefix.size() && is_identifier_char(prefix[index])) {
            token.push_back(prefix[index]);
        } else if (!token.empty()) {
            if (words.find(token) != words.end()) return true;
            token.clear();
        }
    }
    return false;
}

bool looks_like_declaration(const std::string& line, size_t column,
                            size_t identifier_length) {
    const size_t statement_start = line.find_last_of(";{}", column == 0 ? 0 : column - 1);
    const size_t prefix_start = statement_start == std::string::npos ? 0 : statement_start + 1;
    const std::string prefix = trim_copy(line.substr(prefix_start, column - prefix_start));
    if (prefix.empty() || contains_control_word(prefix)) return false;

    // An assignment, call, member access, or arithmetic expression before the
    // identifier means this occurrence is a use. Type syntax may contain '*',
    // '&', '<', '>', ':', '[', ']', commas, and whitespace.
    if (prefix.find('=') != std::string::npos
        || prefix.find('(') != std::string::npos
        || prefix.find('.') != std::string::npos
        || prefix.find("->") != std::string::npos
        || prefix.find('+') != std::string::npos
        || prefix.find('/') != std::string::npos
        || prefix.find('%') != std::string::npos
        || prefix.find('!') != std::string::npos
        || prefix.find('?') != std::string::npos) {
        return false;
    }

    bool has_type_token = false;
    for (char ch : prefix) {
        if (is_identifier_start(ch)) {
            has_type_token = true;
            break;
        }
    }
    if (!has_type_token) return false;

    // Declarations must be followed by a declarator terminator, initializer,
    // array suffix, comma, or a function-parameter delimiter.
    size_t after = column + identifier_length;
    while (after < line.size()
           && std::isspace(static_cast<unsigned char>(line[after])) != 0) {
        ++after;
    }
    if (after == line.size()) return true; // multi-line function parameter
    const char next = line[after];
    return next == ';' || next == '=' || next == '[' || next == ',' || next == ')';
}

std::vector<IdentifierLocation> find_occurrences(
        const PseudocodeDocument& document, const std::string& name) {
    std::vector<IdentifierLocation> found;
    if (name.empty()) return found;

    const std::vector<std::string> lines = sanitize(document.lines);
    for (size_t line_index = 0; line_index < lines.size(); ++line_index) {
        const std::string& line = lines[line_index];
        size_t column = 0;
        while ((column = line.find(name, column)) != std::string::npos) {
            const bool left_ok = column == 0 || !is_identifier_char(line[column - 1]);
            const size_t end = column + name.size();
            const bool right_ok = end == line.size() || !is_identifier_char(line[end]);
            if (left_ok && right_ok) {
                found.push_back({
                    line_index,
                    column,
                    looks_like_declaration(line, column, name.size()),
                });
            }
            column = end;
        }
    }
    return found;
}

json base_result(const std::string& category, const json& item) {
    json result = {
        {"ok", false},
        {"error", nullptr},
    };

    if (!item.is_object()) return result;

    auto copy_string = [&](const char* field) {
        auto it = item.find(field);
        if (it != item.end() && it->is_string()) result[field] = *it;
    };

    if (category == "func") {
        copy_string("addr");
        copy_string("name");
    } else if (category == "data") {
        copy_string("old");
        copy_string("new");
    } else if (category == "enum") {
        copy_string("old");
        copy_string("name");
    } else if (category == "enum_member") {
        copy_string("enum");
        copy_string("old");
        copy_string("name");
    } else if (category == "struct") {
        copy_string("struct");
        copy_string("old");
        copy_string("name");
    } else {
        copy_string("addr");
        copy_string("old");
        copy_string("name");
    }

    if (category == "enum") {
        result["backend"] = "ida_type_system";
        result["enum_changed"] = false;
        result["persisted"] = false;
        result["verified"] = false;
    } else if (category == "enum_member") {
        result["backend"] = "ida_type_system";
        result["member_changed"] = false;
        result["persisted"] = false;
        result["verified"] = false;
    } else if (category == "local") {
        result["backend"] = "ida_free_gui";
        result["lvar_changed"] = false;
        result["persisted"] = false;
        result["verified"] = false;
    }
    return result;
}

json failed_result(const std::string& category, const json& item,
                   const std::string& error) {
    json result = base_result(category, item);
    result["error"] = error;
    return result;
}

const RenameItemHandler& handler_for(const RenameBatchHandlers& handlers,
                                     const std::string& category) {
    if (category == "func") return handlers.func;
    if (category == "data") return handlers.data;
    if (category == "enum") return handlers.enum_type;
    if (category == "enum_member") return handlers.enum_member;
    if (category == "struct") return handlers.struct_member;
    if (category == "stack") return handlers.stack;
    return handlers.local;
}

json object_schema(const std::vector<std::pair<std::string, std::string>>& fields) {
    json properties = json::object();
    json required = json::array();
    for (const auto& field : fields) {
        properties[field.first] = {
            {"type", "string"},
            {"description", field.second},
            {"minLength", 1},
        };
        required.push_back(field.first);
    }
    return {
        {"type", "object"},
        {"properties", properties},
        {"required", required},
        {"additionalProperties", false},
    };
}

json category_schema(const json& item, const std::string& description) {
    return {
        {"description", description},
        {"anyOf", json::array({
            {{"type", "array"}, {"items", item}},
            item,
            {{"type", "null"}},
        })},
    };
}

std::string verification_detail(const PseudocodeDocument& document,
                                const std::string& old_name,
                                const std::string& new_name) {
    const IdentifierLookup renamed = locate_identifier(document, new_name);
    if (renamed.status == IdentifierLookupStatus::missing) {
        return "new identifier '" + new_name + "' is missing";
    }
    if (renamed.status == IdentifierLookupStatus::ambiguous) {
        return "new identifier '" + new_name + "' is ambiguous";
    }
    if (old_name != new_name && contains_identifier(document, old_name)) {
        return "old identifier '" + old_name + "' is still present";
    }
    return {};
}

} // namespace

json execute_batch(const json& params, const RenameBatchHandlers& handlers) {
    if (!params.is_object()) {
        throw std::invalid_argument("Malformed rename input: expected an object");
    }
    auto batch_it = params.find("batch");
    if (batch_it == params.end()) {
        throw std::invalid_argument("Malformed rename input: missing required 'batch' object");
    }
    if (!batch_it->is_object()) {
        throw std::invalid_argument("Malformed rename input: 'batch' must be an object");
    }

    const json& batch = *batch_it;
    for (auto it = batch.begin(); it != batch.end(); ++it) {
        if (required_fields.find(it.key()) == required_fields.end()) {
            throw std::invalid_argument("Unsupported rename batch category: '" + it.key() + "'");
        }
    }

    json result = json::object();
    for (const char* category_ptr : category_order) {
        const std::string category(category_ptr);
        auto category_it = batch.find(category);
        if (category_it == batch.end()) continue;

        json items;
        if (category_it->is_null()) {
            items = json::array();
        } else if (category_it->is_object()) {
            items = json::array({*category_it});
        } else if (category_it->is_array()) {
            items = *category_it;
        } else {
            throw std::invalid_argument(
                "Malformed rename batch category '" + category +
                "': expected an object, array, or null");
        }

        json category_results = json::array();
        for (size_t index = 0; index < items.size(); ++index) {
            const json& item = items[index];
            if (!item.is_object()) {
                category_results.push_back(failed_result(
                    category, item,
                    "Malformed " + category + " rename item at index " +
                        std::to_string(index) + ": expected an object"));
                continue;
            }

            std::string validation_error;
            for (const std::string& field : required_fields.at(category)) {
                auto field_it = item.find(field);
                if (field_it == item.end()) {
                    validation_error = "Malformed " + category + " rename item at index " +
                        std::to_string(index) + ": missing required field '" + field + "'";
                    break;
                }
                if (!field_it->is_string() || field_it->get_ref<const std::string&>().empty()) {
                    validation_error = "Malformed " + category + " rename item at index " +
                        std::to_string(index) + ": field '" + field +
                        "' must be a non-empty string";
                    break;
                }
            }
            if (!validation_error.empty()) {
                category_results.push_back(failed_result(category, item, validation_error));
                continue;
            }

            const RenameItemHandler& handler = handler_for(handlers, category);
            if (!handler) {
                category_results.push_back(failed_result(
                    category, item, "Rename category handler is unavailable: " + category));
                continue;
            }

            json item_result;
            try {
                item_result = handler(item, index);
                if (!item_result.is_object()) {
                    item_result = failed_result(
                        category, item,
                        "Rename handler returned a malformed result");
                }
            } catch (const std::exception& e) {
                item_result = failed_result(category, item, e.what());
            } catch (...) {
                item_result = failed_result(
                    category, item,
                    "Rename handler threw an unknown exception");
            }

            if (handlers.after_item) {
                try {
                    handlers.after_item(category, item, index);
                } catch (const std::exception& e) {
                    const std::string cleanup_error =
                        "Rename item cleanup failed: " + std::string(e.what());
                    if (item_result.value("ok", false)) {
                        item_result["ok"] = false;
                        item_result["error"] = cleanup_error;
                    } else if (item_result["error"].is_string()) {
                        item_result["error"] =
                            item_result["error"].get<std::string>() +
                            "; " + cleanup_error;
                    } else {
                        item_result["error"] = cleanup_error;
                    }
                } catch (...) {
                    item_result["ok"] = false;
                    item_result["error"] =
                        "Rename item cleanup failed with an unknown exception";
                }
            }
            category_results.push_back(std::move(item_result));
        }
        result[category] = std::move(category_results);
    }

    return result;
}

bool is_valid_identifier(const std::string& name) {
    if (name.empty() || !is_identifier_start(name.front())) return false;
    if (!std::all_of(name.begin(), name.end(), is_identifier_char)) return false;

    static const std::unordered_set<std::string> keywords = {
        "alignas", "alignof", "and", "and_eq", "asm", "auto", "bitand", "bitor",
        "bool", "break", "case", "catch", "char", "char8_t", "char16_t", "char32_t",
        "class", "compl", "concept", "const", "consteval", "constexpr", "constinit",
        "const_cast", "continue", "co_await", "co_return", "co_yield", "decltype",
        "default", "delete", "do", "double", "dynamic_cast", "else", "enum", "explicit",
        "export", "extern", "false", "float", "for", "friend", "goto", "if", "inline",
        "int", "long", "mutable", "namespace", "new", "noexcept", "not", "not_eq",
        "nullptr", "operator", "or", "or_eq", "private", "protected", "public",
        "register", "reinterpret_cast", "requires", "return", "short", "signed", "sizeof",
        "static", "static_assert", "static_cast", "struct", "switch", "template", "this",
        "thread_local", "throw", "true", "try", "typedef", "typeid", "typename", "union",
        "unsigned", "using", "virtual", "void", "volatile", "wchar_t", "while", "xor",
        "xor_eq",
    };
    return keywords.find(name) == keywords.end();
}

IdentifierLookup locate_identifier(const PseudocodeDocument& document,
                                   const std::string& name) {
    const std::vector<IdentifierLocation> occurrences = find_occurrences(document, name);
    IdentifierLookup result;
    result.occurrence_count = occurrences.size();
    result.declaration_count = static_cast<size_t>(std::count_if(
        occurrences.begin(), occurrences.end(), [](const IdentifierLocation& location) {
            return location.declaration;
        }));

    if (result.declaration_count == 1) {
        result.status = IdentifierLookupStatus::found;
        result.location = *std::find_if(
            occurrences.begin(), occurrences.end(), [](const IdentifierLocation& location) {
                return location.declaration;
            });
    } else if (result.declaration_count > 1) {
        result.status = IdentifierLookupStatus::ambiguous;
    } else if (occurrences.size() == 1) {
        result.status = IdentifierLookupStatus::found;
        result.location = occurrences.front();
    } else if (occurrences.empty()) {
        result.status = IdentifierLookupStatus::missing;
    } else {
        result.status = IdentifierLookupStatus::ambiguous;
    }
    return result;
}

bool contains_identifier(const PseudocodeDocument& document,
                         const std::string& name) {
    return !find_occurrences(document, name).empty();
}

json rename_local_variable(const json& item,
                           PseudocodeLocalBackend& backend,
                           bool defer_persistence) {
    const std::string input_addr = item.value("addr", "");
    const std::string old_name = item.value("old", "");
    const std::string new_name = item.value("name", "");
    json result = {
        {"addr", input_addr},
        {"old", old_name},
        {"name", new_name},
        {"ok", false},
        {"backend", "ida_free_gui"},
        {"lvar_changed", false},
        {"persisted", false},
        {"verified", false},
        {"error", nullptr},
    };

    ea_t address;
    try {
        address = utils::parse_address(input_addr);
    } catch (const std::exception& e) {
        result["error"] = e.what();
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

    if (!is_valid_identifier(new_name) || !backend.is_valid_identifier(new_name)) {
        result["error"] = "Invalid local variable identifier: '" + new_name + "'";
        return result;
    }

    PseudocodeDocument document;
    if (!backend.open_pseudocode(function_address, document, error)) {
        result["error"] = error.empty()
            ? "Pseudocode generation failed"
            : error;
        return result;
    }

    backend.report_stage("identifier resolution request", old_name);
    const IdentifierLookup target = locate_identifier(document, old_name);
    backend.report_stage(
        "identifier resolution complete",
        "occurrences=" + std::to_string(target.occurrence_count) +
        " declarations=" + std::to_string(target.declaration_count));
    if (target.status == IdentifierLookupStatus::missing) {
        result["error"] = "Pseudocode local variable not found: '" + old_name + "'";
        return result;
    }
    if (target.status == IdentifierLookupStatus::ambiguous) {
        result["error"] = "Ambiguous pseudocode local variable name '" + old_name +
            "' (" + std::to_string(target.occurrence_count) + " occurrences, " +
            std::to_string(target.declaration_count) + " declarations)";
        return result;
    }

    result["declaration_line"] = target.location.line + 1;
    result["declaration_column"] = target.location.column + 1;

    if (old_name != new_name && contains_identifier(document, new_name)) {
        result["error"] = "Pseudocode local variable name collision: '" +
            new_name + "' already exists in the function";
        return result;
    }

    if (old_name == new_name) {
        if (defer_persistence) {
            result["ok"] = true;
            result["verified"] = true;
            result["_persistence_pending"] = true;
            backend.report_stage(
                "persistence verification deferred", "unchanged identifier");
            return result;
        }
        backend.report_stage(
            "persistence verification request", "unchanged identifier");
        PseudocodeDocument regenerated;
        if (!backend.regenerate_pseudocode(function_address, regenerated, error)) {
            result["error"] = "Persistence verification failed: " +
                (error.empty() ? std::string("could not regenerate pseudocode") : error);
            return result;
        }
        const std::string detail = verification_detail(regenerated, old_name, new_name);
        if (!detail.empty()) {
            result["error"] = "Persistence verification failed: " + detail;
            return result;
        }
        result["ok"] = true;
        result["persisted"] = true;
        result["verified"] = true;
        backend.report_stage("persistence verification complete", "verified");
        return result;
    }

    const RenameSubmitResult submitted = backend.submit_rename(target.location, new_name);
    if (submitted.status != RenameSubmitStatus::submitted) {
        if (!submitted.error.empty()) {
            result["error"] = submitted.error;
        } else if (submitted.status == RenameSubmitStatus::action_unavailable) {
            result["error"] = "Pseudocode rename action unavailable";
        } else if (submitted.status == RenameSubmitStatus::dialog_not_found) {
            result["error"] = "Pseudocode rename dialog not found";
        } else {
            result["error"] = "Pseudocode rename dialog rejected the name";
        }
        return result;
    }

    PseudocodeDocument refreshed;
    if (!backend.wait_for_refresh(refreshed, error)) {
        result["error"] = error.empty() ? "Pseudocode refresh timeout" : error;
        return result;
    }
    std::string detail = verification_detail(refreshed, old_name, new_name);
    if (!detail.empty()) {
        result["error"] = "Post-rename verification failed: " + detail;
        return result;
    }
    result["lvar_changed"] = true;
    result["verified"] = true;

    if (defer_persistence) {
        result["ok"] = true;
        result["_persistence_pending"] = true;
        backend.report_stage(
            "persistence verification deferred", new_name);
        return result;
    }

    backend.report_stage("persistence verification request", new_name);
    PseudocodeDocument regenerated;
    if (!backend.regenerate_pseudocode(function_address, regenerated, error)) {
        result["error"] = "Persistence verification failed: " +
            (error.empty() ? std::string("could not regenerate pseudocode") : error);
        return result;
    }
    detail = verification_detail(regenerated, old_name, new_name);
    if (!detail.empty()) {
        result["error"] = "Persistence verification failed: " + detail;
        return result;
    }

    result["persisted"] = true;
    result["ok"] = true;
    backend.report_stage("persistence verification complete", "verified");
    return result;
}

void finalize_local_persistence(json& local_results,
                                PseudocodeLocalBackend& backend) {
    if (!local_results.is_array()) return;

    struct FunctionGroup {
        ea_t address = BADADDR;
        std::vector<size_t> result_indices;
    };
    std::vector<FunctionGroup> groups;

    for (size_t index = 0; index < local_results.size(); ++index) {
        json& result = local_results[index];
        if (!result.is_object()
            || !result.value("_persistence_pending", false)) {
            continue;
        }

        ea_t address = BADADDR;
        try {
            address = utils::parse_address(result.value("addr", ""));
        } catch (const std::exception& exception) {
            result["ok"] = false;
            result["error"] = std::string("Persistence verification failed: ")
                + exception.what();
            result.erase("_persistence_pending");
            continue;
        }

        auto found = std::find_if(
            groups.begin(), groups.end(), [address](const FunctionGroup& group) {
                return group.address == address;
            });
        if (found == groups.end()) {
            groups.push_back({address, {index}});
        } else {
            found->result_indices.push_back(index);
        }
    }

    for (const FunctionGroup& group : groups) {
        backend.report_stage(
            "batch persistence verification request",
            utils::hex_str(group.address) + " items="
                + std::to_string(group.result_indices.size()));

        PseudocodeDocument regenerated;
        std::string error;
        bool regenerated_ok = false;
        try {
            regenerated_ok =
                backend.regenerate_pseudocode(group.address, regenerated, error);
        } catch (const std::exception& exception) {
            error = exception.what();
        } catch (...) {
            error = "unknown exception while regenerating pseudocode";
        }

        for (size_t index : group.result_indices) {
            json& result = local_results[index];
            result.erase("_persistence_pending");
            if (!regenerated_ok) {
                result["ok"] = false;
                result["persisted"] = false;
                result["error"] = "Persistence verification failed: "
                    + (error.empty()
                        ? std::string("could not regenerate pseudocode")
                        : error);
                continue;
            }

            const std::string old_name = result.value("old", "");
            const std::string new_name = result.value("name", "");
            const std::string detail =
                verification_detail(regenerated, old_name, new_name);
            if (!detail.empty()) {
                result["ok"] = false;
                result["persisted"] = false;
                result["error"] =
                    "Persistence verification failed: " + detail;
                continue;
            }

            result["ok"] = true;
            result["persisted"] = true;
            result["verified"] = true;
            result["error"] = nullptr;
        }
        backend.report_stage(
            "batch persistence verification complete",
            utils::hex_str(group.address));
    }
}

json input_schema() {
    const json func_item = object_schema({
        {"addr", "Function address (hex or decimal)"},
        {"name", "New function name"},
    });
    const json data_item = object_schema({
        {"old", "Current global/data name"},
        {"new", "New global/data name"},
    });
    const json enum_item = object_schema({
        {"old", "Current named enum type"},
        {"name", "New enum type name"},
    });
    const json enum_member_item = object_schema({
        {"enum", "Named enum type that owns the member"},
        {"old", "Current enum member name"},
        {"name", "New enum member name"},
    });
    const json struct_item = object_schema({
        {"struct", "Named structure or union type"},
        {"old", "Current direct member name"},
        {"name", "New member name"},
    });
    const json stack_item = object_schema({
        {"addr", "Function address (hex or decimal)"},
        {"old", "Current IDA stack-frame member name"},
        {"name", "New IDA stack-frame member name"},
    });
    const json local_item = object_schema({
        {"addr", "Function address (hex or decimal)"},
        {"old", "Current local-variable identifier in IDA Free pseudocode"},
        {"name", "New pseudocode local-variable identifier"},
    });

    return {
        {"type", "object"},
        {"properties", {
            {"batch", {
                {"type", "object"},
                {"description", "Batch rename operations grouped by entity type"},
                {"properties", {
                    {"func", category_schema(func_item, "Function rename operation(s)")},
                    {"data", category_schema(data_item, "Global/data rename operation(s)")},
                    {"enum", category_schema(
                        enum_item, "Persistent named enum-type rename operation(s)")},
                    {"enum_member", category_schema(
                        enum_member_item,
                        "Persistent named enum-member rename operation(s)")},
                    {"struct", category_schema(
                        struct_item, "Persistent structure/union member rename operation(s)")},
                    {"stack", category_schema(
                        stack_item, "IDA stack-frame member rename operation(s)")},
                    {"local", category_schema(
                        local_item, "Persistent IDA Free pseudocode local-variable rename operation(s) using the GUI")},
                }},
                {"additionalProperties", false},
            }},
        }},
        {"required", json::array({"batch"})},
        {"additionalProperties", false},
    };
}

} // namespace rename_tool
