#include "pseudocode_comment_common.h"

#include "../utils.h"

#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <utility>
#include <vector>

namespace pseudocode_comment {
namespace {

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

std::string collapse_ws(const std::string& value) {
    std::string out;
    out.reserve(value.size());
    bool in_space = false;
    for (unsigned char ch : value) {
        if (std::isspace(ch) != 0) {
            if (!in_space && !out.empty()) {
                out.push_back(' ');
                in_space = true;
            }
            continue;
        }
        out.push_back(static_cast<char>(ch));
        in_space = false;
    }
    return trim_copy(out);
}

size_t line_comment_start(const std::string& line) {
    char quote = '\0';
    bool escaped = false;
    for (size_t index = 0; index + 1 < line.size(); ++index) {
        const char current = line[index];
        if (quote != '\0') {
            if (escaped) {
                escaped = false;
            } else if (current == '\\') {
                escaped = true;
            } else if (current == quote) {
                quote = '\0';
            }
            continue;
        }
        if (current == '\'' || current == '"') {
            quote = current;
            continue;
        }
        if (current == '/' && line[index + 1] == '/') return index;
        if (current == '/' && line[index + 1] == '*') return index;
    }
    return std::string::npos;
}

std::string comment_text_on_line(const std::string& line) {
    const size_t start = line_comment_start(line);
    if (start == std::string::npos) return {};
    std::string text = line.substr(start);
    if (text.size() >= 2 && text[0] == '/' && text[1] == '/') {
        text = text.substr(2);
    } else if (text.size() >= 2 && text[0] == '/' && text[1] == '*') {
        text = text.substr(2);
        const size_t end = text.rfind("*/");
        if (end != std::string::npos) text.erase(end);
    }
    return trim_copy(text);
}

std::string code_without_comment(const std::string& line) {
    const size_t start = line_comment_start(line);
    if (start == std::string::npos) return trim_copy(line);
    return trim_copy(line.substr(0, start));
}

bool looks_like_comment_only_line(const std::string& line) {
    const std::string code = code_without_comment(line);
    return code.empty() && !comment_text_on_line(line).empty();
}

std::string nearby_block_comment(
        const rename_tool::PseudocodeDocument& document, size_t line) {
    std::string text;
    if (line < document.lines.size()) {
        text = comment_text_on_line(document.lines[line]);
    }
    if (line == 0) return text;
    size_t index = line;
    while (index > 0) {
        --index;
        const std::string& candidate = document.lines[index];
        if (!looks_like_comment_only_line(candidate)) break;
        const std::string piece = comment_text_on_line(candidate);
        if (piece.empty()) break;
        if (text.empty()) text = piece;
        else text = piece + " " + text;
    }
    return text;
}

std::string joined_comment_text(const rename_tool::PseudocodeDocument& document) {
    std::string text;
    auto append = [&](const std::string& piece) {
        const std::string trimmed = trim_copy(piece);
        if (trimmed.empty()) return;
        if (!text.empty()) text.push_back(' ');
        text += trimmed;
    };

    bool in_block = false;
    for (const std::string& line : document.lines) {
        size_t index = 0;
        if (in_block) {
            const size_t end = line.find("*/");
            if (end == std::string::npos) {
                append(line);
                continue;
            }
            append(line.substr(0, end));
            in_block = false;
            index = end + 2;
        }

        while (index < line.size()) {
            const std::string slice = line.substr(index);
            const size_t start = line_comment_start(slice);
            if (start == std::string::npos) break;
            const size_t abs = index + start;
            if (abs + 1 >= line.size()) break;
            if (line[abs + 1] == '/') {
                append(line.substr(abs + 2));
                break;
            }
            const size_t body = abs + 2;
            const size_t end = line.find("*/", body);
            if (end == std::string::npos) {
                append(line.substr(body));
                in_block = true;
                break;
            }
            append(line.substr(body, end - body));
            index = end + 2;
        }
    }
    return text;
}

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
        {"visible", false},
        {"changed", false},
        {"verified", false},
        {"persisted", false},
        {"error", nullptr},
    };
    if (!item.is_object()) return result;
    for (const char* field : {"addr", "line", "column", "comment", "kind"}) {
        const auto value = item.find(field);
        if (value != item.end()) result[field] = *value;
    }
    return result;
}

bool same_document(const rename_tool::PseudocodeDocument& left,
                   const rename_tool::PseudocodeDocument& right) {
    return left.lines == right.lines;
}

bool clearing_succeeded(
        const rename_tool::PseudocodeDocument& before,
        const rename_tool::PseudocodeDocument& after,
        Kind kind,
        size_t line) {
    if (line >= before.lines.size()) return same_document(before, after);
    const std::string before_code = code_without_comment(before.lines[line]);
    const std::string before_comment = kind == Kind::line
        ? comment_text_on_line(before.lines[line])
        : nearby_block_comment(before, line);
    if (before_comment.empty()) return true;

    auto comment_gone_at = [&](size_t after_line) {
        if (after_line >= after.lines.size()) return false;
        const std::string remaining = kind == Kind::line
            ? comment_text_on_line(after.lines[after_line])
            : nearby_block_comment(after, after_line);
        return remaining.find(before_comment) == std::string::npos;
    };

    if (!before_code.empty()) {
        const size_t start = std::min(line, after.lines.empty()
            ? 0
            : after.lines.size() - 1);
        for (size_t offset = 0; offset < after.lines.size(); ++offset) {
            const size_t down = start + offset;
            if (down < after.lines.size()
                && code_without_comment(after.lines[down]) == before_code) {
                return comment_gone_at(down);
            }
            if (offset == 0) continue;
            if (start >= offset) {
                const size_t up = start - offset;
                if (code_without_comment(after.lines[up]) == before_code) {
                    return comment_gone_at(up);
                }
            }
        }
    }
    return comment_gone_at(std::min(line, after.lines.empty()
        ? 0
        : after.lines.size() - 1));
}

std::string persistence_error(
        const rename_tool::PseudocodeDocument& document,
        Kind kind,
        size_t line,
        const std::string& body,
        bool clearing) {
    if (clearing) {
        if (body.empty()) return {};
        if (comment_visible(document, body)) {
            return "cleared comment is still present";
        }
        if (line < document.lines.size()) {
            const std::string remaining = kind == Kind::line
                ? comment_text_on_line(document.lines[line])
                : nearby_block_comment(document, line);
            if (!remaining.empty()
                && remaining.find(body) != std::string::npos) {
                return "cleared comment is still present";
            }
        }
        return {};
    }
    if (!comment_visible(document, body)) {
        return "comment text is missing after regenerating pseudocode";
    }
    return {};
}

} // namespace

std::string normalize_comment_body(std::string comment) {
    comment = trim_copy(std::move(comment));
    if (comment.size() >= 2 && comment[0] == '/' && comment[1] == '/') {
        comment = trim_copy(comment.substr(2));
    } else if (comment.size() >= 2 && comment.front() == '/' && comment[1] == '*') {
        comment = trim_copy(comment.substr(2));
        if (comment.size() >= 2 && comment[comment.size() - 2] == '*'
            && comment.back() == '/') {
            comment = trim_copy(comment.substr(0, comment.size() - 2));
        }
    }
    return comment;
}

bool comment_visible(const rename_tool::PseudocodeDocument& document,
                     const std::string& body) {
    const std::string needle = collapse_ws(body);
    if (needle.empty()) return false;
    for (const std::string& line : document.lines) {
        const std::string piece = collapse_ws(comment_text_on_line(line));
        if (piece.find(needle) != std::string::npos) return true;
    }
    return collapse_ws(joined_comment_text(document)).find(needle)
        != std::string::npos;
}

json apply(const json& item, Backend& backend, bool defer_persistence) {
    json result = base_result(item);
    if (!item.is_object()) {
        result["error"] = "Malformed pseudocode comment item: expected an object";
        return result;
    }

    const auto addr_it = item.find("addr");
    if (addr_it == item.end() || !addr_it->is_string()
        || addr_it->get_ref<const std::string&>().empty()) {
        result["error"] =
            "Malformed pseudocode comment item: 'addr' must be a non-empty string";
        return result;
    }
    const auto comment_it = item.find("comment");
    if (comment_it == item.end() || !comment_it->is_string()) {
        result["error"] =
            "Malformed pseudocode comment item: 'comment' must be a string";
        return result;
    }

    const std::string address_text = addr_it->get<std::string>();
    const std::string body = normalize_comment_body(comment_it->get<std::string>());
    result["comment"] = body;

    std::string kind_text = "line";
    const auto kind_it = item.find("kind");
    if (kind_it != item.end()) {
        if (!kind_it->is_string()) {
            result["error"] =
                "Malformed pseudocode comment item: 'kind' must be 'line' or 'block'";
            return result;
        }
        kind_text = kind_it->get<std::string>();
    }
    Kind kind;
    if (kind_text == "line") {
        kind = Kind::line;
    } else if (kind_text == "block") {
        kind = Kind::block;
    } else {
        result["error"] =
            "Unsupported pseudocode comment kind: '" + kind_text + "'";
        return result;
    }
    result["kind"] = kind_text;

    const auto line_it = item.find("line");
    if (line_it == item.end() || !line_it->is_number_integer()
        || line_it->get<long long>() < 1) {
        result["error"] =
            "Pseudocode comment requires a one-based positive integer 'line'";
        return result;
    }
    size_t line = static_cast<size_t>(line_it->get<long long>() - 1);
    size_t column = 0;
    const auto column_it = item.find("column");
    if (column_it != item.end()) {
        if (!column_it->is_number_integer() || column_it->get<long long>() < 1) {
            result["error"] =
                "Pseudocode comment 'column' must be a one-based positive integer";
            return result;
        }
        column = static_cast<size_t>(column_it->get<long long>() - 1);
    }
    result["line"] = line + 1;
    result["column"] = column + 1;

    for (auto it = item.begin(); it != item.end(); ++it) {
        if (it.key() != "addr" && it.key() != "line" && it.key() != "column"
            && it.key() != "comment" && it.key() != "kind") {
            result["error"] =
                "Unsupported pseudocode comment field: '" + it.key() + "'";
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
    const bool clearing = body.empty();
    const std::string previous_comment = kind == Kind::line
        ? comment_text_on_line(before.lines[line])
        : nearby_block_comment(before, line);
    const bool already_visible = !clearing && comment_visible(before, body);
    const bool already_clear = clearing && clearing_succeeded(
        before, before, kind, line);

    auto mark_pending_or_persist = [&](rename_tool::PseudocodeDocument listing) {
        result["after_lines"] = listing.lines.size();
        result["pseudocode"] = document_text(listing);
        const std::string persist_body = clearing ? previous_comment : body;
        if (defer_persistence) {
            result["ok"] = true;
            result["_persistence_pending"] = true;
            result["_comment_body"] = persist_body;
            result["_clearing"] = clearing;
            backend.report_stage(
                "persistence verification deferred",
                clearing ? std::string("<cleared>") : body);
            return result;
        }
        backend.report_stage(
            "persistence verification request",
            clearing ? std::string("<cleared>") : body);
        rename_tool::PseudocodeDocument regenerated;
        if (!backend.regenerate_pseudocode(function_address, regenerated, error)) {
            result["error"] = "Persistence verification failed: " +
                (error.empty()
                    ? std::string("could not regenerate pseudocode")
                    : error);
            return result;
        }
        const std::string detail = persistence_error(
            regenerated, kind, line, persist_body, clearing);
        if (!detail.empty()) {
            result["error"] = "Persistence verification failed: " + detail;
            result["pseudocode"] = document_text(regenerated);
            result["after_lines"] = regenerated.lines.size();
            return result;
        }
        result["persisted"] = true;
        result["ok"] = true;
        result["pseudocode"] = document_text(regenerated);
        result["after_lines"] = regenerated.lines.size();
        backend.report_stage("persistence verification complete", "verified");
        return result;
    };

    if (already_visible || already_clear) {
        result["visible"] = !clearing;
        result["verified"] = true;
        result["changed"] = false;
        backend.report_stage(
            "comment already in requested state",
            clearing ? std::string("<cleared>") : body);
        return mark_pending_or_persist(before);
    }

    const SubmitResult submitted = backend.submit(kind, line, column, body);
    if (!submitted.submitted) {
        result["error"] = submitted.error.empty()
            ? "Pseudocode comment action is unavailable or not applicable"
            : submitted.error;
        return result;
    }
    result["submitted"] = true;
    if (!submitted.prompt_seen) {
        result["error"] = submitted.error.empty()
            ? "Pseudocode comment dialog not found after invoking the comment action"
            : submitted.error;
        return result;
    }

    rename_tool::PseudocodeDocument after;
    bool matched = false;
    for (int attempt = 0; attempt < 4; ++attempt) {
        backend.report_stage(
            "refresh request", "attempt=" + std::to_string(attempt + 1));
        if (!backend.refresh_pseudocode(after, error)) {
            result["error"] = error.empty()
                ? "Pseudocode refresh failed after comment action"
                : error;
            return result;
        }
        matched = clearing
            ? clearing_succeeded(before, after, kind, line)
            : comment_visible(after, body);
        if (matched) break;
    }
    result["after_lines"] = after.lines.size();
    result["pseudocode"] = document_text(after);
    result["changed"] = !same_document(before, after);
    if (!matched) {
        result["error"] = clearing
            ? "Pseudocode comment was submitted but the previous comment is still visible"
            : "Pseudocode comment was submitted but the requested text did not appear";
        return result;
    }

    result["visible"] = !clearing;
    result["verified"] = true;
    return mark_pending_or_persist(after);
}

void finalize_persistence(json& results, Backend& backend) {
    if (!results.is_array()) return;

    struct FunctionGroup {
        ea_t address = BADADDR;
        std::vector<size_t> result_indices;
    };
    std::vector<FunctionGroup> groups;

    for (size_t index = 0; index < results.size(); ++index) {
        json& result = results[index];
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

        rename_tool::PseudocodeDocument regenerated;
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
            json& result = results[index];
            result.erase("_persistence_pending");
            const std::string body = result.value("_comment_body", "");
            const bool clearing = result.value("_clearing", false);
            const std::string kind_text = result.value("kind", "line");
            const Kind kind = kind_text == "block" ? Kind::block : Kind::line;
            size_t line = 0;
            if (result.contains("line") && result["line"].is_number_integer()
                && result["line"].get<long long>() > 0) {
                line = static_cast<size_t>(result["line"].get<long long>() - 1);
            }
            result.erase("_comment_body");
            result.erase("_clearing");
            if (!regenerated_ok) {
                result["ok"] = false;
                result["persisted"] = false;
                result["error"] = "Persistence verification failed: "
                    + (error.empty()
                        ? std::string("could not regenerate pseudocode")
                        : error);
                continue;
            }

            const std::string detail = persistence_error(
                regenerated, kind, line, body, clearing);
            if (!detail.empty()) {
                result["ok"] = false;
                result["persisted"] = false;
                result["error"] =
                    "Persistence verification failed: " + detail;
                result["pseudocode"] = document_text(regenerated);
                result["after_lines"] = regenerated.lines.size();
                continue;
            }

            result["ok"] = true;
            result["persisted"] = true;
            result["verified"] = true;
            result["error"] = nullptr;
            result["pseudocode"] = document_text(regenerated);
            result["after_lines"] = regenerated.lines.size();
        }
        backend.report_stage(
            "batch persistence verification complete",
            utils::hex_str(group.address));
    }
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
            {"line", {
                {"type", "integer"},
                {"minimum", 1},
                {"description", "One-based visible pseudocode line from decompile/pseudocode_area"},
            }},
            {"column", {
                {"type", "integer"},
                {"minimum", 1},
                {"default", 1},
                {"description", "One-based column; defaults to 1"},
            }},
            {"comment", {
                {"type", "string"},
                {"description", "Comment text to write. Empty string clears the comment at that location."},
            }},
            {"kind", {
                {"type", "string"},
                {"enum", json::array({"line", "block"})},
                {"default", "line"},
                {"description", "line: indented // comment (hx:EditCmt). block: comment printed before the line (hx:EditBlockCmt)."},
            }},
        }},
        {"required", json::array({"addr", "line", "comment"})},
        {"additionalProperties", false},
    };

    return {
        {"type", "object"},
        {"properties", {
            {"items", {
                {"description", "Pseudocode comment operation(s), processed sequentially"},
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

} // namespace pseudocode_comment
