#include "pseudocode_identity.h"

#include "../utils.h"

#include <cctype>
#include <string>
#include <vector>

namespace pseudocode_identity {
namespace {

bool is_identifier_char(char ch) {
    const unsigned char value = static_cast<unsigned char>(ch);
    return std::isalnum(value) != 0 || ch == '_';
}

bool is_identifier_start(char ch) {
    const unsigned char value = static_cast<unsigned char>(ch);
    return std::isalpha(value) != 0 || ch == '_';
}

bool is_comment_line(const std::string& line) {
    return line.compare(0, 2, "//") == 0 || line.compare(0, 2, "/*") == 0;
}

ea_t parse_banner_address(const std::string& line) {
    if (line.size() < 8 || line[0] != '/' || line[1] != '/') return BADADDR;

    size_t index = 2;
    size_t dash_count = 0;
    while (index < line.size() && line[index] == '-') {
        ++dash_count;
        ++index;
    }
    if (dash_count < 5) return BADADDR;

    while (index < line.size()
           && std::isspace(static_cast<unsigned char>(line[index])) != 0) {
        ++index;
    }
    if (index >= line.size() || line[index] != '(') return BADADDR;
    ++index;
    while (index < line.size()
           && std::isspace(static_cast<unsigned char>(line[index])) != 0) {
        ++index;
    }
    if (index + 1 < line.size()
        && line[index] == '0'
        && (line[index + 1] == 'x' || line[index + 1] == 'X')) {
        index += 2;
    }

    const size_t hex_begin = index;
    while (index < line.size()
           && std::isxdigit(static_cast<unsigned char>(line[index])) != 0) {
        ++index;
    }
    if (index == hex_begin) return BADADDR;
    const size_t hex_end = index;
    if (index < line.size() && (line[index] == 'h' || line[index] == 'H')) {
        ++index;
    }
    while (index < line.size()
           && std::isspace(static_cast<unsigned char>(line[index])) != 0) {
        ++index;
    }
    if (index >= line.size() || line[index] != ')') return BADADDR;

    try {
        return static_cast<ea_t>(
            std::stoull(line.substr(hex_begin, hex_end - hex_begin), nullptr, 16));
    } catch (...) {
        return BADADDR;
    }
}

bool is_control_word(const std::string& name) {
    return name == "if" || name == "for" || name == "while" || name == "switch"
        || name == "return" || name == "sizeof" || name == "catch";
}

bool looks_like_call_or_prototype(const std::string& line, size_t open_paren) {
    int depth = 0;
    for (size_t index = open_paren; index < line.size(); ++index) {
        if (line[index] == '(') {
            ++depth;
        } else if (line[index] == ')') {
            --depth;
            if (depth != 0) continue;
            size_t after = index + 1;
            while (after < line.size()
                   && std::isspace(static_cast<unsigned char>(line[after])) != 0) {
                ++after;
            }
            return after < line.size() && line[after] == ';';
        }
    }
    return false;
}

std::string parse_prototype_name(const std::string& line) {
    const size_t paren = line.find('(');
    if (paren == std::string::npos) return {};
    if (looks_like_call_or_prototype(line, paren)) return {};

    size_t end = paren;
    while (end > 0 && std::isspace(static_cast<unsigned char>(line[end - 1])) != 0) {
        --end;
    }

    // Hex-Rays __usercall / __userpurge: name@<reg>(...)
    if (end > 0 && line[end - 1] == '>') {
        const size_t lt = line.rfind('<', end - 1);
        if (lt != std::string::npos && lt > 0 && line[lt - 1] == '@') {
            end = lt - 1;
            while (end > 0
                   && std::isspace(static_cast<unsigned char>(line[end - 1])) != 0) {
                --end;
            }
        }
    }
    if (end == 0) return {};

    size_t start = end;
    while (start > 0 && is_identifier_char(line[start - 1])) --start;
    if (start == end || !is_identifier_start(line[start])) return {};

    // A definition header has a return type or calling-convention token
    // before the name. A bare `callee(...);` statement does not.
    const std::string prefix = utils::trim(line.substr(0, start));
    if (prefix.empty()) return {};

    const std::string name = line.substr(start, end - start);
    if (is_control_word(name)) return {};
    return name;
}

std::string identifier_before_paren(const std::string& line, size_t paren) {
    size_t end = paren;
    while (end > 0 && std::isspace(static_cast<unsigned char>(line[end - 1])) != 0) {
        --end;
    }
    if (end > 0 && line[end - 1] == '>') {
        const size_t lt = line.rfind('<', end - 1);
        if (lt != std::string::npos && lt > 0 && line[lt - 1] == '@') {
            end = lt - 1;
            while (end > 0
                   && std::isspace(static_cast<unsigned char>(line[end - 1])) != 0) {
                --end;
            }
        }
    }
    if (end == 0) return {};

    size_t start = end;
    while (start > 0 && is_identifier_char(line[start - 1])) --start;
    if (start == end || !is_identifier_start(line[start])) return {};
    const std::string name = line.substr(start, end - start);
    if (is_control_word(name)) return {};
    return name;
}

std::string parse_statement_call_name(const std::string& line) {
    const size_t paren = line.find('(');
    if (paren == std::string::npos) return {};
    if (!looks_like_call_or_prototype(line, paren)) return {};

    const std::string name = identifier_before_paren(line, paren);
    if (name.empty()) return {};

    size_t start = paren;
    while (start > 0
           && std::isspace(static_cast<unsigned char>(line[start - 1])) != 0) {
        --start;
    }
    if (start > 0 && line[start - 1] == '>') {
        const size_t lt = line.rfind('<', start - 1);
        if (lt != std::string::npos && lt > 0 && line[lt - 1] == '@') {
            start = lt - 1;
            while (start > 0
                   && std::isspace(static_cast<unsigned char>(line[start - 1])) != 0) {
                --start;
            }
        }
    }
    while (start > 0 && is_identifier_char(line[start - 1])) --start;

    const std::string prefix = utils::trim(line.substr(0, start));
    if (prefix.empty() || prefix == "return") return name;
    if (!prefix.empty() && prefix.back() == '=') return name;
    return {};
}

bool is_declaration_line(const std::string& line) {
    if (line.empty() || line.back() != ';') return false;
    return line.find('(') == std::string::npos;
}

bool is_bare_return(const std::string& line) {
    return line == "return;" || line == "return ;";
}

} // namespace

FunctionHeader parse_first_header(const rename_tool::PseudocodeDocument& document) {
    FunctionHeader header;
    for (const std::string& raw : document.lines) {
        const std::string line = utils::trim(raw);
        if (line.empty()) continue;

        if (is_comment_line(line)) {
            if (header.start_ea == BADADDR) {
                const ea_t address = parse_banner_address(line);
                if (address != BADADDR) header.start_ea = address;
            }
            continue;
        }
        if (line[0] != '{') header.name = parse_prototype_name(line);
        return header;
    }
    return {};
}

bool listing_displays_function(
        const rename_tool::PseudocodeDocument& document,
        const std::string& function_name,
        ea_t function_address) {
    FunctionHeader requested;
    requested.name = function_name;
    requested.start_ea = function_address;
    return classify_listing(document, requested, {}).kind == ListingKind::requested;
}

ListingClassification classify_listing(
        const rename_tool::PseudocodeDocument& document,
        const FunctionHeader& requested,
        const std::vector<FunctionHeader>& callees) {
    ListingClassification result;
    result.header = parse_first_header(document);
    if (headers_match(result.header, requested)) {
        result.kind = ListingKind::requested;
        return result;
    }
    for (const FunctionHeader& callee : callees) {
        if (headers_match(result.header, callee)) {
            result.kind = ListingKind::callee;
            return result;
        }
    }
    if (result.header.start_ea == BADADDR && callees.size() == 1) {
        const std::string wrapper_callee = simple_wrapper_callee_name(document);
        FunctionHeader listed_callee;
        listed_callee.name = wrapper_callee;
        if (!wrapper_callee.empty() && headers_match(listed_callee, callees[0])) {
            result.kind = ListingKind::wrapper;
            return result;
        }
    }
    return result;
}

std::string simple_wrapper_callee_name(
        const rename_tool::PseudocodeDocument& document) {
    bool in_body = false;
    std::string call_name;
    int call_count = 0;
    for (const std::string& raw : document.lines) {
        const std::string line = utils::trim(raw);
        if (line.empty() || is_comment_line(line)) continue;

        if (!in_body) {
            if (line[0] == '{') {
                in_body = true;
                continue;
            }
            if (parse_prototype_name(line).empty()) return {};
            continue;
        }

        if (line[0] == '}') break;
        if (is_declaration_line(line) || is_bare_return(line)) continue;

        const std::string name = parse_statement_call_name(line);
        if (name.empty()) return {};
        if (++call_count > 1) return {};
        call_name = name;
    }
    if (!in_body || call_count != 1) return {};
    return call_name;
}

std::vector<std::string> first_listing_lines(
        const rename_tool::PseudocodeDocument& document,
        size_t max_lines) {
    std::vector<std::string> lines;
    for (const std::string& line : document.lines) {
        if (lines.size() >= max_lines) break;
        lines.push_back(line);
    }
    return lines;
}

std::string format_generation_error(
        const char* code,
        const FunctionHeader& requested,
        const std::string& current_widget,
        const std::vector<std::string>& widget_titles,
        const std::vector<std::string>& listing_preview,
        const std::string& detail) {
    const char* code_text = code == nullptr || code[0] == '\0'
        ? "unknown"
        : code;
    std::string message = "Pseudocode generation failed: ";
    message += code_text;

    if (std::string(code_text) == kCodeActionRejected) {
        message += ": hx:GenPseudo action unavailable or rejected";
    } else if (std::string(code_text) == kCodeIdentityMismatch) {
        message += ": no pseudocode viewer displayed the requested function";
    } else if (std::string(code_text) == kCodeNotDisassembly) {
        message += ": current widget is not a disassembly view of the requested function";
    } else if (std::string(code_text) == kCodeNotTargetPseudocode) {
        message += ": the pseudocode viewer chosen for navigation is not IDA's current widget";
    }

    message += "; requested ";
    message += requested.name.empty() ? "<unnamed>" : requested.name;
    message += " (";
    message += utils::hex_str(requested.start_ea);
    message += ")";

    if (!detail.empty()) {
        message += "; ";
        message += detail;
    }

    message += "; current_widget=";
    message += current_widget.empty() ? "<none>" : current_widget;

    message += "; viewers=[";
    for (size_t index = 0; index < widget_titles.size(); ++index) {
        if (index != 0) message += ", ";
        message += widget_titles[index];
    }
    message += "]";

    if (!listing_preview.empty()) {
        message += "; listing: ";
        for (size_t index = 0; index < listing_preview.size(); ++index) {
            if (index != 0) message += " | ";
            message += listing_preview[index];
        }
    }
    return message;
}

} // namespace pseudocode_identity
