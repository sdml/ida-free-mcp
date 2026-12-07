#pragma once

#include "rename_common.h"

#include <cstddef>
#include <string>

namespace pseudocode_comment {

enum class Kind {
    line,
    block,
};

struct SubmitResult {
    bool submitted = false;
    bool prompt_seen = false;
    std::string error;
};

class Backend {
public:
    virtual ~Backend() = default;

    virtual void report_stage(const std::string&,
                              const std::string&) {}
    virtual bool find_function(ea_t address, ea_t& function_address,
                               std::string& error) = 0;
    virtual bool open_pseudocode(
        ea_t function_address,
        rename_tool::PseudocodeDocument& document,
        std::string& error) = 0;
    virtual SubmitResult submit(
        Kind kind,
        size_t line,
        size_t column,
        const std::string& comment) = 0;
    virtual bool refresh_pseudocode(
        rename_tool::PseudocodeDocument& document,
        std::string& error) = 0;
    virtual bool regenerate_pseudocode(
        ea_t function_address,
        rename_tool::PseudocodeDocument& document,
        std::string& error) = 0;
};

/// Strip leading // or wrapping /* */ from agent-supplied comment text.
std::string normalize_comment_body(std::string comment);

/// True when `body` appears in a // or /* comment region of the listing.
bool comment_visible(const rename_tool::PseudocodeDocument& document,
                     const std::string& body);

/// Apply one pseudocode comment request through an injectable IDA Free GUI
/// backend. Line and column inputs are one-based. Empty comment text clears
/// the comment at that location. When defer_persistence is true, post-submit
/// verification still occurs but persistence verification (re-decompiling
/// the function) is left to finalize_persistence().
json apply(const json& item, Backend& backend, bool defer_persistence = false);

/// Re-decompile once per function and finalize every successful deferred
/// result for that function. Internal pending markers are removed.
void finalize_persistence(json& results, Backend& backend);

/// MCP schema for the pseudocode_comment tool.
json input_schema();

} // namespace pseudocode_comment
